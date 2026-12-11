<?php

declare(strict_types=1);

namespace ShieldCI\Support;

use PhpParser\Node;
use PhpParser\Node\Stmt\Use_;
use ShieldCI\Concerns\TracksImportedNames;

/**
 * Which variable scope each node of a file belongs to, and each node's parent.
 *
 * Every function, method, closure and arrow function opens a scope of its own; code outside
 * all of them is scope 0. A closure's `use` list is read in the enclosing scope, because that
 * is where PHP reads it. An arrow function's body is its own scope, although PHP captures the
 * enclosing variables into it by value, so a caller asking about a variable must look into
 * nested arrow functions itself (see arrowFunctionScopesWithin()).
 *
 * The same walk resolves every name the file writes, as a class and as a function, against
 * the namespace and imports in effect where it is written, so a caller asking about many
 * names pays for one pass over the file rather than one per name.
 *
 * The index holds node identities, so it answers only for nodes of the AST it was built from.
 *
 * @internal This class is an implementation detail shared between this package's analyzers,
 * and its shape is not covered by the package's backward-compatibility promise.
 */
final class FunctionScopeIndex
{
    use TracksImportedNames;

    /** @var array<int, string> Name node id => fully qualified class name, without a leading `\` */
    private array $classNames = [];

    /** @var array<int, string> Name node id => lowercase function name an import or qualification fixes */
    private array $functionNames = [];

    /**
     * An unqualified function name with no import, which PHP resolves at run time: to the
     * namespaced function when one is declared, else to the global one.
     *
     * @var array<int, array{string, string}> Name node id => [namespaced candidate, global name], lowercase
     */
    private array $functionFallbacks = [];

    /** @var array<string, true> lowercase fully qualified names of the functions the file declares */
    private array $declaredFunctions = [];

    /** @var array<string, true> lowercase names of the imported functions the file calls */
    private array $importedFunctionCalls = [];

    /** @var array<int, int> node id => scope id */
    private array $scopeOf = [];

    /** @var array<int, Node> node id => parent node */
    private array $parentOf = [];

    /** @var array<int, list<Node>> scope id => the nodes directly in it */
    private array $nodes = [0 => []];

    /** @var array<int, Node\FunctionLike> scope id => the function that opens it */
    private array $functions = [];

    /** @var array<int, int> scope id => the enclosing scope id */
    private array $outer = [];

    /** @var array<int, list<int>> scope id => nested arrow function scopes, built on first ask */
    private array $arrowScopes = [];

    /** @var array<int, array<string, list<Node\Expr\Variable>>> scope id => name => its variables, built on first ask */
    private array $variablesByName = [];

    /**
     * @param  array<Node>  $ast
     */
    public function __construct(array $ast)
    {
        $this->startTrackingImports();
        $this->index($ast, 0, null);
    }

    /**
     * The class a name refers to where the file writes it, without a leading `\`. Null when
     * the name is not part of the indexed AST.
     */
    public function resolvedClassName(Node\Name $name): ?string
    {
        return $this->classNames[spl_object_id($name)] ?? null;
    }

    /**
     * The lowercase function a call by this name reaches. A `use function` import is
     * followed. An unqualified name with no import in a namespace reaches the namespaced
     * function when this file declares one or one is loaded, and the global function
     * otherwise, as PHP falls back. Null when the name is not part of the indexed AST.
     */
    public function resolvedFunctionName(Node\Name $name): ?string
    {
        $id = spl_object_id($name);

        if (isset($this->functionNames[$id])) {
            return $this->functionNames[$id];
        }

        if (! isset($this->functionFallbacks[$id])) {
            return null;
        }

        [$namespaced, $global] = $this->functionFallbacks[$id];

        return isset($this->declaredFunctions[$namespaced]) || function_exists($namespaced) ? $namespaced : $global;
    }

    /**
     * Whether the file calls a function it imports from a namespace, given as a lowercase
     * prefix ending in `\`, such as `livewire\volt\`.
     */
    public function callsImportedFunctionIn(string $namespacePrefix): bool
    {
        foreach ($this->importedFunctionCalls as $function => $_) {
            if (str_starts_with($function, $namespacePrefix)) {
                return true;
            }
        }

        return false;
    }

    /**
     * The scope a node belongs to: 0 for top-level code, or the id of the scope a function
     * opens. Null when the node is not part of the indexed AST.
     */
    public function scopeOf(Node $node): ?int
    {
        return $this->scopeOf[spl_object_id($node)] ?? null;
    }

    public function parentOf(Node $node): ?Node
    {
        return $this->parentOf[spl_object_id($node)] ?? null;
    }

    /**
     * The nodes directly in a scope, in source order, without those of nested functions.
     * A nested function node itself, and its `use` list, belong to the enclosing scope.
     *
     * @return list<Node>
     */
    public function nodesIn(int $scope): array
    {
        return $this->nodes[$scope] ?? [];
    }

    /**
     * The occurrences of the variable `$name` directly in a scope, in source order, without
     * those in nested functions. Grouped once per scope on first ask, so a caller looking up
     * many names in one long function scans it once.
     *
     * @return list<Node\Expr\Variable>
     */
    public function variablesNamed(int $scope, string $name): array
    {
        if (! isset($this->variablesByName[$scope])) {
            $this->variablesByName[$scope] = [];

            foreach ($this->nodesIn($scope) as $node) {
                if ($node instanceof Node\Expr\Variable && is_string($node->name)) {
                    $this->variablesByName[$scope][$node->name][] = $node;
                }
            }
        }

        return $this->variablesByName[$scope][$name] ?? [];
    }

    /**
     * The function that opens a scope; null for scope 0.
     */
    public function functionOf(int $scope): ?Node\FunctionLike
    {
        return $this->functions[$scope] ?? null;
    }

    /**
     * The scope enclosing a function's scope; null for scope 0.
     */
    public function outerOf(int $scope): ?int
    {
        return $this->outer[$scope] ?? null;
    }

    /**
     * The scopes of the arrow functions nested in a scope, at any depth through other arrow
     * functions, since each captures the enclosing variables by value.
     *
     * @return list<int>
     */
    public function arrowFunctionScopesWithin(int $scope): array
    {
        if (isset($this->arrowScopes[$scope])) {
            return $this->arrowScopes[$scope];
        }

        $scopes = [];

        foreach ($this->nodesIn($scope) as $node) {
            if ($node instanceof Node\Expr\ArrowFunction) {
                $inner = spl_object_id($node);
                $scopes[] = $inner;
                array_push($scopes, ...$this->arrowFunctionScopesWithin($inner));
            }
        }

        return $this->arrowScopes[$scope] = $scopes;
    }

    /**
     * @param  array<mixed>  $nodes
     */
    private function index(array $nodes, int $scope, ?Node $parent): void
    {
        foreach ($nodes as $node) {
            if (is_array($node)) {
                $this->index($node, $scope, $parent);

                continue;
            }

            if (! $node instanceof Node) {
                continue;
            }

            $id = spl_object_id($node);
            $this->trackImports($node);

            if ($node instanceof Node\Name) {
                $this->classNames[$id] = $this->resolvedClassFqn($node);
                $function = $this->importedNames->getResolvedName($node, Use_::TYPE_FUNCTION);

                if ($function !== null) {
                    $this->functionNames[$id] = strtolower(ltrim($function->toString(), '\\'));
                } else {
                    $this->functionFallbacks[$id] = [
                        strtolower(ltrim($this->importedNames->getNamespace().'\\'.$node->toString(), '\\')),
                        strtolower($node->toString()),
                    ];
                }
            }

            if ($node instanceof Node\Stmt\Function_) {
                $this->declaredFunctions[strtolower(ltrim($this->importedNames->getNamespace().'\\'.$node->name->toString(), '\\'))] = true;
            }

            if ($node instanceof Node\Expr\FuncCall
                && $node->name instanceof Node\Name
                && ! $node->name->isFullyQualified()
                && $this->importedNames->getResolvedName($node->name, Use_::TYPE_FUNCTION) !== null) {
                $resolved = $this->importedNames->getResolvedName($node->name, Use_::TYPE_FUNCTION);
                $this->importedFunctionCalls[strtolower(ltrim((string) $resolved, '\\'))] = true;
            }

            $this->scopeOf[$id] = $scope;
            $this->nodes[$scope][] = $node;

            if ($parent !== null) {
                $this->parentOf[$id] = $parent;
            }

            $childScope = $scope;

            if ($node instanceof Node\FunctionLike) {
                $childScope = $id;
                $this->functions[$id] = $node;
                $this->outer[$id] = $scope;
                $this->nodes[$id] = [];
            }

            foreach ($node->getSubNodeNames() as $subNodeName) {
                $this->index(
                    [$node->{$subNodeName}],
                    $node instanceof Node\Expr\Closure && $subNodeName === 'uses' ? $scope : $childScope,
                    $node,
                );
            }
        }
    }
}
