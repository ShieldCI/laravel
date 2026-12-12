<?php

declare(strict_types=1);

namespace ShieldCI\Analyzers\Security;

use PhpParser\Node;
use PhpParser\NodeFinder;
use ShieldCI\AnalyzersCore\Abstracts\AbstractFileAnalyzer;
use ShieldCI\AnalyzersCore\Contracts\ResultInterface;
use ShieldCI\AnalyzersCore\Enums\Category;
use ShieldCI\AnalyzersCore\Enums\Severity;
use ShieldCI\AnalyzersCore\Support\AstParser;
use ShieldCI\AnalyzersCore\Support\FileParser;
use ShieldCI\AnalyzersCore\ValueObjects\AnalyzerMetadata;
use ShieldCI\AnalyzersCore\ValueObjects\Issue;
use ShieldCI\Concerns\TracksImportedNames;
use ShieldCI\Support\EloquentModelDetector;
use ShieldCI\Support\EloquentModelHelper;
use ShieldCI\Support\FunctionScopeIndex;
use ShieldCI\Support\VendorClassLocator;

/**
 * Detects mass assignment vulnerabilities in Eloquent models.
 *
 * Checks for:
 * - Models with empty $guarded = []
 * - Models without $hidden attributes for sensitive data
 * - create() or update() with request()->all()
 * - fill(), or a model constructor, with unfiltered request data
 * - Query builder operations with request data
 * - Relationship operations (sync, attach, etc.) with unfiltered data
 * - Nested mass assignment patterns (dot notation)
 * - Relationship security (verifying related models have protection)
 */
class MassAssignmentAnalyzer extends AbstractFileAnalyzer
{
    use TracksImportedNames;

    /**
     * Dangerous Eloquent model static methods.
     */
    private const MODEL_STATIC_METHODS = [
        'create',
        'forceCreate',
        'firstOrCreate',
        'updateOrCreate',
        'firstOrNew',
        'make',
        'insert',
        'upsert',
        'insertOrIgnore',
    ];

    /**
     * Dangerous Eloquent model instance methods.
     */
    private const MODEL_INSTANCE_METHODS = [
        'fill',
        'forceFill',
        'update',
    ];

    /**
     * Dangerous query builder methods.
     */
    private const BUILDER_METHODS = [
        'update',
        'insert',
        'upsert',
        'insertOrIgnore',
        'insertUsing',
        'insertGetId',
        'updateOrInsert',
    ];

    /**
     * Request data retrieval methods that are dangerous (unfiltered).
     */
    private const REQUEST_DATA_METHODS = [
        'all',
        'input',
        'post',
        'get',
        'query',
        'json',
    ];

    /**
     * Laravel's default global facade aliases (Facade::defaultAliases()), less `Eloquent`,
     * which aliases Model itself.
     */
    private const FACADE_ALIASES = [
        'App', 'Arr', 'Artisan', 'Auth', 'Blade', 'Broadcast', 'Bus', 'Cache', 'Config',
        'Context', 'Cookie', 'Crypt', 'Date', 'DB', 'Event', 'File', 'Gate', 'Hash', 'Http',
        'Js', 'Lang', 'Log', 'Mail', 'Notification', 'Number', 'Password', 'Process', 'Queue',
        'RateLimiter', 'Redirect', 'Request', 'Response', 'Route', 'Schedule', 'Schema',
        'Session', 'Storage', 'Str', 'URL', 'Validator', 'View', 'Vite',
    ];

    /**
     * Functions whose result holds every key of each array they are given.
     */
    private const KEY_MERGING_FUNCTIONS = [
        'array_merge',
        'array_merge_recursive',
        'array_replace',
        'array_replace_recursive',
    ];

    /**
     * Request data methods using blacklist filtering (less safe than whitelist).
     *
     * These methods DO filter data, but use negative filtering (blacklist)
     * rather than positive filtering (whitelist). New fields are automatically
     * included, making them less safe than only() or validated().
     */
    private const BLACKLIST_REQUEST_METHODS = [
        'except',
    ];

    /**
     * Methods that fill relationship data with potentially unsafe input. Not detach(), which
     * only deletes pivot rows and sets no attribute, nor associate(), which sets one foreign
     * key from one value, nor dissociate(), which takes no argument.
     */
    private const RELATIONSHIP_FILL_METHODS = [
        'attach', 'sync', 'syncWithoutDetaching',
        'toggle', 'updateExistingPivot', 'syncWithPivotValues',
    ];

    /**
     * The request classes a receiver may be, lower-cased. A class whose short name ends in
     * `Request` counts as well.
     */
    private const REQUEST_CLASSES = [
        'illuminate\\http\\request',
        'symfony\\component\\httpfoundation\\request',
        'illuminate\\foundation\\http\\formrequest',
    ];

    /**
     * Namespaces and classes, lower-cased, that hold the request's input although none is named
     * a request: Symfony's HttpFoundation bags, Laravel's session, which keeps the previous
     * request's flashed input, Laravel's UriQueryString, and Livewire, whose Form objects hold
     * properties the client writes.
     */
    private const REQUEST_BEARING_NAMESPACES = [
        'symfony\\component\\httpfoundation\\',
        'illuminate\\session\\',
        'illuminate\\support\\uriquerystring',
        'livewire\\',
    ];

    /**
     * Laravel's outgoing HTTP client, lower-cased, whose classes are never the incoming request,
     * PendingRequest included.
     */
    private const HTTP_CLIENT_NAMESPACE = 'illuminate\\http\\client\\';

    /**
     * Laravel's collection, lower-cased, which collect() and its static constructors build.
     */
    private const COLLECTION_CLASS = 'illuminate\\support\\collection';

    /**
     * The Http facade, lower-cased, written as the facade or its global alias, whose static
     * calls build Laravel's HTTP client.
     */
    private const HTTP_FACADES = ['illuminate\\support\\facades\\http', 'http'];

    /**
     * Methods, lower-cased, that read a collection or an HTTP client response without changing
     * it and without calling back into the code. Called with literal arguments, they leave a
     * local variable holding what it was assigned.
     */
    private const READ_ONLY_METHODS = [
        'all', 'body', 'collect', 'count', 'except', 'failed', 'get', 'has', 'input', 'isempty',
        'isnotempty', 'json', 'jsonserialize', 'keys', 'object', 'ok', 'only', 'post', 'query',
        'status', 'successful', 'toarray', 'tojson', 'values',
    ];

    /**
     * HTTP client methods, lower-cased, that may take a callable, which a variable, a string or
     * an array argument may name: their arguments must be numbers or constants for an HTTP
     * client chain to be proven.
     */
    private const CALLBACK_CHAIN_METHODS = [
        'async', 'beforesending', 'macro', 'otherwise', 'pipe', 'pool', 'retry', 'tap', 'then',
        'throw', 'throwif', 'throwunless', 'unless', 'when', 'withmiddleware',
        'withrequestmiddleware', 'withresponsemiddleware',
    ];

    /**
     * Sinks, lower-cased, whose array argument is a list of rows rather than one record, so an
     * element under a literal key is a whole row, not a fixed column.
     */
    private const ROW_LIST_METHODS = ['insert', 'insertgetid', 'insertorignore', 'upsert'];

    /**
     * Functions of PHP's own, lower-cased, that call back into the code they are given, so
     * they are never pure whatever family they belong to.
     */
    private const CALLBACK_FUNCTIONS = [
        'array_all', 'array_any', 'array_filter', 'array_find', 'array_find_key', 'array_map',
        'array_reduce', 'array_walk', 'array_walk_recursive',
    ];

    /**
     * Functions of PHP's own, lower-cased, that only compute a value from their arguments,
     * beside the array_, str_ and mb_ families.
     */
    private const PURE_INTERNAL_FUNCTIONS = [
        'abs', 'base64_decode', 'base64_encode', 'boolval', 'ceil', 'count', 'date', 'explode',
        'floatval', 'floor', 'hash', 'implode', 'in_array', 'intval', 'is_array', 'is_numeric',
        'is_string', 'join', 'json_decode', 'json_encode', 'lcfirst', 'ltrim', 'max', 'md5', 'min',
        'number_format', 'range', 'round', 'rtrim', 'sha1', 'sprintf', 'strlen', 'strpos',
        'strrpos', 'strstr', 'strtolower', 'strtoupper', 'strval', 'substr', 'time', 'trim',
        'ucfirst', 'ucwords', 'uniqid', 'vsprintf',
    ];

    /**
     * Helpers, lower-cased, that never return the request whatever they are given, beside PHP's
     * own functions. Not session(), which holds the previous request's flashed input.
     */
    private const NON_REQUEST_HELPERS = ['cache', 'config'];

    /**
     * How many classes of an `extends` chain chainProvablyAvoidsRequest() reads before giving up.
     */
    private const MAX_CHAIN_LENGTH = 32;

    /**
     * Declared scalar types, which hold no object, so never the request. Not `array`,
     * `iterable` or `mixed`, which may carry the request's input from the caller.
     */
    private const OBJECTLESS_TYPES = ['string', 'int', 'float', 'bool', 'null', 'false', 'true'];

    /**
     * Sensitive fields that should be hidden from JSON serialization.
     *
     * These fields contain sensitive data that should never be exposed
     * in API responses or JSON output.
     */
    private const SENSITIVE_FIELDS = [
        'password',
        'password_hash',
        'remember_token',
        'api_token',
        'secret',
        'two_factor_secret',
        'two_factor_recovery_codes',
    ];

    /**
     * Built on first use by isProjectModelReference(), so it is fresh for each analyzer.
     */
    private ?EloquentModelDetector $referenceModelDetector = null;

    /**
     * The file indexReferences() last indexed, and the fully qualified name each class
     * reference in it resolves to, keyed by the spl_object_id() of the Name node.
     *
     * @var array<int, Node>
     */
    private array $indexedAst = [];

    /** @var array<int, string> */
    private array $resolvedReferences = [];

    /**
     * declarationsIn() results, per parsed file: keyed by the file's first node, which the
     * parser's cache keeps alive for as long as the file's AST is reused.
     *
     * @var \WeakMap<Node, array<string, array{Node\Stmt\Class_, \Closure(Node\Name): string}>>|null
     */
    private ?\WeakMap $declarationsByFile = null;

    /**
     * Built on first use by vendorLocator(), so it is fresh for each run.
     */
    private ?VendorClassLocator $vendorClassLocator = null;

    /**
     * How many times traitWithItsTraits() has stopped at the depth limit, so an answer that
     * depended on it is not memoized.
     */
    private int $traitDepthCuts = 0;

    /**
     * traitWithItsTraits() answers, keyed by trait name as written.
     *
     * @var array<string, array{list<Node\Stmt\Trait_>, int}|null>
     */
    private array $traitClosures = [];

    /**
     * chainProvablyAvoidsRequest() verdicts, keyed by class as written.
     *
     * @var array<string, bool>
     */
    private array $chainVerdicts = [];

    /**
     * The file runAnalysis() is reading, and the scope index built for it on first use.
     *
     * @var array<int, Node>
     */
    private array $currentAst = [];

    /** @var array<int, Node> */
    private array $scopeIndexedAst = [];

    private ?FunctionScopeIndex $scopeIndex = null;

    /**
     * scopeMayWriteAnyVariable() answers by scope, drawn from the current scope index and cleared
     * with it.
     *
     * @var array<int, bool>
     */
    private array $scopeWildcards = [];

    /**
     * occurrenceScan() answers by scope, name and mode, cleared with the scope index.
     *
     * @var array<string, array{list<Node\Expr>, list<Node\Expr\Variable>, int, int}|null>
     */
    private array $occurrenceScans = [];

    /**
     * What the single assignment of a local variable is, by scope and name, as
     * isProvablyNotTheRequest() classifies it, cleared with the scope index.
     *
     * @var array<string, 'open'|'new'|'unproven'>
     */
    private array $assignedKinds = [];

    /**
     * fileGlobalNames() for the current file; false until read.
     *
     * @var array<string, true>|false|null
     */
    private array|false|null $fileGlobals = false;

    public function __construct(
        private AstParser $parser
    ) {}

    protected function metadata(): AnalyzerMetadata
    {
        return new AnalyzerMetadata(
            id: 'mass-assignment-vulnerabilities',
            name: 'Mass Assignment Vulnerabilities Analyzer',
            description: 'Detects mass assignment vulnerabilities in Eloquent models and query builders',
            category: Category::Security,
            severity: Severity::Critical,
            tags: ['mass-assignment', 'eloquent', 'security', 'models', 'sql-injection'],
            timeToFix: 25
        );
    }

    public function shouldRun(): bool
    {
        $files = $this->getPhpFiles();

        return ! empty($files);
    }

    public function getSkipReason(): string
    {
        return 'No PHP files found to analyze';
    }

    protected function runAnalysis(): ResultInterface
    {
        // A cached analyzer instance runs again; nothing read last run may answer for this one.
        $this->referenceModelDetector = null;
        $this->indexedAst = [];
        $this->resolvedReferences = [];
        $this->declarationsByFile = null;
        $this->vendorClassLocator = null;
        $this->chainVerdicts = [];
        $this->traitClosures = [];
        $this->currentAst = [];
        $this->scopeIndexedAst = [];
        $this->scopeIndex = null;
        $this->scopeWildcards = [];
        $this->occurrenceScans = [];
        $this->assignedKinds = [];
        $this->fileGlobals = false;

        $issues = [];
        $detector = new EloquentModelDetector($this->parser);

        foreach ($this->getPhpFiles() as $file) {
            $ast = $this->parser->parseFile($file);
            if (empty($ast)) {
                continue;
            }

            $this->currentAst = $ast;

            // Check models for proper protection
            $classes = $this->parser->findClasses($ast);
            foreach ($classes as $class) {
                if ($detector->isModel($class, $ast, $this->getBasePath())) {
                    // Resolve attribute names through the imports in effect at this class, so
                    // an aliased #[Fillable] is Laravel's and an App\Attributes\Fillable is not.
                    $this->startTrackingImports();
                    $this->trackImportsUntil($ast, $class);

                    // Bound to this file's table: the protection check fills the table again
                    // for each parent file it reads.
                    $resolve = $this->currentClassResolver();

                    $this->checkModelProtection($file, $class, $ast, $resolve, $detector, $issues);
                    $this->checkHiddenAttributes($file, $class, $resolve, $issues);
                    $this->checkRelationshipSecurity($file, $class, $issues);
                }
            }

            // Check for dangerous method calls with request data
            $this->checkDangerousMethodCalls($file, $ast, $issues);

            // Check for dangerous query builder calls
            $this->checkQueryBuilderCalls($file, $ast, $issues);

            // Check for dangerous relationship operations
            $this->checkRelationshipOperations($file, $ast, $issues);

            // Check for nested mass assignment
            $this->checkNestedMassAssignment($file, $ast, $issues);
        }

        $summary = empty($issues)
            ? 'No mass assignment vulnerabilities detected'
            : sprintf('Found %d potential mass assignment vulnerabilit%s', count($issues), count($issues) === 1 ? 'y' : 'ies');

        return $this->resultBySeverity($summary, $issues);
    }

    /**
     * Base classes that leave every Model default in place: Model itself, Authenticatable,
     * which adds nothing to it, and `Eloquent`, Laravel's default global alias of Model.
     */
    private const MODEL_BASES = [
        'Illuminate\\Database\\Eloquent\\Model',
        'Illuminate\\Foundation\\Auth\\User',
        'Eloquent',
    ];

    /**
     * Base classes that change only `$guarded`, to `[]`, and keep Model's `$hidden` and
     * `$visible` defaults.
     */
    private const PIVOT_BASES = [
        'Illuminate\\Database\\Eloquent\\Relations\\Pivot',
        'Illuminate\\Database\\Eloquent\\Relations\\MorphPivot',
    ];

    /**
     * Check whether the model opens every attribute to mass assignment, with `$guarded = []`
     * or, while the property keeps its default, with `#[Unguarded]` or `#[Guarded([])]`.
     *
     * A model that declares none of these is not reported. One extending Model inherits
     * `$guarded = ['*']` and is totally guarded; Pivot and MorphPivot declare `$guarded = []`
     * on purpose, for the pivot rows Eloquent writes itself.
     *
     * A class extending Pivot or MorphPivot directly is not reported for `$guarded = []`: it
     * restates the parent's own default, and a Pivot that declares nothing behaves the same.
     *
     * A model that lists fillable columns is not reported either: fill() keeps only those
     * columns whatever $guarded says. That includes columns it inherits from a project
     * ancestor's `$fillable` or `#[Fillable]`, and a model under a project base that extends
     * Pivot or MorphPivot is exempt as a direct child of either is.
     *
     * @param  array<Node>  $ast  AST of the file declaring the model
     * @param  \Closure(Node\Name): string  $resolve  The fully qualified name a reference resolves to
     * @param  array<int, Issue>  &$issues
     */
    private function checkModelProtection(string $file, Node\Stmt\Class_ $class, array $ast, \Closure $resolve, EloquentModelDetector $detector, array &$issues): void
    {
        $parentKind = $this->parentKind($class, $resolve);

        // A $fillable entry that cannot be read, such as another class's constant, still lists
        // columns; only their names are unknown.
        if ($parentKind === 'pivot'
            || EloquentModelHelper::fillablePropertyListsColumns($class, $resolve) === true
            || EloquentModelHelper::fillableAttributeListsColumns($class, $resolve) === true) {
            return;
        }

        $hasEmptyGuarded = false;
        // GuardsAttributes applies #[Unguarded]/#[Guarded] only while $guarded is still ['*'].
        $attributesApply = true;

        foreach ($class->stmts as $stmt) {
            if ($stmt instanceof Node\Stmt\Property) {
                foreach ($stmt->props as $prop) {
                    if ($prop->name->toString() !== 'guarded') {
                        continue;
                    }

                    // An empty list, written out or held in a constant the model declares,
                    // guards nothing.
                    if ($prop->default !== null
                        && EloquentModelHelper::guardedPropertyListsColumns($class, $resolve) === false) {
                        $hasEmptyGuarded = true;
                    }

                    if (! $this->isWildcardArray($prop->default)) {
                        $attributesApply = false;
                    }
                }
            }
        }

        $modelName = $class->name ? $class->name->toString() : 'Unknown';

        // Issue if guarded is empty array (allows all)
        if ($hasEmptyGuarded) {
            if ($parentKind === null && $this->ancestorsExemptEmptyGuarded($class, $ast, $resolve, $detector)) {
                return;
            }

            $issues[] = $this->createIssueWithSnippet(
                message: "Model '{$modelName}' has \$guarded = [] which allows mass assignment of all attributes",
                filePath: $file,
                lineNumber: $class->getLine(),
                severity: Severity::Critical,
                recommendation: 'Either specify which attributes are fillable, or set guarded to a wildcard to deny all attributes by default.',
                metadata: [
                    'model' => $modelName,
                    'issue_type' => 'empty_guarded_array',
                ]
            );

            return;
        }

        // The attribute only replaces a $guarded that is still ['*'], which an unread parent
        // or a Pivot's own [] may not be.
        $attribute = $attributesApply && $parentKind === 'model'
            ? EloquentModelHelper::unguardingAttribute($class, $resolve)
            : null;

        if ($attribute !== null) {
            $writtenAs = $attribute === 'Unguarded' ? '#[Unguarded]' : '#[Guarded([])]';

            $issues[] = $this->createIssueWithSnippet(
                message: "Model '{$modelName}' has {$writtenAs} which allows mass assignment of all attributes",
                filePath: $file,
                lineNumber: $class->getLine(),
                severity: Severity::Critical,
                recommendation: 'Remove the attribute and either specify which attributes are fillable, or leave guarded at its wildcard default to deny all attributes.',
                metadata: [
                    'model' => $modelName,
                    'issue_type' => 'empty_guarded_array',
                    'attribute' => $attribute,
                ]
            );
        }
    }

    /**
     * True for an array literal equal to `['*']`, the value Eloquent's own `$guarded` default
     * holds, including the `[0 => '*']` spelling.
     */
    private function isWildcardArray(?Node\Expr $expr): bool
    {
        if (! $expr instanceof Node\Expr\Array_ || count($expr->items) !== 1) {
            return false;
        }

        $item = $expr->items[0];
        if (! $item instanceof Node\Expr\ArrayItem || $item->byRef || $item->unpack) {
            return false;
        }

        $keyIsZero = $item->key === null
            || ($item->key instanceof Node\Scalar\Int_ && $item->key->value === 0)
            || ($item->key instanceof Node\Scalar\String_ && $item->key->value === '0');

        return $keyIsZero && $item->value instanceof Node\Scalar\String_ && $item->value->value === '*';
    }

    /**
     * Which defaults the model inherits for what it does not override: `model` when it extends
     * Model, Authenticatable or the global `Eloquent` alias directly, `pivot` when it extends
     * Pivot or MorphPivot directly, null for any other parent.
     *
     * The model's own configuration is authoritative only for what it overrides. A `pivot`
     * keeps Model's `$hidden` and `$visible` defaults but has `$guarded = []` of its own. A
     * project base class may declare anything, and this analyzer does not read its file, so a
     * finding whose truth turns on an inherited value is not made under one: the attribute
     * form of the unguarded finding, which needs an inherited `$guarded = ['*']` and so a
     * `model` parent, and the missing-`$hidden` finding, which a parent's `$hidden` or
     * `$visible` may answer. What the model declares as a property itself, `$guarded = []` or
     * a `$hidden` list that replaces the parent's, is still reported.
     *
     * @param  \Closure(Node\Name): string  $resolve
     * @return 'model'|'pivot'|null
     */
    private function parentKind(Node\Stmt\Class_ $class, \Closure $resolve): ?string
    {
        if ($class->extends === null) {
            return null;
        }

        return $this->baseKind($resolve($class->extends));
    }

    /**
     * `model` or `pivot` when the fully qualified name is one of those Eloquent bases, null
     * for any other class.
     *
     * @return 'model'|'pivot'|null
     */
    private function baseKind(string $fqn): ?string
    {
        foreach (['model' => self::MODEL_BASES, 'pivot' => self::PIVOT_BASES] as $kind => $bases) {
            foreach ($bases as $base) {
                if (strcasecmp($fqn, $base) === 0) {
                    return $kind;
                }
            }
        }

        return null;
    }

    /**
     * True if the model's project ancestors exempt its own `$guarded = []`: one provably gives
     * it a fillable list that the model and every class between them leave in place, or the
     * chain ends at Pivot or MorphPivot, whose own `$guarded = []` the model only restates, as
     * a direct child of either does.
     *
     * `$fillable` and `#[Fillable]` are inherited separately and both apply: the nearest
     * class declaring the property decides the property, as PHP inheritance does, and the
     * nearest class carrying the attribute decides the attribute, as resolveClassAttribute()
     * does before GuardsAttributes merges it into the property. A parent declared in the
     * file being read is found there before its own file is looked for. An ancestor that
     * cannot be found or parsed, or a chain that loops, ends the walk with nothing exempted.
     *
     * @param  array<Node>  $ast  AST of the file declaring the model
     * @param  \Closure(Node\Name): string  $resolve  The fully qualified name a reference resolves to in the model's file
     */
    private function ancestorsExemptEmptyGuarded(Node\Stmt\Class_ $class, array $ast, \Closure $resolve, EloquentModelDetector $detector): bool
    {
        $propertyDecided = EloquentModelHelper::fillablePropertyListsColumns($class, $resolve) !== null;
        $attributeDecided = EloquentModelHelper::fillableAttributeListsColumns($class, $resolve) !== null;
        $visited = [];

        while ($class->extends !== null) {
            $parentFqn = $resolve($class->extends);
            $key = strtolower($parentFqn);
            $baseKind = $this->baseKind($parentFqn);

            if ($baseKind !== null || isset($visited[$key])) {
                return $baseKind === 'pivot';
            }

            $visited[$key] = true;
            $found = $this->declarationsIn($ast)[$key] ?? null;

            if ($found === null) {
                $located = $detector->findProjectClass($parentFqn, $this->getBasePath());
                if ($located === null) {
                    return false;
                }

                $ast = $located[1];
                $found = [$located[0], $this->resolverFor($located[0], $ast)];
            }

            [$class, $resolve] = $found;

            if (! $propertyDecided) {
                $lists = EloquentModelHelper::fillablePropertyListsColumns($class, $resolve);
                if ($lists === true) {
                    return true;
                }
                $propertyDecided = $lists !== null;
            }

            if (! $attributeDecided) {
                $lists = EloquentModelHelper::fillableAttributeListsColumns($class, $resolve);
                if ($lists === true) {
                    return true;
                }
                $attributeDecided = $lists !== null;
            }
        }

        return false;
    }

    /**
     * Every named class a file declares, keyed by its lower-cased fully qualified name, with a
     * resolver for the names written in it. Built once per parsed file, since the walk up the
     * ancestors asks of the same file for each of its models.
     *
     * @param  array<Node>  $ast
     * @return array<string, array{Node\Stmt\Class_, \Closure(Node\Name): string}>
     */
    private function declarationsIn(array $ast): array
    {
        $key = $ast[0] ?? null;
        if ($key === null) {
            return [];
        }

        $cache = $this->declarationsByFile ??= new \WeakMap;
        if (isset($cache[$key])) {
            return $cache[$key];
        }

        $declarations = [];
        foreach ($this->parser->findClasses($ast) as $class) {
            $this->startTrackingImports();
            $this->trackImportsUntil($ast, $class);

            $fqn = $this->declarationFqn($class);
            if ($fqn !== null) {
                $declarations[strtolower($fqn)] ??= [$class, $this->currentClassResolver()];
            }
        }

        $cache[$key] = $declarations;

        return $declarations;
    }

    /**
     * The resolver for names written in $class, taken from its file's declarations when the
     * class is among them, built for it otherwise.
     *
     * @param  array<Node>  $ast  AST of the file declaring $class
     * @return \Closure(Node\Name): string
     */
    private function resolverFor(Node\Stmt\Class_ $class, array $ast): \Closure
    {
        foreach ($this->declarationsIn($ast) as [$declared, $resolve]) {
            if ($declared === $class) {
                return $resolve;
            }
        }

        $this->startTrackingImports();
        $this->trackImportsUntil($ast, $class);

        return $this->currentClassResolver();
    }

    /**
     * True if the class body declares the named property itself.
     */
    private function declaresProperty(Node\Stmt\Class_ $class, string $name): bool
    {
        foreach ($class->getProperties() as $property) {
            foreach ($property->props as $prop) {
                if ($prop->name->toString() === $name) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Check for dangerous Eloquent method calls with request data.
     *
     * @param  array<int, Node>  $ast
     * @param  array<int, Issue>  &$issues
     */
    private function checkDangerousMethodCalls(string $file, array $ast, array &$issues): void
    {
        $this->indexReferences($ast);

        // Check static method calls (e.g., User::create())
        foreach (self::MODEL_STATIC_METHODS as $method) {
            $calls = $this->findStaticMethodCalls($ast, $method);

            foreach ($calls as $call) {
                // A facade is never a model, whatever name it is written under:
                // Validator::make() and View::make() take request data by design.
                if ($call->class instanceof Node\Name && $this->isFacadeReference($call->class)) {
                    continue;
                }

                // A class resolved to a project model is checked whatever its short name, so
                // App\Models\Calendar\Event is not taken for the Event facade. Otherwise only
                // check it if it's likely a model class to avoid false positives
                if (($call->class instanceof Node\Name && $this->isProjectModelReference($call->class))
                    || $this->isLikelyModelClass($call, $file)) {
                    $this->checkCallForRequestData($call, $method, 'static', $file, $issues);
                }
            }
        }

        // Check instance method calls (e.g., $model->update())
        foreach (self::MODEL_INSTANCE_METHODS as $method) {
            $calls = $this->parser->findMethodCalls($ast, $method);

            foreach ($calls as $call) {
                if ($call instanceof Node\Expr\MethodCall) {
                    // Skip if this is already being handled by query builder check
                    // e.g., User::where()->update() should be handled by builder check, not instance check
                    if ($this->isQueryBuilderCall($call, $file)) {
                        continue; // Already handled by checkQueryBuilderCalls
                    }

                    $this->checkCallForRequestData($call, $method, 'instance', $file, $issues);
                }
            }
        }

        // Model::__construct() passes its argument to fill(), so `new User($data)` mass-assigns
        // like `User::make($data)`. Only a class resolved to a project model counts, since
        // `new` builds DTOs, exceptions and SDK objects far more often than models.
        foreach ($this->parser->findNodes($ast, Node\Expr\New_::class) as $new) {
            if (! $new instanceof Node\Expr\New_ || ! $new->class instanceof Node\Name || empty($new->args)) {
                continue;
            }

            if ($this->isProjectModelReference($new->class)) {
                $this->checkCallForRequestData($new, "new {$new->class->toString()}", 'constructor', $file, $issues);
            }
        }
    }

    /**
     * Resolve every class reference of a `new` or a static call in the file, in one forward
     * pass that tracks imports as PHP reads them, so a `use` applies from its own position
     * and a namespace's imports end with it.
     *
     * Fully qualified names need no table and are not indexed. Repeated calls for the file
     * already indexed are free.
     *
     * @param  array<int, Node>  $ast
     */
    private function indexReferences(array $ast): void
    {
        if ($ast === $this->indexedAst) {
            return;
        }

        $this->indexedAst = $ast;
        $this->resolvedReferences = [];
        $this->startTrackingImports();
        $this->indexReferencesIn($ast, new NodeFinder);
    }

    /**
     * @param  array<int, Node>  $stmts
     */
    private function indexReferencesIn(array $stmts, NodeFinder $finder): void
    {
        foreach ($stmts as $stmt) {
            $this->trackImports($stmt);

            if ($stmt instanceof Node\Stmt\Namespace_) {
                $this->indexReferencesIn($stmt->stmts, $finder);

                continue;
            }

            $references = $finder->find($stmt, static fn (Node $node): bool => ($node instanceof Node\Expr\New_ || $node instanceof Node\Expr\StaticCall)
                && $node->class instanceof Node\Name
                && ! $node->class instanceof Node\Name\FullyQualified);

            foreach ($references as $reference) {
                if (($reference instanceof Node\Expr\New_ || $reference instanceof Node\Expr\StaticCall) && $reference->class instanceof Node\Name) {
                    $this->resolvedReferences[spl_object_id($reference->class)] = $this->resolvedClassFqn($reference->class);
                }
            }
        }
    }

    /**
     * The fully qualified name a class reference resolves to, through the imports in effect
     * where the file writes it, as indexReferences() recorded it.
     */
    private function resolveReference(Node\Name $class): string
    {
        if ($class instanceof Node\Name\FullyQualified) {
            return $class->toString();
        }

        return $this->resolvedReferences[spl_object_id($class)] ?? $class->toString();
    }

    /**
     * True when a class reference resolves to an App\ class whose declaration under app/
     * provably extends an Eloquent model.
     *
     * Stricter than isLikelyModelClass(), which assumes an unknown class is a model: a
     * vendor class under a Models namespace, a helper beside the models, or a class in a
     * Models namespace extending another framework's base is not one.
     */
    private function isProjectModelReference(Node\Name $class): bool
    {
        $fqn = $this->resolveReference($class);

        if (! str_starts_with($fqn, 'App\\')) {
            return false;
        }

        $this->referenceModelDetector ??= new EloquentModelDetector($this->parser);

        return $this->referenceModelDetector->provablyExtendsModel($fqn, $this->getBasePath());
    }

    /**
     * True when a class reference resolves to a Laravel facade: a class under
     * Illuminate\Support\Facades, or one of Laravel's global facade aliases written as such.
     * Compared without case, as PHP compares class names.
     */
    private function isFacadeReference(Node\Name $class): bool
    {
        $fqn = strtolower($this->resolveReference($class));

        return str_starts_with($fqn, 'illuminate\\support\\facades\\')
            || in_array($fqn, array_map(strtolower(...), self::FACADE_ALIASES), true);
    }

    /**
     * Check if a static call is likely on an Eloquent model.
     *
     * This reduces false positives by filtering out service classes, factories, etc.
     * that might have create() methods but aren't Eloquent models.
     */
    private function isLikelyModelClass(Node\Expr\StaticCall $call, string $file): bool
    {
        if (! $call->class instanceof Node\Name) {
            return false;
        }

        $className = $call->class->toString();

        // Handle fully-qualified class names like \App\Models\User
        if (str_starts_with($className, '\\')) {
            // Remove leading backslash for checking
            $normalizedClassName = ltrim($className, '\\');

            // Check if it's in App\Models namespace
            if (str_starts_with($normalizedClassName, 'App\\Models\\') ||
                str_starts_with($normalizedClassName, 'App\\Model\\')) {
                return true;
            }

            // Check if it matches common model namespaces
            if (str_contains($normalizedClassName, '\\Models\\') ||
                str_contains($normalizedClassName, '\\Model\\')) {
                return true;
            }
        }

        // For unqualified names, check if the model exists in app/Models
        $modelsPath = $this->getBasePath().DIRECTORY_SEPARATOR.'app'.DIRECTORY_SEPARATOR.'Models';
        $modelFile = $modelsPath.DIRECTORY_SEPARATOR.$className.'.php';

        if (file_exists($modelFile)) {
            return true;
        }

        // Check if the file has a use statement importing this class from Models namespace
        $content = FileParser::readFile($file);
        if ($content !== null) {
            $quotedClassName = preg_quote($className, '/');

            // Match: use App\Models\ClassName;
            if (preg_match('/use\s+App\\\\Models\\\\'.$quotedClassName.'\s*;/i', $content)) {
                return true;
            }

            // Match: use App\Model\ClassName;
            if (preg_match('/use\s+App\\\\Model\\\\'.$quotedClassName.'\s*;/i', $content)) {
                return true;
            }

            // Match any namespace with Models in it
            if (preg_match('/use\s+[\w\\\\]+\\\\Models\\\\'.$quotedClassName.'\s*;/i', $content)) {
                return true;
            }
        }

        // Check if the file has a use statement importing from known non-model namespaces
        if ($content !== null) {
            // Match use statements for common non-model namespaces
            $nonModelNamespacePatterns = [
                '/use\s+App\\\\Services\\\\'.$quotedClassName.'\s*;/i',
                '/use\s+App\\\\Repositories\\\\'.$quotedClassName.'\s*;/i',
                '/use\s+App\\\\Actions\\\\'.$quotedClassName.'\s*;/i',
                '/use\s+App\\\\Jobs\\\\'.$quotedClassName.'\s*;/i',
                '/use\s+App\\\\Handlers\\\\'.$quotedClassName.'\s*;/i',
                '/use\s+App\\\\Helpers\\\\'.$quotedClassName.'\s*;/i',
                '/use\s+App\\\\Support\\\\'.$quotedClassName.'\s*;/i',
                '/use\s+App\\\\Models\\\\Scopes\\\\'.$quotedClassName.'\s*;/i',
                '/use\s+App\\\\Models\\\\Observers\\\\'.$quotedClassName.'\s*;/i',
                '/use\s+App\\\\Models\\\\Casts\\\\'.$quotedClassName.'\s*;/i',
                '/use\s+App\\\\Models\\\\Collections\\\\'.$quotedClassName.'\s*;/i',
                '/use\s+[\w\\\\]+\\\\Services\\\\'.$quotedClassName.'\s*;/i',
                '/use\s+[\w\\\\]+\\\\Repositories\\\\'.$quotedClassName.'\s*;/i',
            ];

            foreach ($nonModelNamespacePatterns as $pattern) {
                if (preg_match($pattern, $content)) {
                    return false;
                }
            }
        }

        // Check if class name follows common non-model naming patterns
        // Services, Repositories, Jobs, etc. are unlikely to be models
        $nonModelSuffixes = [
            'Service',
            'Repository',
            'Action',
            'Job',
            'Handler',
            'Helper',
            'Facade',
            'Provider',
            'Middleware',
            'Command',
            'Rule',
            'Policy',
            'Resource',
            'Request',
            'Controller',
            'Scope',
            'Observer',
            'Cast',
            'Collection',
        ];

        foreach ($nonModelSuffixes as $suffix) {
            if (str_ends_with($className, $suffix)) {
                return false;
            }
        }

        // If we can't determine it's NOT a model, be conservative and check it
        // This ensures we don't miss actual models while reducing obvious false positives
        // Only skip if it's clearly a known non-model class
        $nonModelPatterns = [
            'DB',
            'Cache',
            'Session',
            'Auth',
            'Hash',
            'Crypt',
            'Storage',
            'File',
            'Queue',
            'Event',
            'Mail',
            'Notification',
            'Log',
            'Validator',
            'Factory',
            'Seeder',
        ];

        if (in_array($className, $nonModelPatterns, true)) {
            return false;
        }

        // Default to true for unknown classes to avoid missing models
        // Better to have occasional false positive than miss actual vulnerabilities
        return true;
    }

    /**
     * Check for dangerous query builder calls with request data.
     *
     * @param  array<int, Node>  $ast
     * @param  array<int, Issue>  &$issues
     */
    private function checkQueryBuilderCalls(string $file, array $ast, array &$issues): void
    {
        $this->indexReferences($ast);

        // An Eloquent builder also has the model's creating methods: User::query()->create().
        // Those need the chain to start on a project model, since the root class of a chain
        // is otherwise assumed to be a model when nothing says it is not.
        $creatingMethods = array_diff(self::MODEL_STATIC_METHODS, self::BUILDER_METHODS);

        foreach (array_unique([...self::BUILDER_METHODS, ...self::MODEL_STATIC_METHODS]) as $method) {
            // Find all method calls with this name
            $calls = $this->parser->findMethodCalls($ast, $method);

            foreach ($calls as $call) {
                // Check if it's called on a query builder
                if (! $call instanceof Node\Expr\MethodCall || ! $this->isQueryBuilderCall($call, $file)) {
                    continue;
                }

                if (in_array($method, $creatingMethods, true) && ! $this->chainStartsOnProjectModel($call)) {
                    continue;
                }

                $this->checkCallForRequestData($call, $method, 'builder', $file, $issues);
            }
        }
    }

    /**
     * True when the static call a method chain starts from is on a project model, as in
     * User::where(...)->create().
     */
    private function chainStartsOnProjectModel(Node\Expr\MethodCall $call): bool
    {
        $root = $call->var;

        while ($root instanceof Node\Expr\MethodCall) {
            $root = $root->var;
        }

        return $root instanceof Node\Expr\StaticCall
            && $root->class instanceof Node\Name
            && $this->isProjectModelReference($root->class);
    }

    /**
     * Find static method calls in AST.
     *
     * @param  array<int, Node>  $ast
     * @return array<int, Node\Expr\StaticCall>
     */
    private function findStaticMethodCalls(array $ast, string $methodName): array
    {
        $calls = [];

        $traverse = function (array $nodes) use (&$traverse, &$calls, $methodName): void {
            foreach ($nodes as $node) {
                // Sub-node arrays can hold null slots (e.g. skipped destructuring
                // targets: [, , $x] = ...), which must not reach getSubNodeNames().
                if (! $node instanceof Node) {
                    continue;
                }

                if ($node instanceof Node\Expr\StaticCall) {
                    if ($node->name instanceof Node\Identifier && $node->name->toString() === $methodName) {
                        $calls[] = $node;
                    }
                }

                // Recursively traverse child nodes
                foreach ($node->getSubNodeNames() as $subNodeName) {
                    $subNode = $node->$subNodeName;
                    if (is_array($subNode)) {
                        $traverse($subNode);
                    } elseif ($subNode instanceof Node) {
                        $traverse([$subNode]);
                    }
                }
            }
        };

        $traverse($ast);

        return $calls;
    }

    /**
     * Check if a method call is on a query builder.
     *
     * Detects:
     * - DB::table()->update()
     * - User::query()->update()
     * - User::where()->update()
     * - User::whereIn()->orderBy()->update()
     */
    private function isQueryBuilderCall(Node\Expr\MethodCall $call, string $file): bool
    {
        return $this->isQueryBuilderChain($call->var, $file);
    }

    /**
     * Recursively check if a node represents a query builder chain.
     *
     * This traverses the method chain to detect query builder origins:
     * - Static calls to Model classes with query builder methods
     * - DB facade calls
     * - Common query builder method chains
     *
     * @param  string  $file  The file being analyzed (for model verification)
     */
    private function isQueryBuilderChain(Node\Expr $node, string $file = ''): bool
    {
        // Check if called on DB facade
        if ($node instanceof Node\Expr\StaticCall) {
            if ($node->class instanceof Node\Name) {
                $className = $node->class->toString();
                if ($className === 'DB' || str_ends_with($className, '\\DB')) {
                    return true;
                }
            }

            // Check if it's a static call to a query builder method on a model
            // e.g., User::where(), User::whereIn(), User::find()
            if ($node->name instanceof Node\Identifier) {
                $methodName = $node->name->toString();
                if ($this->isQueryBuilderMethod($methodName)) {
                    // IMPORTANT: Verify this is actually a model class to avoid false positives
                    // SomeService::where() should NOT be treated as a query builder. A class
                    // resolved to a project model counts whatever its short name.
                    if (($node->class instanceof Node\Name && $this->isProjectModelReference($node->class))
                        || $this->isLikelyModelClass($node, $file)) {
                        return true;
                    }
                }
            }
        }

        // Check if it's a method call in a chain
        if ($node instanceof Node\Expr\MethodCall) {
            if ($node->name instanceof Node\Identifier) {
                $methodName = $node->name->toString();

                // If it's a known query builder method, recursively check the chain
                if ($this->isQueryBuilderMethod($methodName)) {
                    return $this->isQueryBuilderChain($node->var, $file);
                }
            }
        }

        return false;
    }

    /**
     * Check if a method name is a query builder method.
     *
     * These methods return a query builder instance and can be chained.
     */
    private function isQueryBuilderMethod(string $methodName): bool
    {
        $queryBuilderMethods = [
            // Query builder initiators
            'query',
            'table',
            'newQuery',

            // Where clauses
            'where',
            'whereIn',
            'whereNotIn',
            'whereBetween',
            'whereNotBetween',
            'whereNull',
            'whereNotNull',
            'whereDate',
            'whereMonth',
            'whereDay',
            'whereYear',
            'whereTime',
            'whereColumn',
            'whereExists',
            'whereNotExists',
            'whereRaw',
            'orWhere',
            'orWhereIn',
            'orWhereNotIn',
            'orWhereBetween',
            'orWhereNotBetween',
            'orWhereNull',
            'orWhereNotNull',

            // Joins
            'join',
            'leftJoin',
            'rightJoin',
            'crossJoin',
            'joinSub',
            'leftJoinSub',
            'rightJoinSub',

            // Ordering and grouping
            'orderBy',
            'orderByDesc',
            'orderByRaw',
            'groupBy',
            'groupByRaw',
            'having',
            'havingRaw',
            'orHaving',
            'orHavingRaw',

            // Limiting
            'limit',
            'offset',
            'skip',
            'take',
            'forPage',

            // Selects
            'select',
            'selectRaw',
            'selectSub',
            'addSelect',
            'distinct',

            // Locking
            'lockForUpdate',
            'sharedLock',

            // Other common methods
            'with',
            'withCount',
            'withTrashed',
            'onlyTrashed',
            'latest',
            'oldest',
            'when',
            'unless',
        ];

        return in_array($methodName, $queryBuilderMethods, true);
    }

    /**
     * Check if a call contains request data in its arguments.
     *
     * @param  array<int, Issue>  $issues
     */
    private function checkCallForRequestData(
        Node\Expr\MethodCall|Node\Expr\StaticCall|Node\Expr\New_ $call,
        string $method,
        string $callType,
        string $file,
        array &$issues
    ): void {
        if (empty($call->args)) {
            return;
        }

        $values = [];

        foreach ($call->args as $arg) {
            // First-class callable syntax (foo(...)) yields a VariadicPlaceholder
            // rather than an Arg, which has no ->value to inspect.
            if (! $arg instanceof Node\Arg) {
                continue;
            }

            // A column set fixed by literal keys cannot mass-assign
            // attacker-chosen columns, wherever its values come from.
            if ($this->isClosedLiteralKeyArray($arg->value)) {
                continue;
            }

            $values[] = $arg->value;
        }

        $callTypeLabel = match ($callType) {
            'static' => 'Static call to',
            'instance' => 'Instance call to',
            'builder' => 'Query builder call to',
            default => 'Call to',
        };

        // An except() argument is graded High, unless the call also passes a whole request
        // bag, such as array_merge($request->except('id'), $request->all()): the bag lets every
        // field through, so the call is graded by it. A single keyed read beside except() does
        // not change the grade.
        $passesWholeBag = false;

        foreach ($values as $value) {
            if ($this->containsWholeBagRequestData($value)) {
                $passesWholeBag = true;

                break;
            }
        }

        foreach ($values as $value) {
            // Recursively check for blacklist filtering first (except)
            if (! $passesWholeBag && $this->containsBlacklistRequestData($value)) {
                $issues[] = $this->createIssueWithSnippet(
                    message: "{$callTypeLabel} {$method}() uses blacklist filtering (except) which may allow unintended fields",
                    filePath: $file,
                    lineNumber: $call->getLine(),
                    severity: Severity::High,
                    recommendation: 'Use whitelist filtering to specify only the fields you expect, rather than blacklist filtering with except(). A FormRequest with validated data is the strongest approach as new fields are excluded by default.',
                    metadata: [
                        'method' => $method,
                        'call_type' => $callType,
                        'filtering_type' => 'blacklist',
                        'issue_type' => 'dangerous_method_with_blacklist_filtering',
                    ]
                );

                return; // Don't double-report
            }

            // Recursively check for unfiltered request data. Fixed columns count only for a sink
            // that takes one record; a row list's elements are rows.
            if ($this->containsRequestData($value, ! in_array(strtolower($method), self::ROW_LIST_METHODS, true))) {
                $issues[] = $this->createIssueWithSnippet(
                    message: "{$callTypeLabel} {$method}() with unfiltered request data may result in mass assignment vulnerability",
                    filePath: $file,
                    lineNumber: $call->getLine(),
                    severity: Severity::Critical,
                    recommendation: 'Filter the request to only the fields you expect before passing data to Eloquent. A FormRequest validates and whitelists fields in one step, providing the strongest protection.',
                    metadata: [
                        'method' => $method,
                        'call_type' => $callType,
                        'filtering_type' => 'none',
                        'issue_type' => 'dangerous_method_with_request_data',
                    ]
                );

                // Only report once per method call
                return;
            }
        }
    }

    /**
     * True when the node passes a whole request bag on, so its keys reach the sink: a bag read
     * such as $request->all() or Request::input(), directly or through a spread, an array
     * union, a key-merging call, a ternary branch or a cast. A read of one key, such as
     * request('team'), is not a bag, and nor is request data nested under a literal key.
     */
    private function containsWholeBagRequestData(Node $node): bool
    {
        if ($this->isRequestData($node)) {
            // request('key') reads one value; Request::input('key') likewise.
            return ! $node instanceof Node\Expr\FuncCall
                && ! (($node instanceof Node\Expr\StaticCall || $node instanceof Node\Expr\MethodCall) && ! empty($node->args));
        }

        if ($node instanceof Node\Expr\Array_) {
            foreach ($node->items as $item) {
                if ($item !== null && $item->unpack && $this->containsWholeBagRequestData($item->value)) {
                    return true;
                }
            }

            return false;
        }

        if ($node instanceof Node\Expr\BinaryOp\Plus || $node instanceof Node\Expr\BinaryOp\Coalesce) {
            return $this->containsWholeBagRequestData($node->left) || $this->containsWholeBagRequestData($node->right);
        }

        if ($node instanceof Node\Expr\Ternary) {
            // `$a ?: $b` yields its condition.
            return $this->containsWholeBagRequestData($node->if ?? $node->cond)
                || $this->containsWholeBagRequestData($node->else);
        }

        if ($node instanceof Node\Expr\Cast) {
            return $this->containsWholeBagRequestData($node->expr);
        }

        foreach ($this->mergedArrays($node) as $array) {
            if ($this->containsWholeBagRequestData($array)) {
                return true;
            }
        }

        return false;
    }

    /**
     * True when the node is an array literal whose column set is fixed in source:
     * every element has a literal string key, with no spread (...$data) and no
     * dynamic/computed key. Such an array cannot mass-assign attacker-chosen
     * columns regardless of where its values come from.
     */
    private function isClosedLiteralKeyArray(Node $node): bool
    {
        if (! $node instanceof Node\Expr\Array_) {
            return false;
        }

        foreach ($node->items as $item) {
            // php-parser 4.x leaves null slots for empty array elements.
            if ($item === null || $item->unpack) {
                return false;
            }

            // A positional element or computed key means the column name is
            // not fixed at author time.
            if (! $item->key instanceof Node\Scalar\String_) {
                return false;
            }
        }

        return true;
    }

    /**
     * Recursively check if a node or its children contain blacklist-filtered request data.
     *
     * This traverses the entire expression tree to find nested request data patterns
     * like: ['name' => $request->except(['password'])['name']]
     */
    private function containsBlacklistRequestData(Node $node): bool
    {
        // Direct check: is this node itself blacklist request data?
        if ($this->isBlacklistRequestData($node)) {
            return true;
        }

        // Traverse arrays: check all array items
        if ($node instanceof Node\Expr\Array_) {
            foreach ($node->items as $item) {
                if ($item === null) {
                    continue;
                }

                // Check both key and value
                if ($item->key !== null && $this->containsBlacklistRequestData($item->key)) {
                    return true;
                }

                if ($this->containsBlacklistRequestData($item->value)) {
                    return true;
                }
            }
        }

        // Traverse array dimension access: $request->except()['name']
        if ($node instanceof Node\Expr\ArrayDimFetch) {
            if ($this->containsBlacklistRequestData($node->var)) {
                return true;
            }

            if ($node->dim !== null && $this->containsBlacklistRequestData($node->dim)) {
                return true;
            }
        }

        // Traverse ternary expressions: condition ? true : false
        if ($node instanceof Node\Expr\Ternary) {
            if ($this->containsBlacklistRequestData($node->cond)) {
                return true;
            }

            if ($node->if !== null && $this->containsBlacklistRequestData($node->if)) {
                return true;
            }

            if ($this->containsBlacklistRequestData($node->else)) {
                return true;
            }
        }

        // Traverse binary operations: $a . $b, $a + $b, etc.
        if ($node instanceof Node\Expr\BinaryOp) {
            if ($this->containsBlacklistRequestData($node->left)) {
                return true;
            }

            if ($this->containsBlacklistRequestData($node->right)) {
                return true;
            }
        }

        // Traverse cast expressions: (string) $request->except()
        if ($node instanceof Node\Expr\Cast) {
            if ($this->containsBlacklistRequestData($node->expr)) {
                return true;
            }
        }

        // Traverse key-merging calls: array_merge($request->except('id'), [...])
        foreach ($this->mergedArrays($node) as $array) {
            if ($this->containsBlacklistRequestData($array)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Recursively check if a node or its children contain unfiltered request data.
     *
     * This traverses the entire expression tree to find nested request data patterns
     * like: ['name' => $request->all()['name']]
     *
     * With $attributeSink, for a sink that fills one record's attributes, a value under a
     * literal string key is a fixed column, and an operand of `+` that is a closed literal-key
     * array adds only fixed columns, so neither counts; a spread item and a value under a
     * dynamic or positional key still do. A relationship sink and a row-list sink such as
     * insert() pass false, as does anything under an array that is indexed back out: there a
     * value under a literal key is a pivot attribute, a row, or the indexed item itself.
     */
    private function containsRequestData(Node $node, bool $attributeSink = true): bool
    {
        // Direct check: is this node itself request data?
        if ($this->isRequestData($node)) {
            return true;
        }

        // Traverse arrays: check all array items
        if ($node instanceof Node\Expr\Array_) {
            foreach ($node->items as $item) {
                if ($item === null || ($attributeSink && ! $item->unpack && $item->key instanceof Node\Scalar\String_)) {
                    continue;
                }

                // Check both key and value
                if ($item->key !== null && $this->containsRequestData($item->key, $attributeSink)) {
                    return true;
                }

                if ($this->containsRequestData($item->value, $attributeSink)) {
                    return true;
                }
            }
        }

        // Traverse array dimension access: $request->all()['name']
        if ($node instanceof Node\Expr\ArrayDimFetch) {
            // An array indexed back out yields its item, whatever its key, however it was built.
            if ($this->containsRequestData($node->var, false)) {
                return true;
            }

            if ($node->dim !== null && $this->containsRequestData($node->dim, $attributeSink)) {
                return true;
            }
        }

        // Traverse ternary expressions: condition ? true : false
        if ($node instanceof Node\Expr\Ternary) {
            if ($this->containsRequestData($node->cond, $attributeSink)) {
                return true;
            }

            if ($node->if !== null && $this->containsRequestData($node->if, $attributeSink)) {
                return true;
            }

            if ($this->containsRequestData($node->else, $attributeSink)) {
                return true;
            }
        }

        // Traverse binary operations: $a . $b, $a + $b, etc. An array union with a closed
        // literal-key array adds only fixed columns, as with array_merge() (see mergedArrays()).
        if ($node instanceof Node\Expr\BinaryOp) {
            foreach ([$node->left, $node->right] as $operand) {
                if ($attributeSink && $node instanceof Node\Expr\BinaryOp\Plus && $this->isClosedLiteralKeyArray($operand)) {
                    continue;
                }

                if ($this->containsRequestData($operand, $attributeSink)) {
                    return true;
                }
            }
        }

        // Traverse cast expressions: (string) $request->all()
        if ($node instanceof Node\Expr\Cast) {
            if ($this->containsRequestData($node->expr, $attributeSink)) {
                return true;
            }
        }

        // Traverse key-merging calls: array_merge($request->all(), [...])
        foreach ($this->mergedArrays($node) as $array) {
            if ($this->containsRequestData($array, $attributeSink)) {
                return true;
            }
        }

        return false;
    }

    /**
     * The arrays a key-merging call such as array_merge() combines, other than arrays with
     * closed literal keys. The result holds every key of each, so request data passed to one
     * reaches the sink with its keys; a closed literal-key array adds only fixed columns.
     *
     * @return array<int, Node\Expr>
     */
    private function mergedArrays(Node $node): array
    {
        if (! $node instanceof Node\Expr\FuncCall
            || ! $node->name instanceof Node\Name
            || ! in_array(strtolower($node->name->toString()), self::KEY_MERGING_FUNCTIONS, true)) {
            return [];
        }

        $arrays = [];

        foreach ($node->args as $arg) {
            if ($arg instanceof Node\Arg && ! $this->isClosedLiteralKeyArray($arg->value)) {
                $arrays[] = $arg->value;
            }
        }

        return $arrays;
    }

    /**
     * True for the current request itself: a `$request` variable or a bare request() call.
     */
    private function isRequestReceiver(Node\Expr $node): bool
    {
        if ($node instanceof Node\Expr\Variable) {
            return $node->name === 'request';
        }

        return $node instanceof Node\Expr\FuncCall
            && $node->name instanceof Node\Name
            && $node->name->toString() === 'request'
            && empty($node->args);
    }

    /**
     * True when a function call provably does not return the request: cache(), config() or a
     * pure function of PHP's own (see isPureInternalFunction()), given only literals (see
     * isLiteral()). optional(request()), tap(request()), call_user_func('request') and
     * session(), which holds the previous request's flashed input, may hand the request back.
     */
    private function functionCallProvablyNotRequest(Node\Expr\FuncCall $call): bool
    {
        if (! $call->name instanceof Node\Name) {
            return false;
        }

        $index = $this->scopeIndex();
        $function = $this->resolvedFunction($call->name, $index);

        return (in_array($function, self::NON_REQUEST_HELPERS, true) || $this->isPureInternalFunction($function))
            && $this->argumentsAreLiterals($call, $index);
    }

    /**
     * Check if a node represents blacklist-filtered request data (except).
     *
     * These methods DO filter, but use blacklist approach which is less safe.
     */
    private function isBlacklistRequestData(Node $node): bool
    {
        // Check for request()->except() patterns
        if ($node instanceof Node\Expr\MethodCall) {
            if ($node->name instanceof Node\Identifier) {
                $methodName = $node->name->toString();

                // Check if it's a blacklist request method
                if (in_array($methodName, self::BLACKLIST_REQUEST_METHODS, true)) {
                    // Called on request() function
                    if ($node->var instanceof Node\Expr\FuncCall) {
                        if ($node->var->name instanceof Node\Name && $node->var->name->toString() === 'request') {
                            // Only flag if except() has arguments (it should always have args)
                            // except() with no args would be meaningless and return all data
                            return true;
                        }
                    }

                    // Called on $request variable
                    if ($node->var instanceof Node\Expr\Variable && $node->var->name === 'request') {
                        return true;
                    }

                    // Called on another variable, which may be a FormRequest or Request parameter
                    // unless it is proven to be something else
                    if ($node->var instanceof Node\Expr\Variable) {
                        return ! $this->isProvablyNotTheRequest($node->var);
                    }
                }
            }
        }

        // Check for Request::except() static calls
        if ($node instanceof Node\Expr\StaticCall) {
            if ($node->name instanceof Node\Identifier) {
                $methodName = $node->name->toString();

                if (in_array($methodName, self::BLACKLIST_REQUEST_METHODS, true)) {
                    if ($node->class instanceof Node\Name) {
                        $className = $node->class->toString();
                        if (str_contains($className, 'Request')) {
                            return true;
                        }
                    }
                }
            }
        }

        return false;
    }

    /**
     * Check if a node represents request data (all dangerous forms).
     */
    private function isRequestData(Node $node): bool
    {
        // Check for request()->method() patterns
        if ($node instanceof Node\Expr\MethodCall) {
            if ($node->name instanceof Node\Identifier) {
                $methodName = $node->name->toString();

                // $request->toArray() returns all(), and $request->json()->all() or
                // $request->collect()->toArray() unwrap a bag of every input field. Only the
                // request itself counts as the receiver: toArray() and collect() are common on
                // other objects, such as an HTTP client response.
                if (in_array($methodName, ['all', 'toArray'], true) && empty($node->args)) {
                    if ($methodName === 'toArray' && $this->isRequestReceiver($node->var)) {
                        return true;
                    }

                    $bag = $node->var;
                    if ($bag instanceof Node\Expr\MethodCall
                        && $bag->name instanceof Node\Identifier
                        && in_array($bag->name->toString(), ['json', 'collect'], true)
                        && empty($bag->args)
                        && $this->isRequestReceiver($bag->var)) {
                        return true;
                    }
                }

                // Check if it's a dangerous request method
                // Every one of these is only dangerous when called without arguments: with
                // arguments, input('name') reads one key and all(['name']) returns only the
                // listed keys, like only().
                if (in_array($methodName, self::REQUEST_DATA_METHODS, true)) {
                    // Called on request() function
                    if ($node->var instanceof Node\Expr\FuncCall) {
                        if ($node->var->name instanceof Node\Name && $node->var->name->toString() === 'request') {
                            // If has args, it's filtering to specific keys - OK
                            if (! empty($node->args)) {
                                return false;
                            }

                            return true;
                        }
                    }

                    // Called on $request variable
                    if ($node->var instanceof Node\Expr\Variable && $node->var->name === 'request') {
                        // Same logic for instance methods
                        if (! empty($node->args)) {
                            return false;
                        }

                        return true;
                    }

                    // Called on another variable: function store(Request $r) { User::create($r->all()); }
                    // Taken for the request unless it is proven to be something else, such as an
                    // HTTP client response or a collection.
                    if ($node->var instanceof Node\Expr\Variable) {
                        // Same argument filtering logic
                        if (! empty($node->args)) {
                            return false;
                        }

                        return ! $this->isProvablyNotTheRequest($node->var);
                    }
                }

                // Check for ->only() or ->validated() - these are safe
                if (in_array($methodName, ['only', 'validated', 'safe'], true)) {
                    return false;
                }
            }
        }

        // Check for Request::all() static calls
        if ($node instanceof Node\Expr\StaticCall) {
            if ($node->name instanceof Node\Identifier) {
                $methodName = $node->name->toString();

                if (in_array($methodName, self::REQUEST_DATA_METHODS, true)) {
                    if ($node->class instanceof Node\Name) {
                        $className = $node->class->toString();
                        if (str_contains($className, 'Request')) {
                            // Request::all(['name']) returns only the listed keys, like only().
                            return $methodName !== 'all' || empty($node->args);
                        }
                    }
                }
            }
        }

        // Check for Input::all() facade (legacy)
        if ($node instanceof Node\Expr\StaticCall) {
            if ($node->class instanceof Node\Name) {
                $className = $node->class->toString();
                if ($className === 'Input' || str_ends_with($className, '\\Input')) {
                    if ($node->name instanceof Node\Identifier) {
                        if (in_array($node->name->toString(), self::REQUEST_DATA_METHODS, true)) {
                            return true;
                        }
                    }
                }
            }
        }

        // Check for direct request() helper function calls (with or without args)
        // For relationship methods, even request('single_key') is potentially unsafe
        if ($node instanceof Node\Expr\FuncCall) {
            if ($node->name instanceof Node\Name && $node->name->toString() === 'request') {
                return true;
            }
        }

        return false;
    }

    /**
     * Check if model has proper $hidden attributes for sensitive data.
     *
     * @param  \Closure(Node\Name): string  $resolve  The fully qualified name a reference resolves to
     * @param  array<int, Issue>  &$issues
     */
    private function checkHiddenAttributes(string $file, Node\Stmt\Class_ $class, \Closure $resolve, array &$issues): void
    {
        // Read configuration from either properties or #[Fillable]/#[Guarded]/#[Hidden] attributes.
        $hasHidden = EloquentModelHelper::hasHidden($class, $resolve);
        $hasFillable = EloquentModelHelper::hasFillable($class, $resolve);
        $hiddenFields = EloquentModelHelper::extractHiddenFields($class, $resolve);
        $guardedFields = EloquentModelHelper::extractGuardedFields($class, $resolve);
        $fillableFields = EloquentModelHelper::extractFillableFields($class, $resolve);
        // A non-empty $visible is an allow-list: a field it leaves out is never serialized.
        $visibleFields = EloquentModelHelper::extractVisibleFields($class, $resolve);
        // One with an entry that cannot be read, such as another class's constant, is still an
        // allow-list, so only a field it provably names is serialized.
        $narrowsToVisible = $visibleFields !== []
            || EloquentModelHelper::hasUnreadableEntries($class, 'visible', $resolve);

        $modelName = $class->name ? $class->name->toString() : 'Unknown';
        // Pivot and MorphPivot keep Model's $hidden and $visible defaults.
        $inheritsModelDefaults = $this->parentKind($class, $resolve) !== null;

        // Check if password-related fields in $fillable are hidden
        // Fields in $guarded are not mass-assignable, so they're less critical to hide
        // Under any other parent, an inherited $hidden or $visible may already cover them.
        if ($inheritsModelDefaults && $hasFillable && ! $hasHidden && ! empty($fillableFields)) {
            $exposedSensitiveFields = array_intersect($fillableFields, self::SENSITIVE_FIELDS);

            if ($narrowsToVisible) {
                $exposedSensitiveFields = array_intersect($exposedSensitiveFields, $visibleFields);
            }

            if (! empty($exposedSensitiveFields)) {
                $issues[] = $this->createIssueWithSnippet(
                    message: "Model '{$modelName}' has sensitive fields in \$fillable but no \$hidden attributes",
                    filePath: $file,
                    lineNumber: $class->getLine(),
                    severity: Severity::Medium,
                    recommendation: 'Add the following sensitive fields to the hidden property to prevent them from appearing in JSON serialization: '.implode(', ', $exposedSensitiveFields).'.',
                    metadata: [
                        'model' => $modelName,
                        'issue_type' => 'missing_hidden_attributes',
                        'exposed_fields' => $exposedSensitiveFields,
                    ]
                );
            }
        }

        // Check if sensitive fields are missing from $hidden when they appear to be accessible
        // A $hidden property replaces the parent's list; a #[Hidden] attribute merges into it.
        // One with an entry that cannot be read may hide any field.
        if ($hasHidden && ! empty($hiddenFields)
            && ! EloquentModelHelper::hasUnreadableEntries($class, 'hidden', $resolve)
            && ($inheritsModelDefaults || $this->declaresProperty($class, 'hidden'))) {
            foreach (self::SENSITIVE_FIELDS as $field) {
                // Skip if field is already hidden or guarded, or left out of a $visible allow-list
                if (in_array($field, $hiddenFields, true) || in_array($field, $guardedFields, true)
                    || ($narrowsToVisible && ! in_array($field, $visibleFields, true))) {
                    continue;
                }

                // Check if field appears in fillable (most critical)
                if (in_array($field, $fillableFields, true)) {
                    $issues[] = $this->createIssueWithSnippet(
                        message: "Model '{$modelName}' has '{$field}' in \$fillable but doesn't hide it from JSON output",
                        filePath: $file,
                        lineNumber: $class->getLine(),
                        severity: Severity::Medium,
                        recommendation: "Add the {$field} field to the hidden property to prevent it from appearing in JSON serialization and API responses.",
                        metadata: [
                            'model' => $modelName,
                            'missing_field' => $field,
                            'issue_type' => 'fillable_field_not_hidden',
                        ]
                    );
                }
            }
        }
    }

    /**
     * Check relationship security in Eloquent models.
     *
     * NOTE: This check is intentionally conservative to avoid false positives.
     * It only warns when there's evidence of actual mass assignment usage
     * with relationships in the codebase.
     *
     * @param  array<int, Issue>  &$issues
     */
    private function checkRelationshipSecurity(string $file, Node\Stmt\Class_ $class, array &$issues): void
    {
        // Skip this check for now - too noisy and relationship operations are checked separately
        // The checkRelationshipOperations method handles the actual dangerous patterns

    }

    /**
     * Check for dangerous relationship fill operations with request data.
     *
     * @param  array<int, Node>  $ast
     * @param  array<int, Issue>  &$issues
     */
    private function checkRelationshipOperations(string $file, array $ast, array &$issues): void
    {
        foreach (self::RELATIONSHIP_FILL_METHODS as $method) {
            $calls = $this->parser->findMethodCalls($ast, $method);

            foreach ($calls as $call) {
                if (! $call instanceof Node\Expr\MethodCall) {
                    continue;
                }

                if (empty($call->args)) {
                    continue;
                }

                // Check if any argument contains request data
                foreach ($call->args as $arg) {
                    if (! $arg instanceof Node\Arg) {
                        continue;
                    }

                    if ($this->containsRequestData($arg->value, false)) {
                        $issues[] = $this->createIssueWithSnippet(
                            message: "Relationship {$method}() with unfiltered request data",
                            filePath: $file,
                            lineNumber: $call->getLine(),
                            severity: Severity::High,
                            recommendation: 'Filter the request to only the expected fields before passing data to relationship methods. A FormRequest with validated data provides the strongest protection.',
                            metadata: [
                                'method' => $method,
                                'issue_type' => 'relationship_mass_assignment',
                            ]
                        );
                        break; // Only report once per call
                    }
                }
            }
        }
    }

    /**
     * Check for nested mass assignment patterns.
     *
     * Detects patterns like: $request->input('user.profile.bio')
     *
     * @param  array<int, Node>  $ast
     * @param  array<int, Issue>  &$issues
     */
    private function checkNestedMassAssignment(string $file, array $ast, array &$issues): void
    {
        // Find all method calls that accept data
        $dangerousMethods = array_merge(
            self::MODEL_STATIC_METHODS,
            self::MODEL_INSTANCE_METHODS
        );

        foreach ($dangerousMethods as $methodName) {
            $methodCalls = $this->parser->findMethodCalls($ast, $methodName);

            foreach ($methodCalls as $call) {
                if (! $call instanceof Node\Expr\MethodCall && ! $call instanceof Node\Expr\StaticCall) {
                    continue;
                }

                if (empty($call->args)) {
                    continue;
                }

                // First-class callable syntax (foo(...)) puts a VariadicPlaceholder
                // here instead of an Arg, which has no ->value.
                if (! $call->args[0] instanceof Node\Arg) {
                    continue;
                }

                $firstArg = $call->args[0]->value;

                // Check for nested request data patterns
                if ($this->hasNestedRequestData($firstArg)) {
                    $issues[] = $this->createIssueWithSnippet(
                        message: 'Nested mass assignment detected - may expose relationship data unintentionally',
                        filePath: $file,
                        lineNumber: $call->getLine(),
                        severity: Severity::High,
                        recommendation: 'Explicitly define allowed nested attributes or use nested validation rules. Avoid dot notation in mass assignment',
                        metadata: [
                            'method' => $methodName,
                            'issue_type' => 'nested_mass_assignment',
                        ]
                    );
                }
            }
        }
    }

    /**
     * Check if a node contains nested request data (dot notation).
     */
    private function hasNestedRequestData(Node $node): bool
    {
        // Check for patterns like $request->input('user.profile'), on the request: a variable or a
        // function call not proven to be something else. cache()->get('a.b') is no request.
        if ($node instanceof Node\Expr\MethodCall) {
            if (($node->var instanceof Node\Expr\Variable && ! $this->isProvablyNotTheRequest($node->var))
                || ($node->var instanceof Node\Expr\FuncCall && ! $this->functionCallProvablyNotRequest($node->var))) {
                if (! empty($node->args)) {
                    $argNode = $node->args[0];
                    $arg = $argNode instanceof Node\Arg ? $argNode->value : null;
                    if ($arg instanceof Node\Scalar\String_) {
                        // Check for dot notation indicating nested data
                        if (str_contains($arg->value, '.')) {
                            return true;
                        }
                    }
                }
            }
        }

        // Check for array access on request data with nested keys
        if ($node instanceof Node\Expr\ArrayDimFetch) {
            if ($this->containsRequestData($node->var)) {
                if ($node->dim instanceof Node\Scalar\String_ && str_contains($node->dim->value, '.')) {
                    return true;
                }
            }
        }

        // Recursively check subnodes
        foreach ($node->getSubNodeNames() as $name) {
            $subNode = $node->$name;
            if ($subNode instanceof Node && $this->hasNestedRequestData($subNode)) {
                return true;
            } elseif (is_array($subNode)) {
                foreach ($subNode as $item) {
                    if ($item instanceof Node && $this->hasNestedRequestData($item)) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /**
     * True when a fully qualified class provably is not the request: a class of Laravel's HTTP
     * client, PendingRequest included, or a class proven as chainProvablyAvoidsRequest() describes.
     */
    private function classProvablyNotRequest(string $fqn): bool
    {
        return $this->isHttpClientClass($fqn) || $this->chainProvablyAvoidsRequest($fqn);
    }

    /**
     * True when a class in an `extends` chain may make it the request: a request class, a class
     * under one of REQUEST_BEARING_NAMESPACES, or a name in the global namespace that is not one
     * of PHP's own classes.
     */
    private function mayBeRequest(string $fqn): bool
    {
        return $this->isRequestClass($fqn)
            || $this->inRequestBearingNamespace($fqn)
            || (! str_contains($fqn, '\\') && ! $this->isInternalClass($fqn));
    }

    private function inRequestBearingNamespace(string $fqn): bool
    {
        foreach (self::REQUEST_BEARING_NAMESPACES as $namespace) {
            if (str_starts_with(strtolower(ltrim($fqn, '\\')), $namespace)) {
                return true;
            }
        }

        return false;
    }

    private function isHttpClientClass(string $fqn): bool
    {
        return str_starts_with(strtolower(ltrim($fqn, '\\')), self::HTTP_CLIENT_NAMESPACE);
    }

    /**
     * True for one of the request classes, or a class whose short name ends in `Request`.
     */
    private function isRequestClass(string $fqn): bool
    {
        $fqn = strtolower(ltrim($fqn, '\\'));

        return in_array($fqn, self::REQUEST_CLASSES, true) || str_ends_with($fqn, 'request');
    }

    /**
     * True for one of PHP's own classes, whose ancestors are PHP's own as well.
     */
    private function isInternalClass(string $fqn): bool
    {
        return class_exists($fqn, false) && (new \ReflectionClass($fqn))->isInternal();
    }

    /**
     * True when a class's `extends` chain is read to its end and nothing in it may make the
     * class the request. Each App\ link is read from its file under app/, matched by its fully
     * qualified name, each other link through the installed packages (see VendorClassLocator),
     * and one of PHP's own classes ends the chain.
     *
     * No link may be one mayBeRequest() flags, nor declare __call or __get, itself or through a
     * trait (see traitsOf()); a trait that cannot be read leaves the class unknown. Only a
     * class's top-level members are read, never its method bodies.
     *
     * Any link that cannot be read leaves the class unknown, so not proven: a file that is
     * missing or does not parse, a name no installed package maps, an interface, a trait or an
     * enum, a project without vendor/composer/installed.json, or a chain that loops.
     *
     * Memoized per run by class as written: whether a name is an App\ class is decided on its
     * exact spelling, so the memo key keeps that spelling too, and a verdict never depends on
     * which spelling the run reaches first.
     */
    private function chainProvablyAvoidsRequest(string $fqn): bool
    {
        $fqn = ltrim($fqn, '\\');

        return $this->chainVerdicts[$fqn] ??= $this->walkChainAvoidingRequest($fqn);
    }

    private function walkChainAvoidingRequest(string $fqn): bool
    {
        $seen = [];

        while (true) {
            if ($this->mayBeRequest($fqn) || isset($seen[strtolower($fqn)]) || count($seen) >= self::MAX_CHAIN_LENGTH) {
                return false;
            }

            $seen[strtolower($fqn)] = true;

            if ($this->isInternalClass($fqn)) {
                return true;
            }

            $found = str_starts_with($fqn, 'App\\') ? $this->projectClassNamed($fqn) : $this->vendorClassNamed($fqn);

            if ($found === null) {
                return false;
            }

            [$class, $resolve] = $found;

            // The class's own methods and those its traits bring in, read recursively; a trait
            // that cannot be read may declare a forwarder.
            $traits = $this->traitsOf($class, $resolve)[0] ?? null;
            if ($traits === null) {
                return false;
            }

            foreach ([$class, ...$traits] as $member) {
                foreach (['__call', '__get'] as $forwarder) {
                    if ($this->declaresMethod($member, $forwarder)) {
                        return false;
                    }
                }
            }

            if ($class->extends === null) {
                return true;
            }

            $fqn = $resolve($class->extends);
        }
    }

    /**
     * The traits a class or trait uses, with the traits those use in turn, each once, and how
     * many levels deep the deepest of them sits below $node. Each App\ trait is read from its
     * file under app/, each other through the installed packages, and matched by its fully
     * qualified name. Null when any of them cannot be read, they use one another in a loop, or
     * they nest deeper than MAX_CHAIN_LENGTH below the class.
     *
     * @param  \Closure(Node\Name): string  $resolve  Resolves the names $node's file writes
     * @return array{list<Node\Stmt\Trait_>, int}|null
     */
    private function traitsOf(Node\Stmt\ClassLike $node, \Closure $resolve, int $depth = 0): ?array
    {
        $traits = [];
        $levels = 0;

        foreach ($node->getTraitUses() as $use) {
            foreach ($use->traits as $name) {
                $closure = $this->traitWithItsTraits($resolve($name), $depth);
                if ($closure === null) {
                    return null;
                }

                foreach ($closure[0] as $trait) {
                    $traits[spl_object_id($trait)] = $trait;
                }

                $levels = max($levels, $closure[1]);
            }
        }

        return [array_values($traits), $levels];
    }

    /**
     * A trait with every trait it uses, read as traitsOf() reads them, and how many levels its
     * closure spans. Memoized per run by the name as written, since whether it is an App\ trait
     * is decided on that spelling; reserved as unreadable while it is read, so a loop ends
     * unreadable.
     *
     * The depth limit counts from the class, so a closure is reused only where it still fits:
     * reached at $depth, its deepest trait sits $levels - 1 below. An answer the limit cut short
     * is not memoized, since it depends on how deep the trait was reached.
     *
     * @return array{list<Node\Stmt\Trait_>, int}|null
     */
    private function traitWithItsTraits(string $fqn, int $depth): ?array
    {
        $key = ltrim($fqn, '\\');

        if (array_key_exists($key, $this->traitClosures)) {
            $known = $this->traitClosures[$key];

            if ($known === null || $depth + $known[1] <= self::MAX_CHAIN_LENGTH) {
                return $known;
            }

            $this->traitDepthCuts++;

            return null;
        }

        if ($depth >= self::MAX_CHAIN_LENGTH) {
            $this->traitDepthCuts++;

            return null;
        }

        $this->traitClosures[$key] = null;
        $cutsBefore = $this->traitDepthCuts;

        if (str_starts_with($fqn, 'App\\')) {
            $found = $this->projectDeclarationNamed($fqn);
        } else {
            $located = $this->vendorLocator()->findTrait($fqn);
            $found = $located === null ? null : [$located[0], $this->topLevelResolver($located[0], $located[1])];
        }

        if ($found === null || ! $found[0] instanceof Node\Stmt\Trait_) {
            return null;
        }

        [$trait, $resolve] = $found;

        $inner = $this->traitsOf($trait, $resolve, $depth + 1);
        $closure = $inner === null ? null : [[$trait, ...$inner[0]], $inner[1] + 1];

        if ($this->traitDepthCuts !== $cutsBefore) {
            unset($this->traitClosures[$key]);

            return $closure;
        }

        return $this->traitClosures[$key] = $closure;
    }

    /**
     * True when a class or trait declares a method of the name, or brings it in from a trait
     * under that name as an alias: `use Forwards { forward as __callStatic; }`.
     */
    private function declaresMethod(Node\Stmt\ClassLike $member, string $name): bool
    {
        if ($member->getMethod($name) !== null) {
            return true;
        }

        foreach ($member->getTraitUses() as $use) {
            foreach ($use->adaptations as $adaptation) {
                if ($adaptation instanceof Node\Stmt\TraitUseAdaptation\Alias
                    && $adaptation->newName !== null
                    && $adaptation->newName->toLowerString() === strtolower($name)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * An App\ class declared under app/ by exactly this fully qualified name, compared without
     * case, with a resolver for the names its file writes (see projectDeclarationNamed()).
     *
     * @return array{Node\Stmt\Class_, \Closure(Node\Name): string}|null
     */
    private function projectClassNamed(string $fqn): ?array
    {
        $found = $this->projectDeclarationNamed($fqn);

        return $found !== null && $found[0] instanceof Node\Stmt\Class_ ? [$found[0], $found[1]] : null;
    }

    /**
     * The class, interface, trait or enum an App\ name declares in its file under app/, matched
     * by its fully qualified name, with a resolver for the names that file writes. Only the
     * file's top-level statements are read (see VendorClassLocator::topLevelDeclarationIn() and
     * topLevelResolver()), never an expression inside them.
     *
     * @return array{Node\Stmt\ClassLike, \Closure(Node\Name): string}|null
     */
    private function projectDeclarationNamed(string $fqn): ?array
    {
        if (! str_starts_with($fqn, 'App\\')) {
            return null;
        }

        $path = $this->buildPath('app/'.str_replace('\\', '/', substr($fqn, 4)).'.php');
        $ast = is_file($path) ? $this->parser->parseFile($path) : [];
        $declaration = VendorClassLocator::topLevelDeclarationIn($ast, $fqn);

        return $declaration === null ? null : [$declaration, $this->topLevelResolver($declaration, $ast)];
    }

    /**
     * A class an installed package declares under this name (see VendorClassLocator), with a
     * resolver for the names its file writes, built from the file's top-level statements alone
     * (see topLevelResolver()).
     *
     * @return array{Node\Stmt\Class_, \Closure(Node\Name): string}|null
     */
    private function vendorClassNamed(string $fqn): ?array
    {
        $located = $this->vendorLocator()->findClass($fqn);

        return $located === null ? null : [$located[0], $this->topLevelResolver($located[0], $located[1])];
    }

    /**
     * The resolver for names written in a class or trait declared at the top level of its file,
     * or of a namespace in it, built by reading only those top-level statements up to the
     * declaration, never any expression inside them. A vendor file may hold expressions too
     * deep to walk, such as a long concatenation in a method body.
     *
     * @param  array<Node>  $ast
     * @return \Closure(Node\Name): string
     */
    private function topLevelResolver(Node\Stmt\ClassLike $declaration, array $ast): \Closure
    {
        $this->startTrackingImports();

        foreach ($ast as $stmt) {
            $this->trackImports($stmt);

            if ($stmt === $declaration) {
                break;
            }

            if ($stmt instanceof Node\Stmt\Namespace_ && in_array($declaration, $stmt->stmts, true)) {
                foreach ($stmt->stmts as $inner) {
                    $this->trackImports($inner);

                    if ($inner === $declaration) {
                        break 2;
                    }
                }
            }
        }

        return $this->currentClassResolver();
    }

    private function vendorLocator(): VendorClassLocator
    {
        return $this->vendorClassLocator ??= new VendorClassLocator($this->parser, $this->getBasePath());
    }

    /**
     * The scope index of the file being read, built on first use, with the per-scope answers
     * drawn from it.
     */
    private function scopeIndex(): FunctionScopeIndex
    {
        if ($this->scopeIndex === null || $this->scopeIndexedAst !== $this->currentAst) {
            $this->scopeIndex = new FunctionScopeIndex($this->currentAst);
            $this->scopeIndexedAst = $this->currentAst;
            $this->scopeWildcards = [];
            $this->occurrenceScans = [];
            $this->assignedKinds = [];
            $this->fileGlobals = false;
        }

        return $this->scopeIndex;
    }

    /**
     * True when a variable other than `$request` provably does not hold the request.
     *
     * A parameter of the enclosing function, method, closure or arrow function is proven by a
     * declared scalar type, or a class type that is not the request (see typeProvablyExcludes()),
     * when nothing in the body touches it but read-only calls (see untouchedAssignments()). A
     * local variable is proven when its scope assigns it exactly once and the value assigned is
     * an HTTP client chain (see isHttpClientChain()) or collect() or Collection::make() given
     * only literals (see isCollectionConstruction()), touched otherwise only by read-only calls,
     * or `new` of a class that is not the request given only literals, touched no other way at
     * all (see isLiteralConstruction()).
     *
     * Nothing else is proven: an untyped parameter, one typed `array`, a closure's `use`
     * variable, `$this`, a variable assigned from another variable, from a chain of collection
     * methods or from any other call, and one assigned more than once.
     */
    private function isProvablyNotTheRequest(Node\Expr\Variable $variable): bool
    {
        if (! is_string($variable->name) || in_array($variable->name, ['request', 'this'], true)) {
            return false;
        }

        $index = $this->scopeIndex();
        $scope = $index->scopeOf($variable);
        $function = $scope !== null ? $index->functionOf($scope) : null;
        $param = $function !== null ? $this->parameterNamed($function, $variable->name) : null;

        // The parameter's type is the cheaper answer, and an unproven type settles it. A
        // by-reference parameter is bound to the caller's variable, which may change.
        if ($scope === null
            || ($param !== null && ($param->byRef || ! $this->typeProvablyExcludes($param->type, fn (string $fqn): bool => $this->classProvablyNotRequest($fqn), $index)))) {
            return false;
        }

        $assigned = $this->untouchedAssignments($scope, $variable->name, $index, $variable, 'read');

        if ($assigned === null) {
            return false;
        }

        if ($param !== null) {
            return $assigned === [];
        }

        if (count($assigned) !== 1 || $this->isClosureUseVariable($function, $variable->name)) {
            return false;
        }

        $kind = $this->assignedKinds[$scope.':'.$variable->name] ??= match (true) {
            $this->isHttpClientChain($assigned[0], $index), $this->isCollectionConstruction($assigned[0], $index) => 'open',
            $this->isLiteralConstruction($assigned[0], $index) => 'new',
            default => 'unproven',
        };

        // Any object may keep what a method is given and hand it back, so a `new` local is
        // proven only when the read being judged is the one thing done with it.
        return $kind === 'open'
            || ($kind === 'new' && $this->untouchedAssignments($scope, $variable->name, $index, $variable, 'strict') !== null);
    }

    private function isClosureUseVariable(?Node\FunctionLike $function, string $name): bool
    {
        if (! $function instanceof Node\Expr\Closure) {
            return false;
        }

        foreach ($function->uses as $use) {
            if ($use->var->name === $name) {
                return true;
            }
        }

        return false;
    }

    private function parameterNamed(Node\FunctionLike $function, string $name): ?Node\Param
    {
        foreach ($function->getParams() as $param) {
            if ($param->var instanceof Node\Expr\Variable && $param->var->name === $name) {
                return $param;
            }
        }

        return null;
    }

    /**
     * True when a declared type admits no class $classIsExcluded leaves in: a class it
     * excludes, a scalar type in OBJECTLESS_TYPES, or a nullable or union type whose every
     * member is one of those. An absent, intersection or other built-in type, such as `array`,
     * `object` or `mixed`, is not.
     *
     * @param  \Closure(string): bool  $classIsExcluded
     */
    private function typeProvablyExcludes(?Node $type, \Closure $classIsExcluded, FunctionScopeIndex $index): bool
    {
        if ($type instanceof Node\NullableType) {
            return $this->typeProvablyExcludes($type->type, $classIsExcluded, $index);
        }

        if ($type instanceof Node\UnionType) {
            foreach ($type->types as $member) {
                if (! $this->typeProvablyExcludes($member, $classIsExcluded, $index)) {
                    return false;
                }
            }

            return true;
        }

        if ($type instanceof Node\Identifier) {
            return in_array($type->toLowerString(), self::OBJECTLESS_TYPES, true);
        }

        if ($type instanceof Node\Name) {
            $fqn = $index->resolvedClassName($type);

            return $fqn !== null && $classIsExcluded($fqn);
        }

        return false;
    }

    /**
     * True when a scope may write variables the index cannot see by name: a variable variable,
     * `$GLOBALS`, extract(), compact() or get_defined_vars(), which hand any variable on,
     * parse_str(), mb_parse_str(), eval(), an include, whose file shares the scope, or a
     * closure's `use` by reference. Memoized per scope.
     */
    private function scopeMayWriteAnyVariable(int $scope, FunctionScopeIndex $index): bool
    {
        if (isset($this->scopeWildcards[$scope])) {
            return $this->scopeWildcards[$scope];
        }

        foreach ($index->nodesIn($scope) as $node) {
            if (($node instanceof Node\Expr\Variable && ! is_string($node->name))
                || ($node instanceof Node\Expr\Variable && $node->name === 'GLOBALS')
                || $node instanceof Node\Expr\Include_
                || $node instanceof Node\Expr\Eval_
                || ($node instanceof Node\ClosureUse && $node->byRef)
                || ($node instanceof Node\Expr\FuncCall && $node->name instanceof Node\Name
                    && in_array(strtolower($node->name->getLast()), ['extract', 'compact', 'get_defined_vars', 'parse_str', 'mb_parse_str'], true))) {
                return $this->scopeWildcards[$scope] = true;
            }
        }

        return $this->scopeWildcards[$scope] = false;
    }

    /**
     * The expressions a scope assigns to a variable with a plain `=`, when nothing else touches
     * it. Besides those assignments and a parameter's own declaration, only $queried, the
     * occurrence being judged, may appear, and, by $mode: with 'read', the receiver of a method
     * in READ_ONLY_METHODS called with literal arguments (see argumentsAreLiterals()); with
     * 'strict', nothing else.
     *
     * Null for any other touch: an index or property write, a compound, by-reference or
     * destructuring assignment, a foreach, catch, static or global variable, a closure's `use`,
     * passing it to any call, any other method call, a read inside an arrow function nested in
     * the scope, a read that comes before the first assignment, a scope that may write any
     * variable (see scopeMayWriteAnyVariable()), or, in top-level code, which the file shares
     * with every function, a `global` statement or `$GLOBALS` access of the name anywhere in
     * the file (see fileGlobalNames()).
     *
     * @param  'strict'|'read'  $mode
     * @return list<Node\Expr>|null
     */
    private function untouchedAssignments(int $scope, string $name, FunctionScopeIndex $index, ?Node\Expr\Variable $queried, string $mode): ?array
    {
        $scan = $this->occurrenceScan($scope, $name, $index, $mode);

        if ($scan === null) {
            return null;
        }

        [$assigned, $touches, $firstRead, $firstAssignment] = $scan;

        foreach ($touches as $touch) {
            if ($touch !== $queried) {
                return null;
            }
        }

        return $assigned !== [] && $firstRead < $firstAssignment ? null : $assigned;
    }

    /**
     * The occurrences of a variable in a scope, sorted once per scope, name and mode: the
     * expressions it is assigned, the occurrences that touch it otherwise, and where its first
     * read and first assignment start. Null when the variable is unreadable as a whole.
     *
     * @param  'strict'|'read'  $mode
     * @return array{list<Node\Expr>, list<Node\Expr\Variable>, int, int}|null
     */
    private function occurrenceScan(int $scope, string $name, FunctionScopeIndex $index, string $mode): ?array
    {
        $key = $scope.':'.$name.':'.$mode;

        if (array_key_exists($key, $this->occurrenceScans)) {
            return $this->occurrenceScans[$key];
        }

        return $this->occurrenceScans[$key] = $this->scanOccurrences($scope, $name, $index, $mode);
    }

    /**
     * @param  'strict'|'read'  $mode
     * @return array{list<Node\Expr>, list<Node\Expr\Variable>, int, int}|null
     */
    private function scanOccurrences(int $scope, string $name, FunctionScopeIndex $index, string $mode): ?array
    {
        if ($this->scopeMayWriteAnyVariable($scope, $index)) {
            return null;
        }

        if ($index->functionOf($scope) === null) {
            $globals = $this->fileGlobalNames();
            if ($globals === null || isset($globals[$name])) {
                return null;
            }
        }

        // An arrow function captures the variable and may call anything on it, unless its own
        // parameter of that name shadows it.
        foreach ($index->arrowFunctionScopesWithin($scope) as $arrowScope) {
            $arrow = $index->functionOf($arrowScope);

            if ($index->variablesNamed($arrowScope, $name) !== []
                && ($arrow === null || $this->parameterNamed($arrow, $name) === null)) {
                return null;
            }
        }

        $assigned = [];
        $touches = [];
        $firstRead = PHP_INT_MAX;
        $firstAssignment = PHP_INT_MAX;

        foreach ($index->variablesNamed($scope, $name) as $occurrence) {
            $parent = $index->parentOf($occurrence);

            if ($parent instanceof Node\Param) {
                continue;
            }

            if ($parent instanceof Node\Expr\Assign && $parent->var === $occurrence) {
                $assigned[] = $parent->expr;
                $firstAssignment = min($firstAssignment, $occurrence->getStartFilePos());

                continue;
            }

            $firstRead = min($firstRead, $occurrence->getStartFilePos());

            $isReceiver = ($parent instanceof Node\Expr\MethodCall || $parent instanceof Node\Expr\NullsafeMethodCall)
                && $parent->var === $occurrence;

            if ($isReceiver && $mode === 'read'
                && $parent->name instanceof Node\Identifier
                && in_array($parent->name->toLowerString(), self::READ_ONLY_METHODS, true)
                && $this->argumentsAreLiterals($parent, $index)) {
                continue;
            }

            $touches[] = $occurrence;

            // More than one touch can never be just the occurrence being judged.
            if (count($touches) > 1) {
                return null;
            }
        }

        return [$assigned, $touches, $firstRead, $firstAssignment];
    }

    /**
     * The names the file's `global` statements and `$GLOBALS['name']` accesses reach, any of
     * which may change the top-level variable of that name from inside a function. Null when a
     * `$GLOBALS` access names no literal key, so it may reach any. Read once per file.
     *
     * @return array<string, true>|null
     */
    private function fileGlobalNames(): ?array
    {
        if ($this->fileGlobals !== false) {
            return $this->fileGlobals;
        }

        $names = [];

        foreach ((new NodeFinder)->find($this->currentAst, static fn (Node $node): bool => $node instanceof Node\Stmt\Global_
            || ($node instanceof Node\Expr\Variable && $node->name === 'GLOBALS')) as $node) {
            if ($node instanceof Node\Stmt\Global_) {
                foreach ($node->vars as $var) {
                    if ($var instanceof Node\Expr\Variable && is_string($var->name)) {
                        $names[$var->name] = true;
                    }
                }

                continue;
            }

            $parent = $this->scopeIndex()->parentOf($node);
            if (! $parent instanceof Node\Expr\ArrayDimFetch || $parent->var !== $node || ! $parent->dim instanceof Node\Scalar\String_) {
                return $this->fileGlobals = null;
            }

            $names[$parent->dim->value] = true;
        }

        return $this->fileGlobals = $names;
    }

    /**
     * True for a chain that builds Laravel's HTTP client or a response from it: a static call on
     * the Http facade or a class of Laravel's HTTP client, a parameter never touched and typed
     * as such a class (see parameterIsHttpClient()), or `$this` fetching a property so typed,
     * followed by any method calls.
     *
     * The arguments only choose what is fetched, so any argument counts unless it may be called
     * back (see anyArgumentMayBeCallback()). A method in CALLBACK_CHAIN_METHODS, such as then()
     * or retry(), takes only numbers and constants (see argumentsAreInertScalars()), since a
     * variable, a string or an array may name a callable.
     */
    private function isHttpClientChain(Node\Expr $expr, FunctionScopeIndex $index): bool
    {
        while ($expr instanceof Node\Expr\MethodCall || $expr instanceof Node\Expr\NullsafeMethodCall) {
            if (! $expr->name instanceof Node\Identifier
                || $this->anyArgumentMayBeCallback($expr)
                || (in_array($expr->name->toLowerString(), self::CALLBACK_CHAIN_METHODS, true) && ! $this->argumentsAreInertScalars($expr))) {
                return false;
            }

            $expr = $expr->var;
        }

        if ($expr instanceof Node\Expr\StaticCall) {
            $fqn = $expr->class instanceof Node\Name ? strtolower((string) $index->resolvedClassName($expr->class)) : '';

            return (in_array($fqn, self::HTTP_FACADES, true) || $this->isHttpClientClass($fqn))
                && $expr->name instanceof Node\Identifier
                && ! str_starts_with($expr->name->toLowerString(), 'getfacade')
                && ! in_array($expr->name->toLowerString(), self::CALLBACK_CHAIN_METHODS, true)
                && ! $this->anyArgumentMayBeCallback($expr);
        }

        if ($expr instanceof Node\Expr\Variable) {
            return $this->parameterIsHttpClient($expr, $index);
        }

        return $expr instanceof Node\Expr\PropertyFetch && $this->isThis($expr->var) && $this->thisPropertyIsHttpClient($expr, $index);
    }

    /**
     * True when an argument of a call may be called back: it is spread, or holds a closure, an
     * arrow function, a first-class callable, or a string naming a function.
     */
    private function anyArgumentMayBeCallback(Node\Expr\CallLike $call): bool
    {
        foreach ($call->getRawArgs() as $arg) {
            if (! $arg instanceof Node\Arg || $arg->unpack) {
                return true;
            }

            $callback = (new NodeFinder)->findFirst($arg->value, static fn (Node $node): bool => $node instanceof Node\Expr\Closure
                || $node instanceof Node\Expr\ArrowFunction
                || $node instanceof Node\VariadicPlaceholder
                || ($node instanceof Node\Scalar\String_ && function_exists($node->value)));

            if ($callback !== null) {
                return true;
            }
        }

        return false;
    }

    /**
     * True when every argument of a call is a number, a constant or a class constant other than
     * `::class`: nothing that can name a callable, as a string or an array can.
     */
    private function argumentsAreInertScalars(Node\Expr\CallLike $call): bool
    {
        foreach ($call->getRawArgs() as $arg) {
            $value = $arg instanceof Node\Arg && ! $arg->unpack ? $arg->value : null;

            if ($value instanceof Node\Expr\UnaryMinus || $value instanceof Node\Expr\UnaryPlus) {
                $value = $value->expr;
            }

            $inert = $value instanceof Node\Scalar\Int_
                || $value instanceof Node\Scalar\Float_
                || $value instanceof Node\Expr\ConstFetch
                || ($value instanceof Node\Expr\ClassConstFetch && $value->name instanceof Node\Identifier && $value->name->toLowerString() !== 'class');

            if (! $inert) {
                return false;
            }
        }

        return true;
    }

    /**
     * True for `new` of a class that is not the request (see classProvablyNotRequest()), given
     * only literals (see isLiteral()), with no method called on the result.
     */
    private function isLiteralConstruction(Node\Expr $expr, FunctionScopeIndex $index): bool
    {
        $fqn = $expr instanceof Node\Expr\New_ && $expr->class instanceof Node\Name ? $index->resolvedClassName($expr->class) : null;

        return $expr instanceof Node\Expr\New_ && $fqn !== null && $this->classProvablyNotRequest($fqn) && $this->argumentsAreLiterals($expr, $index);
    }

    /**
     * True for collect() or Collection::make() given only literals (see isLiteral()), with no
     * method called on the result. The collection's own class is not read: it is built from
     * literals alone.
     */
    private function isCollectionConstruction(Node\Expr $expr, FunctionScopeIndex $index): bool
    {
        if ($expr instanceof Node\Expr\FuncCall) {
            return $expr->name instanceof Node\Name
                && $this->resolvedFunction($expr->name, $index) === 'collect'
                && $this->argumentsAreLiterals($expr, $index);
        }

        return $expr instanceof Node\Expr\StaticCall
            && $expr->class instanceof Node\Name
            && strtolower((string) $index->resolvedClassName($expr->class)) === self::COLLECTION_CLASS
            && $expr->name instanceof Node\Identifier
            && $expr->name->toLowerString() === 'make'
            && $this->argumentsAreLiterals($expr, $index);
    }

    /**
     * True for a literal: a scalar, a constant or class constant, a string built from literals,
     * an array literal of literals, or config() or env() given only literals. A variable, a
     * closure and any other call are not literals.
     */
    private function isLiteral(Node\Expr $expr, FunctionScopeIndex $index): bool
    {
        if ($expr instanceof Node\Scalar\InterpolatedString) {
            foreach ($expr->parts as $part) {
                if ($part instanceof Node\Expr && ! $this->isLiteral($part, $index)) {
                    return false;
                }
            }

            return true;
        }

        if ($expr instanceof Node\Scalar || $expr instanceof Node\Expr\ConstFetch
            || ($expr instanceof Node\Expr\ClassConstFetch && $expr->class instanceof Node\Name)) {
            return true;
        }

        if ($expr instanceof Node\Expr\BinaryOp\Concat) {
            return $this->isLiteral($expr->left, $index) && $this->isLiteral($expr->right, $index);
        }

        if ($expr instanceof Node\Expr\Array_) {
            foreach ($expr->items as $item) {
                if ($item === null || $item->byRef || $item->unpack
                    || ($item->key !== null && ! $this->isLiteral($item->key, $index))
                    || ! $this->isLiteral($item->value, $index)) {
                    return false;
                }
            }

            return true;
        }

        return $expr instanceof Node\Expr\FuncCall
            && $expr->name instanceof Node\Name
            && in_array($this->resolvedFunction($expr->name, $index), ['config', 'env'], true)
            && $this->argumentsAreLiterals($expr, $index);
    }

    /**
     * True when every argument of a call is a literal (see isLiteral()), none of them spread.
     */
    private function argumentsAreLiterals(Node\Expr\CallLike $call, FunctionScopeIndex $index): bool
    {
        foreach ($call->getRawArgs() as $arg) {
            if (! $arg instanceof Node\Arg || $arg->unpack || ! $this->isLiteral($arg->value, $index)) {
                return false;
            }
        }

        return true;
    }

    /**
     * The lower-cased function a call by this name reaches.
     */
    private function resolvedFunction(Node\Name $name, FunctionScopeIndex $index): string
    {
        return $index->resolvedFunctionName($name) ?? strtolower($name->toString());
    }

    /**
     * True for one of PHP's own functions that only compute a value from their arguments: the
     * array_, str_ and mb_ families and PURE_INTERNAL_FUNCTIONS, less those that call back
     * (CALLBACK_FUNCTIONS and the array_u*, array_diff_u* and array_intersect_u* families).
     * Functions that read input or files, such as file_get_contents() or filter_input_array(),
     * invoke a callable by name, such as call_user_func(), or read variables, such as
     * compact(), are not among them.
     */
    private function isPureInternalFunction(string $function): bool
    {
        $function = strtolower($function);

        return (str_starts_with($function, 'array_') || str_starts_with($function, 'str_') || str_starts_with($function, 'mb_')
                || in_array($function, self::PURE_INTERNAL_FUNCTIONS, true))
            && ! in_array($function, self::CALLBACK_FUNCTIONS, true)
            && ! preg_match('/^array_(u|diff_u|intersect_u)/', $function)
            && $this->isInternalFunction($function);
    }

    private function isInternalFunction(string $function): bool
    {
        return function_exists($function) && (new \ReflectionFunction($function))->isInternal();
    }

    private function isThis(Node\Expr $expr): bool
    {
        return $expr instanceof Node\Expr\Variable && $expr->name === 'this';
    }

    /**
     * True when the variable a method or property chain starts from is a parameter of its
     * scope's function, never touched in the body, typed only as Laravel's HTTP client. Any
     * other typed object may hand the request back, as a container's make() or a router's
     * getCurrentRequest() does.
     */
    private function parameterIsHttpClient(Node\Expr\Variable $root, FunctionScopeIndex $index): bool
    {
        $scope = $index->scopeOf($root);
        $function = $scope !== null ? $index->functionOf($scope) : null;

        if ($scope === null || $function === null || ! is_string($root->name)) {
            return false;
        }

        $param = $this->parameterNamed($function, $root->name);

        return $param !== null
            && ! $param->byRef
            && $this->untouchedAssignments($scope, $root->name, $index, $root, 'read') === []
            && $this->typeProvablyExcludes($param->type, fn (string $fqn): bool => $this->isHttpClientClass($fqn), $index);
    }

    /**
     * True when `$this->name` fetches a property the enclosing class declares, as a property or
     * a promoted constructor parameter, typed only as Laravel's HTTP client. An untyped
     * property, one a trait or a parent declares, and a dynamic name are not proven.
     */
    private function thisPropertyIsHttpClient(Node\Expr\PropertyFetch $fetch, FunctionScopeIndex $index): bool
    {
        return $this->typeProvablyExcludes($this->declaredPropertyType($fetch, $index), fn (string $fqn): bool => $this->isHttpClientClass($fqn), $index);
    }

    /**
     * The type the enclosing class declares for the property `$this->name` fetches, as a
     * property or a promoted constructor parameter. Null for an untyped or static property, one
     * a trait or a parent declares, one fetched by a dynamic name, or a fetch outside a named or
     * anonymous class.
     */
    private function declaredPropertyType(Node\Expr\PropertyFetch $fetch, FunctionScopeIndex $index): ?Node
    {
        if (! $fetch->name instanceof Node\Identifier) {
            return null;
        }

        $class = $index->parentOf($fetch);
        while ($class !== null && ! $class instanceof Node\Stmt\ClassLike) {
            $class = $index->parentOf($class);
        }

        if (! $class instanceof Node\Stmt\Class_) {
            return null;
        }

        $name = $fetch->name->toString();
        $type = null;

        foreach ($class->getProperties() as $property) {
            foreach ($property->isStatic() ? [] : $property->props as $prop) {
                if ($prop->name->toString() === $name) {
                    $type = $property->type;
                }
            }
        }

        foreach ($class->getMethod('__construct')?->getParams() ?? [] as $param) {
            if ($param->flags !== 0 && $param->var instanceof Node\Expr\Variable && $param->var->name === $name) {
                $type = $param->type;
            }
        }

        return $type;
    }
}
