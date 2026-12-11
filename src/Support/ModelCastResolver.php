<?php

declare(strict_types=1);

namespace ShieldCI\Support;

use Composer\Autoload\ClassLoader;
use Illuminate\Support\Str;
use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Stmt;
use PhpParser\NodeFinder;
use ShieldCI\Concerns\TracksImportedNames;

/**
 * Reads the cast an Eloquent model applies to one attribute, from the model's declaration and
 * its project parents.
 *
 * Eloquent builds a model's casts as `array_merge($this->casts, $this->casts())`, so a key the
 * casts() method returns overrides the same key in the $casts property. Each is inherited on
 * its own: the nearest class declaring the method decides the method, and the nearest class
 * declaring the property decides the property.
 *
 * The answer is a proof, never a guess. The model's `extends` chain has to be read class by
 * class, through each file's imports, up to an Eloquent base class. A chain that leaves the
 * project, loops, or passes through a class whose file cannot be found answers null, as does a
 * casts() method or $casts property that cannot be read for the attribute: a method with any
 * statement besides one `return`, a spread or a computed key that could supply the attribute,
 * a value that is not a string literal, or a call other than `parent::casts()` and
 * `array_merge()`. A cast a trait declares, or one merged in at runtime with mergeCasts(), is
 * not read.
 *
 * A cast is not the whole story for a write: setAttribute() runs a set mutator instead of the
 * cast, so setMutatorsHash() reports what the mutator the same chain declares does.
 */
final class ModelCastResolver
{
    use TracksImportedNames;

    /**
     * Marks an attribute the casts read so far provably leave uncast, as opposed to null,
     * which marks one they cannot answer for.
     */
    private const ABSENT = false;

    /**
     * Methods that set attributes, lower-cased, which a hashing set mutator must not call.
     *
     * @var list<string>
     */
    private const ATTRIBUTE_SETTING_METHODS = [
        'setattribute', 'setrawattributes', 'fill', 'forcefill', 'update', 'updatequietly',
        'setattributes', 'mergeattributesfromcachedcasts', 'setmutatedattributevalue',
    ];

    /** @var array<string, array{Stmt\Trait_, array{Stmt\ClassMethod, array<Node>}|false|null}> "spl_object_id(declaration)::method" => the declaration and the method it supplies */
    private array $traitMethods = [];

    /** @var array<string, string|null> "basePath::fqn::attribute::method" => cast */
    private array $cache = [];

    public function __construct(private readonly EloquentModelDetector $detector) {}

    /**
     * The cast $modelFqn provably applies to $attribute, as written in the declaration, or
     * null when it applies none or the chain cannot prove which.
     *
     * @param  string  $modelFqn  A fully qualified App\ class name
     * @param  string  $basePath  Project root, used to locate app/
     * @param  bool  $readsCastsMethod  Whether the installed Laravel reads a casts() method,
     *                                  which Laravel 10 does not
     */
    public function castFor(string $modelFqn, string $attribute, string $basePath, bool $readsCastsMethod = true): ?string
    {
        $modelFqn = ltrim($modelFqn, '\\');
        $key = $basePath.'::'.strtolower($modelFqn).'::'.$attribute.'::'.($readsCastsMethod ? '1' : '0');

        if (array_key_exists($key, $this->cache)) {
            return $this->cache[$key];
        }

        $chain = $this->chainFor($modelFqn, $basePath);
        if ($chain === null) {
            return $this->cache[$key] = null;
        }

        $cast = $readsCastsMethod ? $this->methodCast($chain, 0, $attribute) : self::ABSENT;
        if ($cast === self::ABSENT) {
            $cast = $this->propertyCast($chain, $attribute);
        }

        return $this->cache[$key] = is_string($cast) ? $cast : null;
    }

    /**
     * Whether the set mutator setAttribute() runs for $attribute provably hashes the value.
     * Laravel runs a `set{Studly}Attribute()` method when the model has one; otherwise a
     * camel-case method whose return type is Illuminate\Database\Eloquent\Casts\Attribute and
     * whose Attribute has a `set`. A method is looked up the way PHP finds it: on the model, its
     * traits, then each project parent and its traits.
     *
     * A `set...Attribute()` method proves it when it writes `$this->attributes['attribute']` at
     * least once, only ever with a value $isHashed accepts, and nothing else in it can reach
     * the attributes: no other read or write of `$this->attributes`, no dynamic property, no
     * dynamically named call, and no call to a method that sets attributes. An Attribute method
     * proves it when its one statement returns the Attribute, built with `make()`, `set()` or
     * `new`, and its `set` returns only values $isHashed accepts.
     *
     * Null when the chain applies no set mutator, so the cast decides; false when it applies one
     * that is not proven, or a class or trait it needs cannot be read.
     *
     * @param  \Closure(Expr): bool  $isHashed
     */
    public function setMutatorsHash(string $modelFqn, string $attribute, string $basePath, \Closure $isHashed): ?bool
    {
        $chain = $this->chainWithFiles(ltrim($modelFqn, '\\'), $basePath);
        if ($chain === null) {
            return false;
        }

        $setter = $this->findMethod($chain, 'set'.Str::studly($attribute).'Attribute', $basePath);
        if ($setter === false) {
            return false;
        }

        if ($setter !== null) {
            return $this->setterHashes($setter[0], $attribute, $isHashed);
        }

        $accessor = $this->findMethod($chain, Str::camel($attribute), $basePath);
        if ($accessor === false) {
            return false;
        }

        return $accessor === null ? null : $this->attributePart($accessor[0], $accessor[1], 'set', $isHashed);
    }

    /**
     * Whether reading $attribute off the model returns the value stored in its column: the
     * chain provably casts it to nothing, and declares no get accessor for it (a
     * `get{Studly}Attribute()` method, or an Attribute method with a `get`) and no override of
     * the methods that read attributes. False when the chain cannot be read.
     *
     * @param  bool  $readsCastsMethod  Whether the installed Laravel reads a casts() method
     */
    public function readsStoredValue(string $modelFqn, string $attribute, string $basePath, bool $readsCastsMethod = true): bool
    {
        $chain = $this->chainWithFiles(ltrim($modelFqn, '\\'), $basePath);
        if ($chain === null) {
            return false;
        }

        $classes = array_column($chain, 0);
        $cast = $readsCastsMethod ? $this->methodCast($classes, 0, $attribute) : self::ABSENT;
        if ($cast === self::ABSENT) {
            $cast = $this->propertyCast($classes, $attribute);
        }

        if ($cast !== self::ABSENT) {
            return false;
        }

        foreach (['get'.Str::studly($attribute).'Attribute', 'getAttribute', 'getAttributeValue', 'getAttributeFromArray', '__get'] as $name) {
            if ($this->findMethod($chain, $name, $basePath) !== null) {
                return false;
            }
        }

        $accessor = $this->findMethod($chain, Str::camel($attribute), $basePath);

        return $accessor === null || ($accessor !== false && $this->attributePart($accessor[0], $accessor[1], 'get', null) === null);
    }

    /**
     * The method PHP finds by $name on the first class of the chain: declared on a class, then
     * on its traits, then on its parent. Null when none declares it; false when a trait cannot
     * be read, or one outside the project declares it, since its body cannot be proven.
     *
     * @param  list<array{Stmt\Class_, array<Node>}>  $chain
     * @return array{Stmt\ClassMethod, array<Node>}|false|null
     */
    private function findMethod(array $chain, string $name, string $basePath): array|false|null
    {
        foreach ($chain as [$class, $fileAst]) {
            $found = $this->ownMethod($class, $fileAst, $name, $basePath, []);
            if ($found !== null) {
                return $found;
            }
        }

        return null;
    }

    /**
     * The method $name of a class or trait as PHP composes it: its own declaration, or else the
     * one its traits supply. Every trait use and adaptation in the body counts together, as PHP
     * applies them class-wide: an `insteadof` drops the excluded traits' method, an `as` with
     * a new name adds that trait method under the name, and an `as` that only changes the
     * visibility keeps the body. More than one candidate left is a conflict PHP refuses, and
     * proves nothing.
     *
     * @param  array<Node>  $fileAst
     * @param  array<string, true>  $visited  lower-cased traits already read on this path
     * @return array{Stmt\ClassMethod, array<Node>}|false|null
     */
    private function ownMethod(Stmt\Class_|Stmt\Trait_ $owner, array $fileAst, string $name, string $basePath, array $visited): array|false|null
    {
        $method = $owner->getMethod($name);
        if ($method !== null) {
            return [$method, $fileAst];
        }

        $traits = [];
        $adaptations = [];

        foreach ($owner->getTraitUses() as $use) {
            foreach ($use->traits as $traitName) {
                $traits[] = $this->nameIn($traitName, $fileAst, $owner);
            }

            $adaptations = [...$adaptations, ...$use->adaptations];
        }

        if ($traits === []) {
            return null;
        }

        $lower = strtolower($name);
        $excluded = [];
        $aliases = [];

        foreach ($adaptations as $adaptation) {
            $from = $adaptation->trait === null ? null : strtolower($this->nameIn($adaptation->trait, $fileAst, $owner));

            if ($adaptation instanceof Stmt\TraitUseAdaptation\Precedence && $adaptation->method->toLowerString() === $lower) {
                foreach ($adaptation->insteadof as $loser) {
                    $excluded[strtolower($this->nameIn($loser, $fileAst, $owner))] = true;
                }
            }

            if ($adaptation instanceof Stmt\TraitUseAdaptation\Alias
                && $adaptation->newName !== null
                && $adaptation->newName->toLowerString() === $lower) {
                $aliases[] = [$from, $adaptation->method->toString()];
            }
        }

        $candidates = [];

        foreach ($traits as $fqn) {
            if (isset($excluded[strtolower($fqn)])) {
                continue;
            }

            $found = $this->traitMethod($fqn, $fileAst, $name, $basePath, $visited);
            if ($found === false) {
                return false;
            }

            if ($found !== null) {
                $candidates[] = $found;
            }
        }

        foreach ($aliases as [$from, $source]) {
            $sources = [];

            foreach ($traits as $fqn) {
                if ($from !== null && strtolower($fqn) !== $from) {
                    continue;
                }

                $found = $this->traitMethod($fqn, $fileAst, $source, $basePath, $visited);
                if ($found === false) {
                    return false;
                }

                if ($found !== null) {
                    $sources[] = $found;
                }
            }

            if (count($sources) !== 1) {
                return false;
            }

            $candidates[] = $sources[0];
        }

        return $this->composedMethod($candidates);
    }

    /**
     * The method PHP keeps out of the trait methods left for one name. The same declaration
     * reached through two traits is one method, and an abstract declaration gives way to a
     * body. Two different bodies are a conflict PHP refuses, and prove nothing.
     *
     * @param  list<array{Stmt\ClassMethod, array<Node>}>  $candidates
     * @return array{Stmt\ClassMethod, array<Node>}|false|null
     */
    private function composedMethod(array $candidates): array|false|null
    {
        $distinct = [];
        foreach ($candidates as $candidate) {
            $distinct[spl_object_id($candidate[0])] = $candidate;
        }

        $bodies = array_values(array_filter($distinct, static fn (array $candidate): bool => ! $candidate[0]->isAbstract()));

        if (count($bodies) > 1) {
            return false;
        }

        return $bodies[0] ?? array_values($distinct)[0] ?? null;
    }

    /**
     * The method $name a used trait supplies, through its own uses too. False when the trait
     * cannot be read, or it uses itself.
     *
     * @param  array<Node>  $fileAst  AST of the file that uses the trait
     * @param  array<string, true>  $visited
     * @return array{Stmt\ClassMethod, array<Node>}|false|null
     */
    private function traitMethod(string $fqn, array $fileAst, string $name, string $basePath, array $visited): array|false|null
    {
        $key = strtolower($fqn);

        if (isset($visited[$key])) {
            return false;
        }

        // Where the trait is found can depend on the file that uses it, since a trait declared
        // beside a class is visible there only, so a miss is never kept.
        $trait = $this->traitInFile($fileAst, $fqn) ?? $this->traitDeclaration($fqn, $basePath);

        if ($trait === null) {
            // Laravel and its first-party packages declare no attribute accessor or mutator in
            // a trait, so one that cannot be located proves none.
            return str_starts_with($fqn, 'Illuminate\\') || str_starts_with($fqn, 'Laravel\\') ? null : false;
        }

        // The same declaration reached again, through a diamond of trait uses, gives the same
        // answer. The entry keeps the declaration, so a reused object id cannot match it.
        $memo = spl_object_id($trait[0]).'::'.strtolower($name);
        $entry = $this->traitMethods[$memo] ?? null;

        if ($entry === null || $entry[0] !== $trait[0]) {
            $entry = [$trait[0], $this->ownMethod($trait[0], $trait[1], $name, $basePath, [...$visited, $key => true])];
            $this->traitMethods[$memo] = $entry;
        }

        return $entry[1];
    }

    /**
     * The fully qualified name a class or trait name written in $owner's file resolves to.
     *
     * @param  array<Node>  $fileAst
     */
    private function nameIn(Node\Name $name, array $fileAst, Node $owner): string
    {
        $this->startTrackingImports();
        $this->trackImportsUntil($fileAst, $owner);

        return ltrim($this->resolvedClassFqn($name), '\\');
    }

    /**
     * A trait of $fqn declared in the same file as the class or trait that uses it.
     *
     * @param  array<Node>  $fileAst
     * @return array{Stmt\Trait_, array<Node>}|null
     */
    private function traitInFile(array $fileAst, string $fqn): ?array
    {
        foreach ((new NodeFinder)->findInstanceOf($fileAst, Stmt\Trait_::class) as $trait) {
            $this->startTrackingImports();
            $this->trackImportsUntil($fileAst, $trait);

            if (strcasecmp((string) $this->declarationFqn($trait), $fqn) === 0) {
                return [$trait, $fileAst];
            }
        }

        return null;
    }

    /**
     * A trait's declaration with its file's AST, read without loading any code: a project trait
     * from its file under app/, any other from the file a registered Composer autoloader maps
     * it to. Null when neither finds it.
     *
     * @return array{Stmt\Trait_, array<Node>}|null
     */
    private function traitDeclaration(string $fqn, string $basePath): ?array
    {
        if (str_starts_with($fqn, 'App\\')) {
            return $this->detector->findProjectTrait($fqn, $basePath);
        }

        foreach (spl_autoload_functions() as $autoloader) {
            if (! is_array($autoloader) || ! $autoloader[0] instanceof ClassLoader) {
                continue;
            }

            // findFile() maps the name to a path; unlike loadClass(), it includes nothing.
            $path = $autoloader[0]->findFile($fqn);

            if (is_string($path)) {
                return $this->detector->findTraitInFile($path, $fqn);
            }
        }

        return null;
    }

    /**
     * @param  \Closure(Expr): bool  $isHashed
     */
    private function setterHashes(Stmt\ClassMethod $method, string $attribute, \Closure $isHashed): bool
    {
        if ($method->isStatic() || $method->stmts === null) {
            return false;
        }

        $finder = new NodeFinder;
        $allowed = [];

        foreach ($finder->findInstanceOf($method->stmts, Expr\Assign::class) as $assignment) {
            $target = $assignment->var;

            if ($target instanceof Expr\ArrayDimFetch
                && $target->dim instanceof Node\Scalar\String_
                && $target->dim->value === $attribute
                && $this->isThisAttributes($target->var)
                && $isHashed($assignment->expr)) {
                $allowed[spl_object_id($target->var)] = true;
            }
        }

        if ($allowed === []) {
            return false;
        }

        // $this may only be the object a property is read off or a method called on. Handed to
        // anything else, assigned or passed on, another name could write its attributes.
        $receivers = [];
        foreach ($finder->find($method->stmts, static fn (Node $node): bool => $node instanceof Expr\PropertyFetch
            || $node instanceof Expr\NullsafePropertyFetch
            || $node instanceof Expr\MethodCall
            || $node instanceof Expr\NullsafeMethodCall) as $access) {
            if ($access instanceof Expr\PropertyFetch || $access instanceof Expr\NullsafePropertyFetch
                || $access instanceof Expr\MethodCall || $access instanceof Expr\NullsafeMethodCall) {
                $receivers[spl_object_id($access->var)] = true;
            }
        }

        $reaches = $finder->findFirst($method->stmts, function (Node $node) use ($allowed, $receivers): bool {
            if ($node instanceof Expr\Variable && $node->name === 'this') {
                return ! isset($receivers[spl_object_id($node)]);
            }

            if ($node instanceof Expr\PropertyFetch || $node instanceof Expr\NullsafePropertyFetch) {
                return ! $node->name instanceof Node\Identifier
                    || ($this->isThisAttributes($node) && ! isset($allowed[spl_object_id($node)]));
            }

            if ($node instanceof Expr\MethodCall || $node instanceof Expr\NullsafeMethodCall || $node instanceof Expr\StaticCall) {
                return ! $node->name instanceof Node\Identifier
                    || in_array(strtolower($node->name->name), self::ATTRIBUTE_SETTING_METHODS, true);
            }

            return false;
        });

        return $reaches === null;
    }

    private function isThisAttributes(Expr $expr): bool
    {
        return $expr instanceof Expr\PropertyFetch
            && $expr->var instanceof Expr\Variable && $expr->var->name === 'this'
            && $expr->name instanceof Node\Identifier && $expr->name->name === 'attributes';
    }

    /**
     * What an Attribute accessor and mutator method says about its `get` or `set`. Null when
     * Laravel does not treat the method as one, its return type not being the Attribute class,
     * or when it provably has no such part. For `set`, true when every value it returns is
     * hashed per $isHashed. False when the part exists and is not proven, or the method cannot
     * be read.
     *
     * @param  array<Node>  $fileAst
     * @param  'get'|'set'  $part
     * @param  (\Closure(Expr): bool)|null  $isHashed
     */
    private function attributePart(Stmt\ClassMethod $method, array $fileAst, string $part, ?\Closure $isHashed): ?bool
    {
        if (! $this->returnsAttribute($method, $fileAst)) {
            return null;
        }

        $stmts = $method->stmts;
        if ($stmts === null || count($stmts) !== 1 || ! $stmts[0] instanceof Stmt\Return_) {
            return false;
        }

        $expr = $stmts[0]->expr;

        if (! ($expr instanceof Expr\StaticCall || $expr instanceof Expr\New_)
            || ! $expr->class instanceof Node\Name
            || ! $this->namesAttributeClass($expr->class, $fileAst, $method)) {
            return false;
        }

        // Positions of get and set: Attribute::make() and the constructor take both,
        // Attribute::get() and Attribute::set() only their own.
        $factory = $expr instanceof Expr\StaticCall
            ? ($expr->name instanceof Node\Identifier ? $expr->name->toLowerString() : '')
            : 'make';
        $positions = match ($factory) {
            'make' => ['get' => 0, 'set' => 1],
            'get' => ['get' => 0],
            'set' => ['set' => 0],
            default => null,
        };

        if ($positions === null) {
            return false;
        }

        $value = null;

        foreach ($expr->args as $position => $arg) {
            if (! $arg instanceof Node\Arg || $arg->unpack) {
                return false;
            }

            $name = $arg->name?->toString() ?? array_search($position, $positions, true);
            if ($name === $part && ! ($arg->value instanceof Expr\ConstFetch && $arg->value->name->toLowerString() === 'null')) {
                $value = $arg->value;
            }
        }

        if ($value === null) {
            return null;
        }

        if ($isHashed === null) {
            return false;
        }

        if ($value instanceof Expr\ArrowFunction) {
            return $isHashed($value->expr);
        }

        if (! $value instanceof Expr\Closure) {
            return false;
        }

        $returns = (new NodeFinder)->findInstanceOf($value->stmts, Stmt\Return_::class);

        foreach ($returns as $return) {
            if ($return->expr === null || ! $isHashed($return->expr)) {
                return false;
            }
        }

        return $returns !== [];
    }

    /**
     * Whether the method declares the return type Laravel requires of an Attribute accessor and
     * mutator, which it reads with ReflectionNamedType: the Attribute class, alone, nullable, or
     * in a union with null only, which PHP also reflects as a named type.
     *
     * @param  array<Node>  $fileAst
     */
    private function returnsAttribute(Stmt\ClassMethod $method, array $fileAst): bool
    {
        $type = $method->returnType;

        if ($type instanceof Node\NullableType) {
            $type = $type->type;
        } elseif ($type instanceof Node\UnionType && count($type->types) === 2) {
            $others = array_values(array_filter(
                $type->types,
                static fn (Node $member): bool => ! ($member instanceof Node\Identifier && $member->toLowerString() === 'null'),
            ));
            $type = count($others) === 1 ? $others[0] : null;
        }

        return $type instanceof Node\Name && $this->namesAttributeClass($type, $fileAst, $method);
    }

    /**
     * Whether a name written in a model or trait resolves, through its file's imports, to
     * Illuminate\Database\Eloquent\Casts\Attribute.
     *
     * @param  array<Node>  $fileAst
     */
    private function namesAttributeClass(Node\Name $name, array $fileAst, Node $at): bool
    {
        $this->startTrackingImports();
        $this->trackImportsUntil($fileAst, $at);

        return strtolower(ltrim($this->resolvedClassFqn($name), '\\')) === 'illuminate\\database\\eloquent\\casts\\attribute';
    }

    /**
     * The model's declaration followed by each project parent, up to but excluding the Eloquent
     * base class the chain ends at. Null when the chain cannot be read to such a base.
     *
     * @return list<Stmt\Class_>|null
     */
    private function chainFor(string $fqn, string $basePath): ?array
    {
        $chain = $this->chainWithFiles($fqn, $basePath);

        return $chain === null ? null : array_column($chain, 0);
    }

    /**
     * chainFor(), each class with the AST of its file.
     *
     * @return list<array{Stmt\Class_, array<Node>}>|null
     */
    private function chainWithFiles(string $fqn, string $basePath): ?array
    {
        $chain = [];
        $visited = [];

        while (true) {
            $lower = strtolower($fqn);
            if (isset($visited[$lower])) {
                return null;
            }
            $visited[$lower] = true;

            $found = $this->detector->findProjectClass($fqn, $basePath);
            if ($found === null) {
                return null;
            }

            [$class, $fileAst] = $found;
            if ($class->extends === null) {
                return null;
            }

            $chain[] = $found;

            $this->startTrackingImports();
            $this->trackImportsUntil($fileAst, $class);
            $fqn = $this->resolvedClassFqn($class->extends);

            if (EloquentModelDetector::isEloquentBaseClass($fqn)) {
                return $chain;
            }
        }
    }

    /**
     * What the casts() method in effect from $level up says about $attribute.
     *
     * @param  list<Stmt\Class_>  $chain
     */
    private function methodCast(array $chain, int $level, string $attribute): string|false|null
    {
        for ($index = $level; $index < count($chain); $index++) {
            $method = $chain[$index]->getMethod('casts');
            if ($method === null) {
                continue;
            }

            $stmts = $method->stmts;
            if ($method->isStatic() || $stmts === null || count($stmts) !== 1
                || ! $stmts[0] instanceof Stmt\Return_ || $stmts[0]->expr === null) {
                return null;
            }

            return $this->expressionCast($stmts[0]->expr, $chain, $index, $attribute);
        }

        // Model::casts() returns an empty array.
        return self::ABSENT;
    }

    /**
     * What the nearest $casts property declaration says about $attribute.
     *
     * @param  list<Stmt\Class_>  $chain
     */
    private function propertyCast(array $chain, string $attribute): string|false|null
    {
        foreach ($chain as $class) {
            foreach ($class->getProperties() as $property) {
                if ($property->isStatic()) {
                    continue;
                }

                foreach ($property->props as $prop) {
                    if ($prop->name->toString() !== 'casts') {
                        continue;
                    }

                    return $prop->default instanceof Expr\Array_
                        ? $this->arrayCast($prop->default, $attribute)
                        : null;
                }
            }
        }

        // Model declares `protected $casts = []`.
        return self::ABSENT;
    }

    /**
     * What an expression a casts() method returns says about $attribute, following
     * `parent::casts()` to the next class up the chain.
     *
     * @param  list<Stmt\Class_>  $chain
     */
    private function expressionCast(Expr $expr, array $chain, int $level, string $attribute): string|false|null
    {
        if ($expr instanceof Expr\Array_) {
            return $this->arrayCast($expr, $attribute);
        }

        // The left operand of a union wins a key both operands hold.
        if ($expr instanceof Expr\BinaryOp\Plus) {
            $left = $this->expressionCast($expr->left, $chain, $level, $attribute);

            return $left === self::ABSENT ? $this->expressionCast($expr->right, $chain, $level, $attribute) : $left;
        }

        // A later array_merge() argument wins a key an earlier one holds.
        if ($expr instanceof Expr\FuncCall && $expr->name instanceof Node\Name && $expr->name->toLowerString() === 'array_merge') {
            $cast = self::ABSENT;

            foreach ($expr->args as $arg) {
                if (! $arg instanceof Node\Arg || $arg->unpack) {
                    $cast = null;

                    continue;
                }

                $argCast = $this->expressionCast($arg->value, $chain, $level, $attribute);
                if ($argCast !== self::ABSENT) {
                    $cast = $argCast;
                }
            }

            return $cast;
        }

        if ($expr instanceof Expr\StaticCall
            && $expr->class instanceof Node\Name && $expr->class->toLowerString() === 'parent'
            && $expr->name instanceof Node\Identifier && $expr->name->toLowerString() === 'casts'
            && $expr->args === []) {
            return $this->methodCast($chain, $level + 1, $attribute);
        }

        return null;
    }

    /**
     * What an array literal says about $attribute. A later item wins a key an earlier one
     * holds, as PHP builds the array.
     */
    private function arrayCast(Expr\Array_ $array, string $attribute): string|false|null
    {
        $cast = self::ABSENT;

        foreach ($array->items as $item) {
            if (! $item instanceof Expr\ArrayItem) {
                continue;
            }

            if ($item->unpack) {
                $cast = null;

                continue;
            }

            // An integer key never names an attribute.
            if ($item->key === null || $item->key instanceof Node\Scalar\Int_) {
                continue;
            }

            if (! $item->key instanceof Node\Scalar\String_) {
                $cast = null;

                continue;
            }

            if ($item->key->value === $attribute) {
                $cast = $item->value instanceof Node\Scalar\String_ ? $item->value->value : null;
            }
        }

        return $cast;
    }
}
