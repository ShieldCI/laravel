<?php

declare(strict_types=1);

namespace ShieldCI\Support;

use Illuminate\Support\Str;
use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Stmt;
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
 * cast, so declaresSetMutator() reports whether the same chain declares one.
 */
final class ModelCastResolver
{
    use TracksImportedNames;

    /**
     * Marks an attribute the casts read so far provably leave uncast, as opposed to null,
     * which marks one they cannot answer for.
     */
    private const ABSENT = false;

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
     * Whether $modelFqn or a project parent declares a set mutator for $attribute, which
     * Eloquent's setAttribute() runs instead of the cast: a `set{Studly}Attribute()` method, or
     * a method named for the attribute in camel case, the form of an Attribute accessor and
     * mutator. Any method of that name counts, whatever it returns. Null when the chain cannot
     * be read, as for castFor().
     */
    public function declaresSetMutator(string $modelFqn, string $attribute, string $basePath): ?bool
    {
        $chain = $this->chainFor(ltrim($modelFqn, '\\'), $basePath);
        if ($chain === null) {
            return null;
        }

        $names = ['set'.Str::studly($attribute).'Attribute', Str::camel($attribute)];

        foreach ($chain as $class) {
            foreach ($names as $name) {
                if ($class->getMethod($name) !== null) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * The model's declaration followed by each project parent, up to but excluding the Eloquent
     * base class the chain ends at. Null when the chain cannot be read to such a base.
     *
     * @return list<Stmt\Class_>|null
     */
    private function chainFor(string $fqn, string $basePath): ?array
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

            $chain[] = $class;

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
