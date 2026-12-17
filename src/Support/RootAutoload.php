<?php

declare(strict_types=1);

namespace ShieldCI\Support;

use PhpParser\Node\Stmt\ClassLike;
use ShieldCI\AnalyzersCore\Support\AstParser;
use ShieldCI\AnalyzersCore\Support\FileParser;

/**
 * Tells an optimized Composer dump from a plain one by the root package's own classes.
 *
 * Every dump puts the classes of `classmap` rules in the classmap. An optimized one adds the
 * classes under the PSR-4 and PSR-0 directories whose name matches their path, except those
 * exclude-from-classmap covers or vendor/ holds. Such a class of the root package is in the
 * classmap only after an optimized dump.
 *
 * @internal This class is an implementation detail of this package's analyzers, and its shape
 * is not covered by the package's backward-compatibility promise.
 */
final class RootAutoload
{
    /** The file extensions Composer scans for classes. */
    private const EXTENSIONS = ['php', 'inc', 'hh'];

    /** The directories Composer skips besides hidden ones. */
    private const VCS_DIRECTORIES = ['_svn', 'CVS', '_darcs'];

    /**
     * The PSR-4 and PSR-0 rules, each with its directory's spellings() and exclusionsFor() it.
     *
     * @var list<array{psr0: bool, prefix: string, paths: list<string>, excluded: string|null}>
     */
    private array $rules = [];

    /**
     * The same for each path of a `classmap` rule.
     *
     * @var list<array{paths: list<string>, excluded: string|null}>
     */
    private array $classmapPaths = [];

    private readonly string $vendor;

    /**
     * Each exclude-from-classmap pattern as a regular expression, by the path before its first
     * wildcard.
     *
     * @var list<array{path: string, regex: string}>
     */
    private array $exclusions;

    private readonly string $root;

    /**
     * @param  array<mixed>  $autoload  composer.json's `autoload` section
     */
    public function __construct(
        private readonly AstParser $parser,
        array $autoload,
        string $basePath,
        string $vendorPath,
    ) {
        $this->root = self::resolve($basePath);
        $this->vendor = self::resolve($vendorPath);
        $this->exclusions = $this->compileExclusions(self::strings($autoload['exclude-from-classmap'] ?? null));
        // No scanned directory starts with a "*" path, so this one concerns those that hold vendor/.
        $this->exclusions[] = ['path' => $this->vendor.'/*', 'regex' => preg_quote($this->vendor).'($|/)'];

        foreach (self::strings($autoload['classmap'] ?? null) as $path) {
            $path = $this->absolute($path);

            $isGlob = str_contains($path, '*');

            foreach ($isGlob ? (@glob($path, GLOB_ONLYDIR) ?: []) : [$path] as $match) {
                $paths = $this->spellings($match);
                // Every exclusion path starts with '', as Composer drops none for a glob.
                $this->classmapPaths[] = ['paths' => $paths, 'excluded' => $this->exclusionsFor($isGlob ? [''] : $paths)];
            }
        }

        foreach (['psr-4', 'psr-0'] as $standard) {
            $prefixes = $autoload[$standard] ?? null;

            foreach (is_array($prefixes) ? $prefixes : [] as $prefix => $directories) {
                foreach (is_string($prefix) ? self::strings((array) $directories) : [] as $directory) {
                    $paths = $this->spellings($directory);

                    $this->rules[] = [
                        'psr0' => $standard === 'psr-0',
                        'prefix' => ltrim((string) $prefix, '\\'),
                        'paths' => $paths,
                        'excluded' => $this->exclusionsFor($paths),
                    ];
                }
            }
        }
    }

    /**
     * Each PSR-4 and PSR-0 rule as one string, equal for two spellings of the same rule.
     *
     * @return list<string>
     */
    public function rules(): array
    {
        return array_map(
            static fn (array $rule): string => ($rule['psr0'] ? 'psr-0 ' : 'psr-4 ').$rule['prefix'].' '.$rule['paths'][0],
            $this->rules
        );
    }

    /**
     * Whether an optimized dump wrote the classmap: null when that dump adds no class a plain
     * one leaves out, so the two cannot be told apart.
     *
     * The classmap is read first, as one entry settles an optimized dump without opening a
     * file, and a class added to the project since that dump does not count against it.
     *
     * @param  array<mixed>  $classMap  class name => file
     */
    public function isOptimizedIn(array $classMap): ?bool
    {
        foreach ($classMap as $class => $file) {
            if (is_string($class) && is_string($file) && ! str_contains($file, "\0") && $this->isAddedByOptimizing($class, $file)) {
                return true;
            }
        }

        foreach ($this->rules as $rule) {
            foreach ($this->filesIn($rule['paths'][0], $rule['excluded']) as $file) {
                foreach ($this->classesIn($file) as $class) {
                    if (! isset($classMap[$class]) && self::complies($rule, $class, [$file])) {
                        return false;
                    }
                }
            }
        }

        return null;
    }

    private function isAddedByOptimizing(string $class, string $file): bool
    {
        // A dependency's `classmap` rule brings classes of vendor/ into a plain dump too.
        if (self::within([self::fold($file)], [$this->vendor])) {
            return false;
        }

        $spellings = $this->spellings($file);

        foreach ($this->rules as $rule) {
            if (self::complies($rule, $class, $spellings) && $this->isScanned($spellings, $rule['excluded'])) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether only an optimized dump scans a file below a rule's directory: not one the
     * directory's exclusions match, or one a `classmap` rule brings in anyway.
     *
     * @param  list<string>  $spellings
     */
    private function isScanned(array $spellings, ?string $excluded): bool
    {
        if (self::isExcluded($spellings, $excluded)) {
            return false;
        }

        foreach ($this->classmapPaths as $classmap) {
            if (self::within($spellings, $classmap['paths']) && ! self::isExcluded($spellings, $classmap['excluded'])) {
                return false;
            }
        }

        return true;
    }

    /**
     * Whether a class has the name its file's path gives it under a rule, as Composer compares
     * them: PSR-4 drops as many characters as the prefix has without reading them.
     *
     * @param  array{psr0: bool, prefix: string, paths: list<string>, excluded: string|null}  $rule
     * @param  list<string>  $spellings
     */
    private static function complies(array $rule, string $class, array $spellings): bool
    {
        if ($rule['psr0']) {
            if (! str_starts_with($class, $rule['prefix'])) {
                return false;
            }

            $position = strrpos($class, '\\');
            $start = $position === false ? 0 : $position + 1;
            $path = substr($class, 0, $start).str_replace('_', '/', substr($class, $start));
        } else {
            $path = substr($class, strlen($rule['prefix']));
        }

        $path = str_replace('\\', '/', $path);

        foreach ($spellings as $file) {
            foreach ($rule['paths'] as $directory) {
                if (preg_replace('#\.[^./]*$#', '', $file) === $directory.'/'.$path) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * The files below a directory that only an optimized dump scans. An unreadable directory
     * yields none, and a symlink back to an enclosing directory is not entered again.
     *
     * @param  array<string, true>  $entered  resolved paths of the enclosing directories
     * @return \Generator<int, string>
     */
    private function filesIn(string $directory, ?string $excluded, array $entered = []): \Generator
    {
        $resolved = self::resolve($directory);

        if (isset($entered[$resolved]) || self::isExcluded([$directory], $excluded)) {
            return;
        }

        $entered[$resolved] = true;

        foreach (@is_dir($directory) ? (@scandir($directory) ?: []) : [] as $name) {
            $path = $directory.'/'.$name;

            if ($name[0] === '.') {
                continue;
            }

            if (@is_dir($path)) {
                yield from in_array($name, self::VCS_DIRECTORIES, true) ? [] : $this->filesIn($path, $excluded, $entered);
            } elseif (in_array(pathinfo($name, PATHINFO_EXTENSION), self::EXTENSIONS, true) && $this->isScanned($this->spellings($path), $excluded)) {
                yield $path;
            }
        }
    }

    /**
     * The fully qualified names a file declares; none when it cannot be read or parsed.
     *
     * @return list<string>
     */
    private function classesIn(string $file): array
    {
        $source = FileParser::readFile($file) ?? '';

        // Composer passes over a file without whitespace after one of these keywords.
        if (preg_match('{\b(?:class|interface|trait|enum)\s}i', $source) !== 1) {
            return [];
        }

        // parseCode() and not parseFile(), which would keep every tree of the project.
        $ast = $this->parser->parseCode($source);
        $this->parser->resolveNames($ast, ['replaceNodes' => false]);
        $classes = [];

        foreach ($this->parser->findNodes($ast, ClassLike::class) as $node) {
            if ($node instanceof ClassLike && isset($node->namespacedName)) {
                $classes[] = $node->namespacedName->toString();
            }
        }

        return $classes;
    }

    /**
     * exclude-from-classmap as the regular expressions Composer compiles it to. "**" crosses
     * directories and "*" does not, a match ends at a path segment, and leading "./" and "../"
     * resolve against the project root.
     *
     * @param  list<string>  $patterns
     * @return list<array{path: string, regex: string}>
     */
    private function compileExclusions(array $patterns): array
    {
        $compiled = [];

        foreach ($patterns as $pattern) {
            $pattern = (string) preg_replace('{/+}', '/', trim(str_replace('\\', '/', $pattern), '/'));
            $up = preg_match('{^(?:\.{1,2}/)+}', $pattern, $matches) === 1 ? $matches[0] : '';
            $root = @realpath($this->root.'/'.$up);

            if ($root !== false) {
                $path = str_replace('\\', '/', $root).'/'.substr($pattern, strlen($up));
                $compiled[] = [
                    'path' => explode('*', $path)[0],
                    'regex' => strtr(preg_quote($path), ['\\*\\*' => '.+?', '\\*' => '[^/]+?']).'($|/)',
                ];
            }
        }

        return $compiled;
    }

    /**
     * The exclusions Composer applies while it scans a directory, as one regular expression:
     * those whose path leads to the directory or below it. The rest are dropped, so they do
     * not match the target of a symlink found there either.
     *
     * @param  list<string>  $paths  the directory's spellings()
     */
    private function exclusionsFor(array $paths): ?string
    {
        $regexes = [];

        foreach ($this->exclusions as $exclusion) {
            foreach ($paths as $path) {
                if (str_starts_with($exclusion['path'], $path) || str_starts_with($path, $exclusion['path'])) {
                    $regexes[] = $exclusion['regex'];
                    break;
                }
            }
        }

        return $regexes === [] ? null : '{('.implode('|', $regexes).')}';
    }

    /**
     * @param  list<string>  $spellings
     */
    private static function isExcluded(array $spellings, ?string $excluded): bool
    {
        return $excluded !== null && preg_grep($excluded, $spellings) !== [];
    }

    /**
     * A path as written and with its symlinks resolved, both absolute.
     *
     * @return list<string>
     */
    private function spellings(string $path): array
    {
        $path = $this->absolute($path);

        return array_values(array_unique([$path, self::resolve($path)]));
    }

    private function absolute(string $path): string
    {
        $path = str_replace('\\', '/', $path);

        return self::fold(preg_match('#^(?:/|[A-Za-z]:/)#', $path) === 1 ? $path : $this->root.'/'.$path);
    }

    /**
     * The path with its symlinks resolved, or as written when it does not exist.
     */
    private static function resolve(string $path): string
    {
        // Resolved as written: folded first, "link/.." would name the link's own parent.
        $resolved = @realpath($path);

        return $resolved === false ? self::fold($path) : rtrim(str_replace('\\', '/', $resolved), '/');
    }

    /**
     * The path with forward slashes and without empty, "." and ".." segments.
     */
    private static function fold(string $path): string
    {
        $path = str_replace('\\', '/', $path);

        if (preg_match('#/\.{0,2}(?:/|$)#', $path) !== 1) {
            return $path;
        }

        $segments = [];

        foreach (explode('/', $path) as $index => $segment) {
            if ($segment === '..') {
                array_splice($segments, max(1, count($segments) - 1));
            } elseif ($index === 0 || ($segment !== '' && $segment !== '.')) {
                $segments[] = $segment;
            }
        }

        return implode('/', $segments);
    }

    /**
     * Whether any of the paths is one of the directories or files, or lies below it.
     *
     * @param  list<string>  $paths
     * @param  list<string>  $containers
     */
    private static function within(array $paths, array $containers): bool
    {
        foreach ($paths as $path) {
            foreach ($containers as $container) {
                if (str_starts_with($path.'/', $container.'/')) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * The strings of a composer.json list without those that cannot be a path; none for
     * anything but a list, as Composer reads it.
     *
     * @return list<string>
     */
    private static function strings(mixed $value): array
    {
        return array_values(array_filter(
            is_array($value) ? $value : [],
            static fn (mixed $item): bool => is_string($item) && ! str_contains($item, "\0")
        ));
    }
}
