<?php

declare(strict_types=1);

namespace ShieldCI\Support;

use PhpParser\Node;
use PhpParser\Node\Stmt;
use ShieldCI\AnalyzersCore\Support\AstParser;
use ShieldCI\AnalyzersCore\Support\FileParser;

/**
 * Finds the declaration of a class an installed Composer package provides, without loading it.
 *
 * The packages are read from the analyzed project's vendor/composer/installed.json, in Composer
 * 2's `{"packages": [...]}` form or Composer 1's bare list, as JSON only. Each package's PSR-4
 * and PSR-0 prefixes are resolved against its `install-path`, relative to vendor/composer/, or
 * vendor/<name> when it has none. As Composer's ClassLoader does, every PSR-4 prefix is tried
 * before any PSR-0 prefix, longest first, and the first candidate file that exists is the only
 * one parsed for a class of that name.
 *
 * A class only a classmap, a `files` entry or a package missing from installed.json provides
 * is not found, since neither a classmap nor those files are read. Nor is an interface, a
 * trait or an enum of the name, or a class declared inside a condition or a function rather
 * than at the top level of its file or namespace. The caller treats each as unknown.
 *
 * @internal This class is an implementation detail shared between this package's analyzers,
 * and its shape is not covered by the package's backward-compatibility promise.
 */
final class VendorClassLocator
{
    /**
     * Each autoload prefix with the directory it maps to and whether it is PSR-0, PSR-4 before
     * PSR-0 and longest prefix first within each; null until installed.json is read.
     *
     * @var list<array{string, string, bool}>|null
     */
    private ?array $mappings = null;

    /** @var array<string, array{Stmt\ClassLike, array<Node>}|null> */
    private array $found = [];

    public function __construct(
        private readonly AstParser $parser,
        private readonly string $basePath,
    ) {}

    /**
     * The class declaration of a fully qualified name, with the AST of its file. Null when no
     * installed package maps the name to a file declaring a class of it.
     *
     * @return array{Stmt\Class_, array<Node>}|null
     */
    public function findClass(string $fqn): ?array
    {
        $found = $this->declarationOf($fqn);

        return $found !== null && $found[0] instanceof Stmt\Class_ ? [$found[0], $found[1]] : null;
    }

    /**
     * The trait declaration of a fully qualified name, with the AST of its file, found as
     * findClass() finds a class. Null when no installed package maps the name to a file
     * declaring a trait of it.
     *
     * @return array{Stmt\Trait_, array<Node>}|null
     */
    public function findTrait(string $fqn): ?array
    {
        $found = $this->declarationOf($fqn);

        return $found !== null && $found[0] instanceof Stmt\Trait_ ? [$found[0], $found[1]] : null;
    }

    /**
     * The class-like declaration of a fully qualified name, with the AST of its file, memoized.
     *
     * @return array{Stmt\ClassLike, array<Node>}|null
     */
    private function declarationOf(string $fqn): ?array
    {
        $fqn = ltrim($fqn, '\\');

        if (array_key_exists($fqn, $this->found)) {
            return $this->found[$fqn];
        }

        // Composer's ClassLoader loads the first candidate file that exists, so that file alone
        // answers, whatever it declares.
        foreach ($this->candidateFiles($fqn) as $file) {
            if (is_file($file)) {
                $ast = $this->parser->parseFile($file);
                $declaration = self::topLevelDeclarationIn($ast, $fqn);

                return $this->found[$fqn] = $declaration === null ? null : [$declaration, $ast];
            }
        }

        return $this->found[$fqn] = null;
    }

    /**
     * The files the installed packages' prefixes map a class to, in the order Composer's
     * ClassLoader tries them: every PSR-4 prefix, longest first, then every PSR-0 prefix,
     * longest first.
     *
     * @return list<string>
     */
    private function candidateFiles(string $fqn): array
    {
        $files = [];

        foreach ($this->mappings() as [$prefix, $directory, $psr0]) {
            if (! str_starts_with($fqn, $prefix)) {
                continue;
            }

            if ($psr0) {
                $position = (int) strrpos($fqn, '\\');
                $namespace = $position > 0 ? substr($fqn, 0, $position + 1) : '';
                $class = $position > 0 ? substr($fqn, $position + 1) : $fqn;
                $relative = str_replace('\\', '/', $namespace).str_replace('_', '/', $class);
            } else {
                $relative = str_replace('\\', '/', substr($fqn, strlen($prefix)));
            }

            $files[] = $directory.'/'.$relative.'.php';
        }

        return $files;
    }

    /**
     * @return list<array{string, string, bool}>
     */
    private function mappings(): array
    {
        if ($this->mappings !== null) {
            return $this->mappings;
        }

        $composerDir = rtrim($this->basePath, '/').'/vendor/composer';
        $content = FileParser::readFile($composerDir.'/installed.json');
        $data = $content !== null ? json_decode($content, true) : null;
        $packages = is_array($data) ? ($data['packages'] ?? $data) : [];

        $mappings = [];

        foreach (is_array($packages) ? $packages : [] as $package) {
            if (! is_array($package)) {
                continue;
            }

            $root = $this->installPath($package, $composerDir);
            $autoload = is_array($package['autoload'] ?? null) ? $package['autoload'] : [];

            if ($root === null) {
                continue;
            }

            foreach (['psr-4' => false, 'psr-0' => true] as $standard => $psr0) {
                $prefixes = is_array($autoload[$standard] ?? null) ? $autoload[$standard] : [];

                foreach ($prefixes as $prefix => $directories) {
                    foreach (is_array($directories) ? $directories : [$directories] as $directory) {
                        if (is_string($directory)) {
                            $mappings[] = [ltrim((string) $prefix, '\\'), rtrim($root.'/'.$directory, '/'), $psr0];
                        }
                    }
                }
            }
        }

        usort($mappings, static fn (array $a, array $b): int => [$a[2], strlen($b[0])] <=> [$b[2], strlen($a[0])]);

        return $this->mappings = $mappings;
    }

    /**
     * The directory a package is installed in: its `install-path`, relative to vendor/composer/,
     * or vendor/<name>. Null for a package with neither.
     *
     * @param  array<mixed>  $package
     */
    private function installPath(array $package, string $composerDir): ?string
    {
        if (is_string($package['install-path'] ?? null)) {
            return $composerDir.'/'.$package['install-path'];
        }

        return is_string($package['name'] ?? null) ? dirname($composerDir).'/'.$package['name'] : null;
    }

    /**
     * The class, interface, trait or enum a file declares at its top level, or a namespace's,
     * under a fully qualified name, compared without case as PHP compares class names. Null
     * when the file declares none. Only those statements are read, never an expression inside
     * them, so a file holding an expression too deep to walk is still read.
     *
     * @param  array<Node>  $ast
     */
    public static function topLevelDeclarationIn(array $ast, string $fqn): ?Stmt\ClassLike
    {
        $scopes = [['', $ast]];

        foreach ($ast as $stmt) {
            if ($stmt instanceof Stmt\Namespace_) {
                $scopes[] = [$stmt->name?->toString() ?? '', $stmt->stmts];
            }
        }

        foreach ($scopes as [$namespace, $stmts]) {
            foreach ($stmts as $stmt) {
                if (! $stmt instanceof Stmt\ClassLike || $stmt->name === null) {
                    continue;
                }

                $declared = ($namespace === '' ? '' : $namespace.'\\').$stmt->name->toString();
                if (strcasecmp($declared, ltrim($fqn, '\\')) === 0) {
                    return $stmt;
                }
            }
        }

        return null;
    }
}
