<?php

declare(strict_types=1);

namespace ShieldCI\Concerns;

use PhpParser\Node\Stmt;
use PhpParser\NodeFinder;
use ShieldCI\AnalyzersCore\Abstracts\AbstractAnalyzer;
use ShieldCI\AnalyzersCore\Support\AstParser;

/**
 * Trait for classifying files by their role in a Laravel project.
 *
 * Provides helper methods to identify test files, development-only files,
 * and console commands — allowing analyzers to skip files that shouldn't
 * trigger production-focused checks.
 *
 * Every check reads the project-relative path, so the directories above the base path
 * (a checkout under /srv/tests/ or ~/Console/Commands/) do not classify the whole project.
 * Within the project, a tests or database directory classifies its files wherever it sits,
 * under app/ or a module included. A singular test directory classifies its files only at
 * the project root.
 *
 * isDevelopmentFile() parses through the analyzer's own $parser, so its AST is the cached
 * one the analysis pass reads next.
 *
 * @phpstan-require-extends AbstractAnalyzer
 */
trait ClassifiesFiles
{
    /**
     * Check if file is a test file: one in a tests directory, matched case-insensitively and
     * wherever it sits, so a module's Tests/ under app/ counts too, or one in a singular test
     * directory at the project root, matched case-insensitively.
     *
     * A singular test directory deeper down (app/Http/Controllers/Test/) is application code,
     * and so is a class named like a test (SplitTest.php) elsewhere. The root rule reads only
     * a file inside the base path, so one outside it is never classified by the directories
     * its full path starts with.
     */
    private function isTestFile(string $file): bool
    {
        if (str_contains(strtolower($this->projectPath($file)), '/tests/')) {
            return true;
        }

        $relative = $this->pathInsideProject($file);

        return $relative !== null && str_starts_with(strtolower($relative), 'test/');
    }

    /**
     * Check if file is a development helper file: a seeder, factory or migration.
     *
     * That is a file in a database directory, or, wherever it sits, a file named like a
     * migration, *Factory.php or *Seeder.php declaring a class whose direct parent is the
     * matching Laravel class (or, for a factory or seeder, a base named like one). A class
     * only named like a factory (ClientFactory.php) is application code.
     */
    private function isDevelopmentFile(string $file): bool
    {
        return $this->inDatabaseDirectory($file) || $this->declaresScaffoldingClass($file);
    }

    /**
     * Whether the project path holds a seeders, seeds, factories or migrations directory
     * under database/, matched case-insensitively and wherever it sits, so a module's
     * Database/Seeders/ counts too, under app/ or not.
     */
    private function inDatabaseDirectory(string $file): bool
    {
        $path = strtolower($this->projectPath($file));

        foreach (['/database/seeders/', '/database/seeds/', '/database/factories/', '/database/migrations/'] as $dir) {
            if (str_contains($path, $dir)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether the file declares a class, named or anonymous, whose direct parent makes it
     * Laravel scaffolding. The parent is resolved through the file's imports, so an alias
     * counts and a bare Factory or Seeder from another namespace does not.
     *
     * Only a file named the way Laravel names the kind is parsed, so every other file costs
     * nothing, and the name decides which parent counts:
     * - a migration (2024_01_01_000000_create_posts.php) must extend Migration;
     * - *Factory.php must extend Factory, or a base whose short name ends in Factory
     *   (BaseFactory), since a project's factories often share one;
     * - *Seeder.php likewise extends Seeder or a base whose short name ends in Seeder.
     *
     * Only the direct parent is read; ancestry is not walked. A file that does not parse
     * declares nothing.
     */
    private function declaresScaffoldingClass(string $file): bool
    {
        $name = strtolower(basename(str_replace('\\', '/', $file)));

        [$laravelParent, $baseSuffix] = match (true) {
            preg_match('/^\d{4}_\d{2}_\d{2}_\d{6}_\w+\.php$/', $name) === 1 => ['illuminate\database\migrations\migration', null],
            str_ends_with($name, 'factory.php') => ['illuminate\database\eloquent\factories\factory', 'factory'],
            str_ends_with($name, 'seeder.php') => ['illuminate\database\seeder', 'seeder'],
            default => [null, null],
        };

        if ($laravelParent === null) {
            return false;
        }

        // Only the parse is guarded: a parser that throws here leaves the file unclassified,
        // so the analyzer's own per-file handling meets the same failure where it can absorb it.
        try {
            $ast = $this->parser->parseFile($file);
        } catch (\Throwable) {
            return false;
        }

        $resolver = new AstParser;

        foreach ((new NodeFinder)->findInstanceOf($ast, Stmt\Class_::class) as $class) {
            if ($class->extends === null) {
                continue;
            }

            $parent = strtolower(ltrim((string) $resolver->resolveClassName($ast, $class->extends), '\\'));

            if ($parent === $laravelParent) {
                return true;
            }

            // A base named like the kind, but not the bare word: a Factory or Seeder that
            // the imports say is not Laravel's is some other library's class.
            $short = substr($parent, (int) strrpos($parent, '\\') + 1);

            if ($baseSuffix !== null && $short !== $baseSuffix && str_ends_with($short, $baseSuffix)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Check if file is a Console Command.
     */
    private function isConsoleCommand(string $file): bool
    {
        return str_contains($this->projectPath($file), '/Console/Commands/');
    }

    /**
     * The file's path relative to the base path, with forward slashes and a leading slash,
     * so a top-level directory such as tests/ still matches a '/tests/' needle. A file
     * outside the base path climbs to it through .. segments (/../shared/Foo.php), so the
     * directories above the base path never show. Only a file on another root than the
     * base path (another drive, or relative against absolute) keeps its full path.
     */
    private function projectPath(string $file): string
    {
        return '/'.($this->relativeToBase($file) ?? ltrim(str_replace('\\', '/', $this->getRelativePath($file)), '/'));
    }

    /**
     * The file's path relative to the base path, as relativeToBase() reads it, or null for a
     * file outside the base path.
     */
    private function pathInsideProject(string $file): ?string
    {
        $relative = $this->relativeToBase($file);

        return $relative === null || $relative === '..' || str_starts_with($relative, '../') ? null : $relative;
    }

    /**
     * The file's path relative to the base path, with forward slashes and the . and ..
     * segments of both resolved first: a file outside the base path is reached through one
     * .. per base segment it is not under. So a scan root that climbs out of the base path
     * and back in is read where it lands, and a segment a .. cancelled, or a directory above
     * the base path, never classifies a file. Null when the two sit on different roots, or
     * the base path itself climbs through a .. the file does not share. Segments compare
     * case-sensitively, as relativeTo() does.
     */
    private function relativeToBase(string $file): ?string
    {
        [$fileRoot, $fileSegments] = self::lexicalPath($file);
        [$baseRoot, $baseSegments] = self::lexicalPath($this->getBasePath());

        if ($fileRoot !== $baseRoot) {
            return null;
        }

        $common = 0;

        while (isset($fileSegments[$common], $baseSegments[$common]) && $fileSegments[$common] === $baseSegments[$common]) {
            $common++;
        }

        $climb = array_slice($baseSegments, $common);

        if (in_array('..', $climb, true)) {
            return null;
        }

        return implode('/', [...array_fill(0, count($climb), '..'), ...array_slice($fileSegments, $common)]);
    }

    /**
     * Split a path into its root (a leading '/', a drive such as 'C:/', or '' for a relative
     * path) and its segments, with '.' and empty segments dropped and each '..' taking the
     * segment before it. A '..' with nothing to take stays on a relative path and is dropped
     * at a root, as the filesystem resolves it.
     *
     * @return array{string, list<string>}
     */
    private static function lexicalPath(string $path): array
    {
        $path = str_replace('\\', '/', $path);
        $root = preg_match('#^(?:[A-Za-z]:)?/#', $path, $match) === 1 ? $match[0] : '';
        $segments = [];

        foreach (explode('/', substr($path, strlen($root))) as $segment) {
            if ($segment === '' || $segment === '.') {
                continue;
            }

            if ($segment === '..' && $segments !== [] && end($segments) !== '..') {
                array_pop($segments);
            } elseif ($segment !== '..' || $root === '') {
                $segments[] = $segment;
            }
        }

        return [$root, $segments];
    }
}
