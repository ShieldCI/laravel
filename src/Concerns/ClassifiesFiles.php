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
 * under app/ or a module included.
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
     * wherever it sits, so a module's Tests/ under app/ counts too.
     *
     * A class named like a test (SplitTest.php) elsewhere is application code.
     */
    private function isTestFile(string $file): bool
    {
        return str_contains(strtolower($this->projectPath($file)), '/tests/');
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
     * outside the base path keeps its full path.
     */
    private function projectPath(string $file): string
    {
        return '/'.ltrim(str_replace('\\', '/', $this->getRelativePath($file)), '/');
    }
}
