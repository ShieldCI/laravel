<?php

declare(strict_types=1);

namespace ShieldCI\Concerns;

/**
 * Matches a scanned file against directories of the project, not of the machine.
 *
 * A directory rule such as "skip tests/" or "routes/ holds route files" describes the
 * project's own layout. Matched against the absolute path, it also fires on whatever
 * directories sit above the base path, so a checkout under /srv/tests/ or ~/routes/
 * is misclassified as a whole.
 */
trait MatchesProjectPaths
{
    /**
     * The file's path relative to the base path, with forward slashes and one leading
     * slash, so a needle such as '/config/' also matches a top-level directory.
     *
     * A file outside the base path keeps its absolute path.
     */
    private function projectPath(string $file): string
    {
        return '/'.ltrim(str_replace('\\', '/', $this->getRelativePath($file)), '/');
    }

    /**
     * Does the file sit inside the given project directory, at any depth?
     *
     * The entry may be written as 'tests', '/tests', 'tests/', './tests', 'tests\' or as
     * an absolute path inside the base path; all name the same directory. It matches
     * whole path segments, so 'tests' does not match app/contests/. An absolute entry
     * naming the base path itself, or a directory above it, holds the whole project.
     */
    private function isInProjectDirectory(string $file, string $directory): bool
    {
        $directory = str_replace('\\', '/', $directory);

        if ($this->containsBasePath($directory)) {
            return $this->getRelativePath($file) !== $file;
        }

        $directory = $this->getRelativePath($directory);
        $directory = trim((string) preg_replace('#^(?:\./)+#', '', $directory), '/');

        if ($directory === '') {
            return false;
        }

        return str_contains($this->projectPath($file).'/', '/'.$directory.'/');
    }

    /**
     * Is the directory the base path itself, or one of its ancestors?
     */
    private function containsBasePath(string $directory): bool
    {
        $basePath = rtrim(str_replace('\\', '/', $this->getBasePath()), '/');
        $directory = rtrim($directory, '/');

        if ($basePath === '' || $basePath === '.' || $directory === '') {
            return false;
        }

        return $basePath === $directory || str_starts_with($basePath.'/', $directory.'/');
    }

    abstract protected function getBasePath(): string;

    abstract protected function getRelativePath(string $file): string;
}
