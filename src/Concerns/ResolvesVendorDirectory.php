<?php

declare(strict_types=1);

namespace ShieldCI\Concerns;

use Illuminate\Support\Env;

/**
 * Resolves the directory Composer installs the analyzed project's dependencies into.
 */
trait ResolvesVendorDirectory
{
    /**
     * COMPOSER_VENDOR_DIR, else composer.json's config.vendor-dir, else vendor/, as Composer
     * and Laravel's PackageManifest rank them. A relative directory is the project's own, and
     * symlinks are resolved. Of what Composer expands, a leading "~/", "$NAME" or "%NAME%" is
     * expanded here and a "{$...}" reference to another setting is not.
     *
     * @param  array<mixed>  $composerJson  the decoded composer.json, [] when there is none
     */
    private function vendorDirectory(array $composerJson): string
    {
        $config = $composerJson['config'] ?? null;

        foreach ([Env::get('COMPOSER_VENDOR_DIR'), is_array($config) ? ($config['vendor-dir'] ?? null) : null] as $directory) {
            if (! is_string($directory)) {
                continue;
            }

            $directory = rtrim(trim($directory), '/\\');

            if ($directory === '') {
                continue;
            }

            $directory = (string) preg_replace('#^~(?=[/\\\\])#', '$HOME', $directory);
            $directory = (string) preg_replace_callback(
                '#^(?|\$(\w+)|%(\w+)%)#',
                static function (array $matches): string {
                    $value = Env::get($matches[1]);

                    return is_string($value) ? $value : '';
                },
                $directory
            );

            $directory = preg_match('#^(?:[/\\\\]|[A-Za-z]:[/\\\\])#', $directory) === 1 ? $directory : $this->buildPath($directory);

            return str_contains($directory, "\0") ? $directory : (@realpath($directory) ?: $directory);
        }

        return $this->buildPath('vendor');
    }

    abstract protected function buildPath(string ...$segments): string;
}
