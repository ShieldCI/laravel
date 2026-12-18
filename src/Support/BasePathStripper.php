<?php

declare(strict_types=1);

namespace ShieldCI\Support;

/**
 * Takes the project base path off the files quoted in free text, such as PHPStan's errors.
 *
 * Only the base path followed by a separator goes, and not where it continues a longer path,
 * so a sibling directory or a path outside the project reads as written. Every occurrence
 * goes, inside a phar:// path too. Stripping text twice gives the text stripped once.
 */
final class BasePathStripper
{
    public static function strip(string $text, string $basePath): string
    {
        $basePath = rtrim(str_replace('\\', '/', $basePath), '/');

        if ($basePath === '' || $basePath === '.') {
            return $text;
        }

        // Each separator in the base matches either spelling, as Windows paths mix them, and a
        // drive letter either case, as Windows does. The rest of the path, up to whitespace,
        // a quote or a ':' (a line number, or the next entry of a path list), is spelled with
        // forward slashes as PathHelper::relativeTo() spells metadata.file; the text around
        // it is left alone.
        $separator = '[/\\\\]';
        $base = implode($separator, array_map(
            static fn (string $segment): string => preg_quote($segment, '#'),
            explode('/', $basePath),
        ));

        if (preg_match('#^[A-Za-z]:#', $basePath) === 1) {
            $base = '['.strtolower($basePath[0]).strtoupper($basePath[0]).']'.substr($base, 1);
        }

        // The base may start a path or follow a phar:// scheme, as PHPStan's own files do in
        // a fatal error, but not continue a longer path such as /backup<base>.
        $pattern = '#(?:(?<=phar://)|(?<![\w.\-/\\\\]))'.$base.$separator.'+([^\s\'"`,;:()<>]*)#';

        return preg_replace_callback(
            $pattern,
            static fn (array $match): string => str_replace('\\', '/', $match[1]),
            $text,
        ) ?? $text;
    }
}
