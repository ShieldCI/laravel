<?php

declare(strict_types=1);

namespace ShieldCI\Support;

use ReflectionReference;
use ShieldCI\AnalyzersCore\Support\PathHelper;
use stdClass;
use Throwable;
use UnitEnum;

/**
 * Hides secrets in the report payload before it leaves the machine.
 *
 * Only free text changes: identifiers, severities, locations, numbers, array keys and the order
 * of everything stay as they were, so the receiver reads the same document.
 *
 * @internal
 */
final class ReportRedactor
{
    /** Well inside the 512 levels the upload can encode. */
    private const MAX_DEPTH = 100;

    private readonly TextRedactor $text;

    private readonly SourceRedactor $source;

    public function __construct(private readonly string $basePath)
    {
        $this->text = new TextRedactor;
        $this->source = new SourceRedactor($this->text);
    }

    /**
     * @param  array<string, mixed>  $payload  AnalysisReport::toArray() or FailureNotification::toArray()
     * @return array<string, mixed>
     */
    public function redact(array $payload): array
    {
        $payload = $this->redactKeys($payload, ['configuration', 'error_message']);

        foreach (['results' => $this->redactResult(...), 'parse_failures' => fn (array $failure): array => $this->redactKeys($failure, ['message'])] as $key => $redact) {
            if (isset($payload[$key])) {
                $payload[$key] = $this->each($payload[$key], $redact);
            }
        }

        if (is_array($payload['metadata'] ?? null)) {
            foreach ($payload['metadata'] as $key => $value) {
                // A commit hash looks like a generated secret, and a branch name may hold a part that does.
                $payload['metadata'][$key] = match (true) {
                    $key === 'git_commit' => $value,
                    is_string($value) && in_array($key, ['git_branch', 'base_branch'], true) => $this->orWithhold(fn (): string => $this->text->redact($value, false)),
                    default => $this->redactValue($value),
                };
            }
        }

        return $payload;
    }

    /**
     * @param  array<array-key, mixed>  $result
     * @return array<array-key, mixed>
     */
    private function redactResult(array $result): array
    {
        $result = $this->redactKeys($result, ['message', 'metadata']);

        foreach (['issues', 'suppressed_issues'] as $key) {
            if (isset($result[$key])) {
                $result[$key] = $this->each($result[$key], $this->redactIssue(...));
            }
        }

        return $result;
    }

    /**
     * @param  array<array-key, mixed>  $issue
     * @return array<array-key, mixed>
     */
    private function redactIssue(array $issue): array
    {
        $hidden = [];

        if (is_array($issue['code_snippet'] ?? null)) {
            $issue['code_snippet'] = $this->redactSnippet($issue['code_snippet']);
            $hidden = $this->source->hiddenValues();
        }

        $issue = $this->redactKeys($issue, ['message', 'recommendation', 'metadata'], $hidden);

        if (is_array($issue['suppression'] ?? null)) {
            $issue['suppression'] = $this->redactKeys($issue['suppression'], ['description'], $hidden);
        }

        return $issue;
    }

    /**
     * @param  array<array-key, mixed>  $snippet
     * @return array<array-key, mixed>
     */
    private function redactSnippet(array $snippet): array
    {
        $file = is_string($snippet['file'] ?? null) ? $snippet['file'] : '';
        $lines = is_array($snippet['lines'] ?? null) ? $snippet['lines'] : [];
        $source = [];

        foreach ($lines as $number => $line) {
            if (is_int($number) && is_string($line)) {
                $source[$number] = $line;
            }
        }

        $snippet['file'] = $this->relativePath($file);
        $snippet['lines'] = $this->source->redact($source, PathHelper::relativeTo($file, $this->basePath));

        return $snippet;
    }

    /**
     * The path under the base path, or the bare file name of a file outside it.
     */
    private function relativePath(string $file): string
    {
        $relative = str_replace('\\', '/', PathHelper::relativeTo($file, $this->basePath));

        return preg_match('#\A(?:/|[A-Za-z]:)|(?:\A|/)\.\.(?:/|\z)#', $relative) === 0 ? $relative : basename($relative);
    }

    /**
     * @template TKey of array-key
     *
     * @param  array<TKey, mixed>  $data
     * @param  list<TKey>  $keys
     * @param  list<string>  $hidden  Patterns for values already found to be secret.
     * @return array<TKey, mixed>
     */
    private function redactKeys(array $data, array $keys, array $hidden = []): array
    {
        foreach ($keys as $key) {
            if (array_key_exists($key, $data)) {
                $data[$key] = $this->redactValue($data[$key], $hidden);
            }
        }

        return $data;
    }

    /**
     * @param  list<string>  $hidden
     * @param  list<string>  $ancestors  The references being read, which a recursive array repeats.
     */
    private function redactValue(mixed $value, array $hidden = [], string $name = '', array $ancestors = [], int $depth = 0): mixed
    {
        if (is_string($value)) {
            return $this->orWithhold(fn (): string => $this->redactText($value, $hidden, $name));
        }

        if (is_object($value) && ! $value instanceof UnitEnum) {
            // What the upload would encode the object as, so nothing inside it goes unread.
            try {
                $value = json_decode(json_encode($value, JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR), flags: JSON_THROW_ON_ERROR);
            } catch (Throwable) {
                return TextRedactor::WITHHELD;
            }

            return $value instanceof stdClass
                ? (object) $this->redactArray(get_object_vars($value), $hidden, $name, $ancestors, $depth)
                : $this->redactValue($value, $hidden, $name, $ancestors, $depth);
        }

        return is_array($value) ? $this->redactArray($value, $hidden, $name, $ancestors, $depth) : $value;
    }

    /**
     * @param  array<array-key, mixed>  $values
     * @param  list<string>  $hidden
     * @param  list<string>  $ancestors
     * @return array<array-key, mixed>
     */
    private function redactArray(array $values, array $hidden, string $name, array $ancestors, int $depth): array
    {
        // A new array, as writing to an element held by reference would change the report.
        $redacted = [];

        foreach ($values as $key => $value) {
            $reference = ReflectionReference::fromArrayElement($values, $key)?->getId();

            $redacted[$key] = $depth >= self::MAX_DEPTH || ($reference !== null && in_array($reference, $ancestors, true))
                ? TextRedactor::WITHHELD
                : $this->redactValue($value, $hidden, is_string($key) ? $key : $name, $reference === null ? $ancestors : [...$ancestors, $reference], $depth + 1);
        }

        return $redacted;
    }

    /**
     * @param  list<string>  $hidden
     */
    private function redactText(string $text, array $hidden, string $name): string
    {
        if (SecretPatterns::isSecretName($name) && ! SecretPatterns::isHarmlessValue($text, $name)) {
            return $this->text->mask($text);
        }

        foreach ($hidden as $pattern) {
            $text = SecretPatterns::replace($pattern, static fn (): string => SecretPatterns::MASK, $text);
        }

        return $this->source->redactExcerpt($text);
    }

    /**
     * @param  callable(): string  $redact
     */
    private function orWithhold(callable $redact): string
    {
        try {
            return $redact();
        } catch (Throwable) {
            return TextRedactor::WITHHELD;
        }
    }

    /**
     * @param  callable(array<array-key, mixed>): array<array-key, mixed>  $callback
     */
    private function each(mixed $items, callable $callback): mixed
    {
        return is_array($items)
            ? array_map(static fn (mixed $item): mixed => is_array($item) ? $callback($item) : $item, $items)
            : $items;
    }
}
