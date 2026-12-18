<?php

declare(strict_types=1);

namespace ShieldCI\Support;

use Illuminate\Filesystem\Filesystem;
use Illuminate\Support\Collection;
use Illuminate\Support\Str;
use ShieldCI\AnalyzersCore\Support\PlatformDetector;
use ShieldCI\Concerns\ReadsConfigArrays;
use Symfony\Component\Process\PhpExecutableFinder;
use Symfony\Component\Process\Process;

/**
 * Runs PHPStan analysis on user's application code.
 *
 * Uses Larastan and Carbon extensions when available to properly handle
 * Laravel's magic methods and Carbon's iterator types, reducing false positives.
 *
 * The identifier and tip keys are optional in the shape rather than required-and-
 * nullable. getIssues() always sets them, but Collection's value template is
 * invariant, so a required-key shape could not be passed to consumers that accept
 * hand-built issue arrays without either widening them or editing every caller.
 *
 * @phpstan-type PHPStanIssue array{file: string, line: int, message: string, identifier?: string|null, tip?: string|null}
 */
class PHPStanRunner
{
    use ReadsConfigArrays;

    /**
     * Known false positive patterns to suppress.
     *
     * Most Laravel-specific false positives are handled by including Larastan's
     * extension.neon at analysis time. This array is reserved for edge cases
     * that extensions don't cover.
     *
     * @var array<string>
     */
    private const KNOWN_FALSE_POSITIVES = [
        // HigherOrderProxy is too magical for Larastan/PHPStan to understand
        // @see https://github.com/larastan/larastan/blob/2e9ed291bdc1969e7f270fb33c9cdf3c912daeb2/docs/errors-to-ignore.md
        '#Call to an undefined method Illuminate\\\\Support\\\\HigherOrder#',

        // Faker uses __call() and __get() magic methods to proxy calls through providers.
        // PHPStan cannot resolve these dynamic method/property lookups.
        '#on an unknown class Faker\\\\#',
        '#(undefined method|undefined static method|undefined property) Faker\\\\#',
    ];

    /**
     * Longest excerpt kept from a run that produced no analysable output.
     *
     * A run that dies can put a whole stack trace on stderr, and analyzer messages are
     * rendered on one console line. Long enough for PHPStan's own abort reasons, short
     * enough that it cannot flood a report.
     */
    private const MAX_OUTPUT_SNIPPET = 500;

    /**
     * Wide enough that PHPStan does not wrap a line holding a path, as the path must reach us
     * whole. No wider: Symfony pads every line of an exception message to the longest one, up
     * to this width, so a long multi-line message would otherwise balloon stderr.
     */
    private const TERMINAL_WIDTH = '4096';

    /**
     * The exclude entry that leaves every Blade template out of a run, by extension.
     *
     * A pattern rather than a path, so it need not exist, and PHPStan matches it against the
     * absolute path, where * crosses directories. Templates declare no symbols, so it is the one
     * entry that is safe under PHPStan 1.x's excludes_analyse, which also skips discovery.
     */
    public const BLADE_TEMPLATES_ENTRY = '*.blade.php';

    /**
     * PHPStan 1.x's refusal of a config that sets both its legacy and its current exclude key.
     */
    private const LEGACY_EXCLUDE_CONFLICT = 'excludes_analyse and excludePaths cannot be used at the same time';

    /**
     * Project config names PHPStan discovers when run without --configuration, in its order.
     *
     * The generated config is passed with --configuration, which turns PHPStan's own
     * discovery off, so the project's config is found here instead. The list and its order
     * match CommandHelper from PHPStan 1.12.1 on; the first name that exists wins. Earlier
     * releases skip the dot-prefixed names, which a project only creates for PHPStan to read.
     *
     * @var list<string>
     */
    private const PROJECT_CONFIG_NAMES = [
        '.phpstan.neon',
        'phpstan.neon',
        '.phpstan.neon.dist',
        'phpstan.neon.dist',
        '.phpstan.dist.neon',
        'phpstan.dist.neon',
    ];

    /**
     * Identifier PHPStan gives a file it could not parse.
     */
    public const PARSE_ERROR_IDENTIFIER = 'phpstan.parse';

    /**
     * Identifiers of the file errors after which PHPStan reports nothing else.
     *
     * phpstan.internal is absent on purpose: it always carries a stack trace, which sends
     * it to the top-level "errors" list instead.
     *
     * @var list<string>
     */
    private const RUN_STOPPING_IDENTIFIERS = [self::PARSE_ERROR_IDENTIFIER, 'phpstan.reflection'];

    /**
     * @var array<string, mixed>|null
     */
    private ?array $result = null;

    /**
     * Path to temporary config file, if generated.
     */
    private ?string $tempConfigFile = null;

    /**
     * Absolute paths the current analyze() call leaves out of the analysis.
     *
     * @var array<int, string>
     */
    private array $excludePaths = [];

    /**
     * Whether the current run writes its exclusions under PHPStan 1.x's legacy excludes_analyse.
     */
    private bool $legacyExcludeKey = false;

    /**
     * Whether the last run aborted because it found no file to analyse.
     */
    private bool $foundNoFiles = false;

    public function __construct(
        private string $basePath
    ) {}

    /**
     * Whether the last run stopped because it found no file to analyse.
     *
     * PHPStan aborts that way, without a report, when every file under the paths is excluded
     * or has an extension it does not read. Callers that passed exclusions read it as nothing
     * left to analyse rather than as a failed run.
     */
    public function foundNoFiles(): bool
    {
        return $this->foundNoFiles;
    }

    /**
     * Run PHPStan analysis on specified paths.
     *
     * Generates a temporary configuration file that includes Larastan and Carbon
     * extensions when available, enabling proper analysis of Laravel code.
     *
     * $parameters lets a caller pin the PHPStan settings its analysis depends on.
     * The generated config includes the user's own phpstan.neon, and a scalar declared
     * here outranks the same key there, so a caller whose rule the user switched off is
     * not left silently reporting nothing. Lists are different: NEON merges a list declared
     * here into the user's rather than replacing it, so an empty array is written with the
     * prevent-merging suffix and empties the list for the run. That discards the user's own
     * entries, ignoreErrors included, so it is for a caller that reads a single rule and
     * leaves suppression to ShieldCI.
     *
     * reportUnmatchedIgnoredErrors is sent as false unless a caller passes it, because this
     * run substitutes its own level for the user's and so cannot judge their ignore patterns.
     *
     * $level is passed to PHPStan as is. 'max' is PHPStan's own keyword for its highest
     * level, which it resolves itself (9 on PHPStan 1, 10 on PHPStan 2). A level the
     * installed version does not have makes PHPStan abort, so callers check it against
     * highestLevel() first.
     *
     * $excludePaths are entries left out of the analysis but still scanned for symbols. They
     * are written under excludePaths.analyse, which merges with the project's own entries. A
     * literal entry must exist, since PHPStan aborts on one that names nothing; a pattern
     * entry need not. A project still on PHPStan 1.x's excludes_analyse cannot be given
     * excludePaths as well, so its run is repeated with BLADE_TEMPLATES_ENTRY alone under
     * that key. PHPStan 1.x also leaves those entries out of symbol discovery, which templates
     * can afford and excluded classes cannot, so the other entries are dropped for that run
     * and the caller's report filter is what applies them, as before entries were written.
     *
     * @param  string|array<string>  $paths
     * @param  int|'max'  $level
     * @param  array<string, bool|array{}>  $parameters
     * @param  array<int, string>  $excludePaths
     * @return $this
     */
    public function analyze(string|array $paths, int|string $level = 5, int $timeout = 300, ?string $memoryLimit = null, array $parameters = [], array $excludePaths = []): self
    {
        $this->excludePaths = $excludePaths;
        $this->legacyExcludeKey = false;

        // Written into the generated config verbatim, where any other string would reach
        // PHPStan as an invalid level or as extra NEON.
        if (is_string($level) && $level !== 'max') {
            throw new \InvalidArgumentException("PHPStan level must be an integer or 'max', got ".var_export($level, true));
        }

        $paths = is_array($paths) ? $paths : [$paths];
        $includes = $this->resolveIncludes();

        $process = $this->runPhpstan($includes, $paths, $level, $timeout, $memoryLimit, $parameters);

        // PHPStan refuses to start when a config file is included twice, and the extensions
        // added here are commonly loaded already: Larastan's install instructions put its
        // extension in the project's phpstan.neon, and phpstan/extension-installer loads
        // both on its own. A duplicate stays loaded through the project's own setup, so
        // dropping ours changes nothing about the analysis except that it runs.
        $loadedElsewhere = $this->includesLoadedElsewhere($process->getErrorOutput(), $includes);

        if ($loadedElsewhere !== []) {
            $process = $this->runPhpstan(
                array_values(array_diff($includes, $loadedElsewhere)),
                $paths,
                $level,
                $timeout,
                $memoryLimit,
                $parameters
            );
        }

        if ($this->excludePaths !== [] && str_contains($process->getErrorOutput(), self::LEGACY_EXCLUDE_CONFLICT)) {
            $this->legacyExcludeKey = true;
            $process = $this->runPhpstan(
                array_values(array_diff($includes, $loadedElsewhere)),
                $paths,
                $level,
                $timeout,
                $memoryLimit,
                $parameters
            );
        }

        // Parse JSON output
        $decoded = json_decode($process->getOutput(), true);

        $this->foundNoFiles = ! is_array($decoded)
            && str_contains($process->getErrorOutput().$process->getOutput(), 'No files found to analyse');

        // PathNotFoundException, "No files found to analyse." and fatal errors all
        // abort before the JSON formatter runs, so there is no report to read and no
        // per-file evidence of the failure. Record the reason in the report's own
        // non-file-specific "errors" list rather than handing back an empty report
        // that reads as clean.
        if (! is_array($decoded)) {
            $this->result = ['files' => [], 'errors' => [$this->describeAbortedRun($process)]];
        } elseif (! self::isPhpstanReport($decoded)) {
            // Valid JSON in some other shape has no findings to read either, and would
            // otherwise pass as a run that found nothing.
            $this->result = ['files' => [], 'errors' => [$this->describeUnrecognisedReport($process)]];
        } else {
            $this->result = $this->withBoundedReportedErrors($this->toStringKeyedArray($decoded));
        }

        return $this;
    }

    /**
     * Whether decoded output has the shape of PHPStan's JSON report.
     *
     * Every PHPStan release this package supports, 1.10 to 2.x, emits all three keys from
     * JsonErrorFormatter, even for a clean run. An empty files map is a list on PHPStan 1
     * and an object on PHPStan 2, which both decode to an array.
     *
     * @param  array<mixed>  $decoded
     */
    private static function isPhpstanReport(array $decoded): bool
    {
        return is_array($decoded['totals'] ?? null)
            && is_array($decoded['files'] ?? null)
            && is_array($decoded['errors'] ?? null);
    }

    /**
     * Run PHPStan once against a generated config that includes the given files.
     *
     * @param  list<string>  $includes
     * @param  array<string>  $paths
     * @param  int|'max'  $level
     * @param  array<string, bool|array{}>  $parameters
     */
    private function runPhpstan(array $includes, array $paths, int|string $level, int $timeout, ?string $memoryLimit, array $parameters): Process
    {
        $configFile = $this->generateConfig($includes, $level, $parameters);
        $this->tempConfigFile = $configFile;

        try {
            // The interpreter is named rather than inherited. vendor/bin/phpstan is a
            // Composer proxy whose "#!/usr/bin/env php" shebang resolves against PATH, so
            // executing it directly hands the analysis to whichever php the kernel finds
            // first instead of the one running this command. A project installed against a
            // newer PHP than that one then aborts inside Composer's platform_check.php
            // before PHPStan produces a single line, and the whole run surfaces only as
            // "produced no analysable output". PHPStan spawns its own parallel workers from
            // PHP_BINARY, so naming the parent settles the entire process tree.
            //
            // find(false) is required: with arguments included the finder appends " -qrr"
            // under phpdbg, which is not a path. PHP_BINARY covers the SAPIs it declines to
            // answer for.
            $php = (new PhpExecutableFinder)->find(false) ?: PHP_BINARY;

            // Build PHPStan command
            $command = [
                $php,
                $this->basePath.'/vendor/bin/phpstan',
                'analyse',
                '--configuration='.$configFile,
                '--error-format=json',
                '--no-progress',
                '--no-interaction',
            ];

            // Apply the configured memory limit to the PHPStan subprocess. PHPStan's
            // --memory-limit sets the ceiling per process (including parallel workers),
            // so shieldci.memory_limit governs static analysis, not just the main process.
            if ($memoryLimit !== null && self::isValidMemoryLimit($memoryLimit)) {
                $command[] = '--memory-limit='.$memoryLimit;
            }

            // Add paths
            foreach ($paths as $path) {
                $command[] = $path;
            }

            // laravel/pao is a Composer autoload.files entry, so it loads into PHPStan's
            // own process with the project's autoloader. When it detects an AI agent it
            // replaces the JSON report with a summary that holds no findings and swallows
            // stderr, which read as a clean run. PAO_DISABLE is its documented opt-out.
            // Symfony Process lays an explicit env over the inherited one, so nothing else
            // the subprocess would have seen is lost.
            //
            // COLUMNS is what Symfony Console's Terminal reads first. Without a TTY it falls
            // back to 80 columns and wraps the error it prints when PHPStan aborts, which cut
            // a project path in two, so it could not be made relative to the base path and
            // the absolute path reached the report. PHPStan's Application puts the width back
            // into its own environment, so its worker processes inherit it.
            $process = new Process($command, $this->basePath, ['PAO_DISABLE' => '1', 'COLUMNS' => self::TERMINAL_WIDTH]);
            $process->setTimeout($timeout);
            $process->run();

            return $process;
        } finally {
            // Clean up temp config file
            $this->cleanupTempConfig();
        }
    }

    /**
     * The runner's own includes that PHPStan reported as included more than once.
     *
     * PHPStan resolves the whole include tree before it starts (nested includes, their
     * %placeholders%, PHP configs and whatever phpstan/extension-installer adds) and
     * aborts with every duplicated path listed on stderr, in the same shape since 1.x.
     * That report is the only complete answer to whether an extension is already loaded,
     * so it is read here rather than reproduced.
     *
     * Only the runner's own includes are returned. A file the project's setup includes
     * twice by itself is a config plain PHPStan rejects too, and dropping ours cannot
     * repair it, so that run is left to be reported as the failure it is.
     *
     * @param  list<string>  $includes
     * @return list<string>
     */
    private function includesLoadedElsewhere(string $errorOutput, array $includes): array
    {
        $header = strpos($errorOutput, 'included multiple times:');

        if ($header === false) {
            return [];
        }

        preg_match_all('/^- (.+)$/m', substr($errorOutput, $header), $matches);

        // PHPStan prints paths normalised lexically, which need not match the spelling of
        // the base path these includes were built from, so both sides are resolved.
        $reported = array_map(
            static fn (string $path): string => realpath(trim($path)) ?: trim($path),
            $matches[1]
        );

        return array_values(array_filter(
            $includes,
            static fn (string $include): bool => in_array(realpath($include) ?: $include, $reported, true)
        ));
    }

    /**
     * Describe a run that produced no analysable output.
     *
     * The exit code plus a snippet of the output is the only evidence such a run leaves.
     * Standard error comes first because PHPStan writes its abort reasons there; standard
     * output is the fallback, since a PHP fatal error or an exhausted memory limit can
     * land there instead.
     */
    private function describeAbortedRun(Process $process): string
    {
        $detail = $this->condenseOutput($this->withoutBasePath($process->getErrorOutput()));

        if ($detail === '') {
            $detail = $this->condenseOutput($this->withoutBasePath($process->getOutput()));
        }

        // A null exit code means the process never reported one, which is not the same
        // as exiting cleanly, so it must not be cast to 0.
        $summary = sprintf(
            'PHPStan produced no analysable output (exit code %d)',
            $process->getExitCode() ?? -1
        );

        return self::withExcerpt($summary, $detail);
    }

    /**
     * Describe a run whose output was JSON but not PHPStan's report.
     *
     * Such output usually comes from something rewriting PHPStan's stdout rather than
     * from PHPStan itself, so the excerpt quoted is the output that was not understood.
     */
    private function describeUnrecognisedReport(Process $process): string
    {
        $summary = sprintf(
            'PHPStan printed JSON that is not a PHPStan report (exit code %d)',
            $process->getExitCode() ?? -1
        );

        return self::withExcerpt($summary, $this->condenseOutput($this->withoutBasePath($process->getOutput())));
    }

    /**
     * Take the base path off the files quoted in output, before it is cut to the bound.
     *
     * Cut first, the excerpt could end inside the base path, and a fragment of it no longer
     * matches the base, so it would reach the result whole.
     */
    private function withoutBasePath(string $output): string
    {
        return BasePathStripper::strip($output, $this->basePath);
    }

    /**
     * Append an output excerpt to a summary, when there is one to append.
     */
    private static function withExcerpt(string $summary, string $excerpt): string
    {
        return $excerpt === '' ? $summary : $summary.': '.$excerpt;
    }

    /**
     * Flatten process output to one bounded line.
     */
    private function condenseOutput(string $output): string
    {
        $collapsed = preg_replace('/\s+/', ' ', $output);

        if (! is_string($collapsed)) {
            return '';
        }

        return Str::limit(trim($collapsed), self::MAX_OUTPUT_SNIPPET);
    }

    /**
     * Bound each error in the report's own top-level "errors" list.
     *
     * A child process that floods stderr comes back from PHPStan as one error of hundreds
     * of kilobytes, which would otherwise reach the result message and the uploaded report
     * whole. Bounded here, once, so the message and the metadata quote the same excerpt.
     *
     * @param  array<string, mixed>  $report
     * @return array<string, mixed>
     */
    private function withBoundedReportedErrors(array $report): array
    {
        if (isset($report['errors']) && is_array($report['errors'])) {
            $report['errors'] = array_map(
                fn (mixed $error): mixed => is_string($error) ? $this->boundReportedError($error) : $error,
                $report['errors']
            );
        }

        return $report;
    }

    /**
     * Condense an error PHPStan reported, leaving one within the bound byte for byte.
     *
     * An error that fits keeps its line breaks, so output stays stable for every run that
     * was not flooded. When PCRE gives up, the error is still bounded, just not flattened.
     * The base path comes off first, so the cut cannot leave a fragment of it behind.
     */
    private function boundReportedError(string $error): string
    {
        $error = $this->withoutBasePath($error);

        if (mb_strwidth(trim($error), 'UTF-8') <= self::MAX_OUTPUT_SNIPPET) {
            return $error;
        }

        $condensed = $this->condenseOutput($error);

        return $condensed !== '' ? $condensed : Str::limit(trim($error), self::MAX_OUTPUT_SNIPPET);
    }

    /**
     * Config files the generated config includes, in include order.
     *
     * - Larastan extension (for Eloquent magic methods, facades, etc.)
     * - Carbon extension (for Carbon types and iterators)
     * - User's existing config if present
     *
     * @return list<string>
     */
    private function resolveIncludes(): array
    {
        $includes = [];

        // Include Larastan extension if available
        $larastanExtension = $this->basePath.'/vendor/larastan/larastan/extension.neon';
        if (file_exists($larastanExtension)) {
            $includes[] = $larastanExtension;
        }

        // Include Carbon extension if available
        $carbonExtension = $this->basePath.'/vendor/nesbot/carbon/extension.neon';
        if (file_exists($carbonExtension)) {
            $includes[] = $carbonExtension;
        }

        // Include the user's existing config under the first name PHPStan itself would pick
        foreach (self::PROJECT_CONFIG_NAMES as $name) {
            if (is_file($this->basePath.'/'.$name)) {
                $includes[] = $this->basePath.'/'.$name;

                break;
            }
        }

        return $includes;
    }

    /**
     * Generate a temporary PHPStan configuration file including the given config files.
     *
     * @param  list<string>  $includes
     * @param  int|'max'  $level
     * @param  array<string, bool|array{}>  $parameters
     */
    private function generateConfig(array $includes, int|string $level, array $parameters): string
    {
        // The user's config is among the includes, but its level is replaced by ours, so their
        // ignoreErrors patterns are matched against a level they were never written for. At
        // a lower level most of them stop matching, and PHPStan reports each one in its
        // top-level errors list, which reads as an analysis that did not complete. Nothing
        // here adds ignoreErrors of its own, so every such report concerns patterns whose
        // meaning this run changed, and is not something the user can act on. A caller that
        // genuinely wants them can still pass the key.
        $parameters = array_merge(['reportUnmatchedIgnoredErrors' => false], $parameters);

        // Generate NEON content
        $neon = $this->buildNeonConfig($includes, $level, $parameters);

        // Write to temp file
        $baseTempFile = tempnam(sys_get_temp_dir(), 'shieldci_phpstan_');
        if ($baseTempFile === false) {
            // Fallback if tempnam fails
            $baseTempFile = sys_get_temp_dir().'/shieldci_phpstan_'.uniqid();
        }

        $tempFile = $baseTempFile.'.neon';
        file_put_contents($tempFile, $neon);

        // Clean up the base temp file created by tempnam (without .neon extension)
        if ($baseTempFile !== $tempFile && file_exists($baseTempFile)) {
            unlink($baseTempFile);
        }

        return $tempFile;
    }

    /**
     * Build NEON config string from includes and parameters.
     *
     * In serverless environments (Lambda, Cloud Functions), PHPStan's parallel
     * worker processes are constrained to 1 to avoid memory exhaustion and
     * cold-start I/O bottlenecks from spawning multiple PHP processes on
     * ephemeral container filesystems.
     *
     * @param  array<string>  $includes
     * @param  int|'max'  $level
     * @param  array<string, bool|array{}>  $parameters
     */
    private function buildNeonConfig(array $includes, int|string $level, array $parameters = []): string
    {
        $lines = [];

        if ($includes !== []) {
            $lines[] = 'includes:';
            foreach ($includes as $include) {
                $lines[] = '    - '.$include;
            }
            $lines[] = '';
        }

        $lines[] = 'parameters:';
        $lines[] = '    level: '.$level;
        $lines[] = '    tmpDir: '.sys_get_temp_dir().'/phpstan';

        // Emitted before the nested parallel block below, which is indented one level
        // deeper and would otherwise swallow these keys.
        foreach ($parameters as $name => $value) {
            $lines[] = is_bool($value)
                ? '    '.$name.': '.($value ? 'true' : 'false')
                : '    '.$name.'!: []';
        }

        // Under PHPStan 1.x's excludes_analyse an entry is also left out of symbol discovery, so
        // a class declared in an excluded file would be reported as not found where it is used.
        // That run keeps only the template entry, and excluded_paths falls back to filtering
        // the report, as it did before entries were written at all.
        $excludePaths = $this->legacyExcludeKey
            ? array_values(array_intersect($this->excludePaths, [self::BLADE_TEMPLATES_ENTRY]))
            : $this->excludePaths;

        if ($excludePaths !== []) {
            if ($this->legacyExcludeKey) {
                $lines[] = '    excludes_analyse:';
                $indent = '        ';
            } else {
                $lines[] = '    excludePaths:';
                $lines[] = '        analyse:';
                $indent = '            ';
            }

            foreach ($excludePaths as $path) {
                // A single-quoted NEON string takes a path as written, # and spaces included.
                // Only the quote is escaped, by doubling it, and %, which NEON expands as a
                // parameter even inside quotes, is doubled too.
                $lines[] = $indent."- '".str_replace(["'", '%'], ["''", '%%'], $path)."'";
            }
        }

        if (PlatformDetector::isServerless()) {
            $lines[] = '    parallel:';
            $lines[] = '        maximumNumberOfProcesses: 1';
        }

        return implode("\n", $lines);
    }

    /**
     * Clean up the temporary config file if it exists.
     */
    private function cleanupTempConfig(): void
    {
        if ($this->tempConfigFile !== null && file_exists($this->tempConfigFile)) {
            unlink($this->tempConfigFile);
            $this->tempConfigFile = null;
        }
    }

    /**
     * Get all issues from PHPStan analysis.
     *
     * @return Collection<int, PHPStanIssue>
     */
    public function getIssues(): Collection
    {
        $files = $this->result['files'] ?? null;

        if (! is_array($files)) {
            return collect();
        }

        $issues = [];

        foreach ($files as $file => $fileData) {
            if (! is_string($file) || ! is_array($fileData) || ! isset($fileData['messages']) || ! is_array($fileData['messages'])) {
                continue;
            }

            foreach ($fileData['messages'] as $message) {
                if (! is_array($message)) {
                    continue;
                }

                $line = $message['line'] ?? 0;
                $msg = $message['message'] ?? '';

                // PHPStan omits these keys entirely rather than emitting null, and only
                // emits 'identifier' from 1.10.10 onwards, and 1.10.0 is still inside
                // our "phpstan/phpstan": "^1.10|^2.0" range. Normalise both to null so
                // consumers read one shape regardless of the installed version.
                $identifier = $message['identifier'] ?? null;
                $tip = $message['tip'] ?? null;

                $issues[] = [
                    'file' => $file,
                    'line' => is_int($line) ? $line : 0,
                    'message' => is_string($msg) ? $msg : '',
                    'identifier' => is_string($identifier) && $identifier !== '' ? $identifier : null,
                    'tip' => is_string($tip) && $tip !== '' ? $tip : null,
                ];
            }
        }

        /** @var Collection<int, PHPStanIssue> $collected */
        $collected = collect($issues);

        return $this->filterKnownFalsePositives($collected);
    }

    /**
     * Get the errors that made PHPStan stop before it covered the project.
     *
     * From PHPStan 1.11.6, a file it cannot parse, or cannot reflect (an undiscoverable
     * symbol, a circular class hierarchy), is reported on its own: every other file's
     * findings are dropped, the top-level "errors" list stays empty, and the only sign of
     * it is a warning on stderr. Name resolution happens during parsing, so colliding
     * imports stop the run as well as syntax errors do.
     *
     * The identifiers are reliable on every version that truncates. 1.11.0 to 1.11.5 move
     * these errors into the "errors" list instead, which getAnalysisErrors() already
     * reports, and 1.10 neither truncates nor sets identifiers.
     *
     * @return Collection<int, PHPStanIssue>
     */
    public function getRunStoppingErrors(): Collection
    {
        /** @var Collection<int, PHPStanIssue> $errors */
        $errors = $this->getIssues()
            ->filter(static fn (array $issue): bool => self::isRunStopping($issue['identifier'] ?? null))
            ->values();

        return $errors;
    }

    /**
     * Whether an error with this identifier made PHPStan stop before it covered the project.
     */
    public static function isRunStopping(?string $identifier): bool
    {
        return in_array($identifier, self::RUN_STOPPING_IDENTIFIERS, true);
    }

    /**
     * Get the errors PHPStan reported that are not attached to any file.
     *
     * PHPStan reports unmatched ignoreErrors patterns, unusable ignore configuration and
     * its own internal errors in a top-level "errors" list rather than under "files". A
     * run that reports one of these has not produced a trustworthy result even when every
     * analysed file came back clean, and on an internal error PHPStan discards the real
     * findings entirely. analyze() records a run that emitted no report at all here too,
     * so this is the single channel for "the analysis itself did not go through".
     *
     * @return list<string>
     */
    public function getAnalysisErrors(): array
    {
        $errors = $this->result['errors'] ?? null;

        if (! is_array($errors)) {
            return [];
        }

        $messages = [];

        foreach ($errors as $error) {
            if (! is_string($error)) {
                continue;
            }

            $trimmed = trim($error);

            if ($trimmed !== '') {
                $messages[] = $trimmed;
            }
        }

        return $messages;
    }

    /**
     * Filter out known false positives from issues.
     *
     * @param  Collection<int, PHPStanIssue>  $issues
     * @return Collection<int, PHPStanIssue>
     */
    private function filterKnownFalsePositives(Collection $issues): Collection
    {
        return $issues->reject(function (array $issue) {
            foreach (self::KNOWN_FALSE_POSITIVES as $pattern) {
                if (preg_match($pattern, $issue['message']) === 1) {
                    return true; // Reject this issue (it's a known false positive)
                }
            }

            return false;
        });
    }

    /**
     * Does a message match any of the given wildcard patterns?
     *
     * Single source of truth for pattern semantics, shared by filterByPattern()
     * and PHPStanAnalyzer's per-issue classification fallback, so the two cannot
     * drift apart.
     *
     * @param  array<string>  $patterns
     */
    public static function matchesAnyPattern(string $message, array $patterns): bool
    {
        foreach ($patterns as $pattern) {
            if (Str::is($pattern, $message)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Filter issues by message pattern (wildcard match).
     *
     * @param  string|array<string>  $patterns
     * @return Collection<int, PHPStanIssue>
     */
    public function filterByPattern(string|array $patterns): Collection
    {
        $patterns = is_array($patterns) ? $patterns : [$patterns];

        return $this->getIssues()->filter(
            static fn (array $issue): bool => self::matchesAnyPattern($issue['message'], $patterns)
        );
    }

    /**
     * Filter issues by regex pattern.
     *
     * @return Collection<int, PHPStanIssue>
     */
    public function filterByRegex(string $regex): Collection
    {
        return $this->getIssues()->filter(function (array $issue) use ($regex) {
            return preg_match($regex, $issue['message']) === 1;
        });
    }

    /**
     * Filter issues containing specific text.
     *
     * @param  string|array<string>  $search
     * @return Collection<int, PHPStanIssue>
     */
    public function filterByText(string|array $search): Collection
    {
        $search = is_array($search) ? $search : [$search];

        return $this->getIssues()->filter(function (array $issue) use ($search) {
            foreach ($search as $text) {
                if (str_contains($issue['message'], $text)) {
                    return true;
                }
            }

            return false;
        });
    }

    /**
     * Check if PHPStan is available in the project.
     */
    public function isAvailable(): bool
    {
        return file_exists($this->basePath.'/vendor/bin/phpstan');
    }

    /**
     * The version of the PHPStan this runner launches, or null when it cannot be read.
     *
     * Read from the Composer metadata beside vendor/bin/phpstan rather than from
     * Composer\InstalledVersions, which describes the vendor directory of the running
     * process. Those are the same directory in an application, but need not be.
     */
    public function installedVersion(): ?string
    {
        return (new Composer(new Filesystem, $this->basePath))->installedVersion('phpstan/phpstan');
    }

    /**
     * The highest rule level a PHPStan version has: 9 on PHPStan 1, 10 on PHPStan 2.
     *
     * An unknown version gets 10, the top of the range composer.json admits, so a level
     * the installed PHPStan may well have is not refused on a guess.
     */
    public static function highestLevel(?string $version): int
    {
        return $version !== null && str_starts_with(ltrim($version, 'v'), '1.') ? 9 : 10;
    }

    /**
     * Validate a php.ini-style memory limit string (e.g. "512M", "2G", "-1").
     *
     * Invalid values are rejected so a misconfigured shieldci.memory_limit falls
     * back to PHPStan's ambient limit instead of breaking analysis outright.
     */
    public static function isValidMemoryLimit(string $value): bool
    {
        return preg_match('/^(-1|\d+[KMGkmg]?)$/', $value) === 1;
    }
}
