<?php

declare(strict_types=1);

namespace ShieldCI\Analyzers\Performance;

use ShieldCI\AnalyzersCore\Abstracts\AbstractFileAnalyzer;
use ShieldCI\AnalyzersCore\Contracts\ResultInterface;
use ShieldCI\AnalyzersCore\Enums\Category;
use ShieldCI\AnalyzersCore\Enums\Severity;
use ShieldCI\AnalyzersCore\Support\AstParser;
use ShieldCI\AnalyzersCore\Support\FileParser;
use ShieldCI\AnalyzersCore\ValueObjects\AnalyzerMetadata;
use ShieldCI\Concerns\ResolvesVendorDirectory;
use ShieldCI\Support\RootAutoload;

/**
 * Analyzes Composer autoloader optimization for performance.
 *
 * This analyzer checks for production-specific optimizations and is only
 * relevant in production and staging environments where performance matters.
 *
 * Checks for:
 * - Autoloader optimization (composer dump-autoload -o) in production
 * - Authoritative class map (composer dump-autoload --classmap-authoritative)
 *
 * Every dump writes autoload_static.php and a classmap, so neither file's presence or
 * size shows -o ran. What -o adds is the root package's PSR-4/PSR-0 classes: the dump
 * is not optimized when the project has such classes and the classmap holds none of them.
 *
 * Environment Relevance:
 * - Production/Staging: Critical for performance
 * - Local: Not relevant (unoptimized autoloader is fine for development)
 */
class AutoloaderOptimizationAnalyzer extends AbstractFileAnalyzer
{
    use ResolvesVendorDirectory;

    /**
     * Autoloader optimization checks are not applicable in CI environments.
     */
    public static bool $runInCI = false;

    /**
     * This analyzer is only relevant in production and staging environments.
     *
     * Custom environment names are automatically handled via environment mapping.
     *
     * Not relevant in:
     * - local: Developers don't need optimized autoloader
     * - development: Same as local
     * - testing: Test suite doesn't need optimization
     *
     * @var array<string>
     */
    protected ?array $relevantEnvironments = ['production', 'staging'];

    protected function metadata(): AnalyzerMetadata
    {
        return new AnalyzerMetadata(
            id: 'autoloader-optimization',
            name: 'Composer Autoloader Optimization Analyzer',
            description: 'Ensures Composer autoloader is optimized for production performance',
            category: Category::Performance,
            severity: Severity::High,
            tags: ['composer', 'autoloader', 'performance', 'optimization'],
            timeToFix: 5
        );
    }

    public function shouldRun(): bool
    {
        // Check if relevant for current environment first
        if (! $this->isRelevantForCurrentEnvironment()) {
            return false;
        }

        // Only run if vendor directory exists
        return file_exists($this->vendorDirectory($this->getComposerConfig()).'/autoload.php');
    }

    public function getSkipReason(): string
    {
        // Check environment relevance first
        if (! $this->isRelevantForCurrentEnvironment()) {
            $currentEnv = $this->getEnvironment();
            $relevantEnvs = implode(', ', $this->relevantEnvironments ?? []);

            return "Not relevant in '{$currentEnv}' environment (only relevant in: {$relevantEnvs})";
        }

        // Otherwise, provide specific reason about missing vendor directory
        return 'Composer vendor directory not found';
    }

    protected function runAnalysis(): ResultInterface
    {
        $issues = [];
        $environment = $this->getEnvironment();

        $composerConfig = $this->getComposerConfig();
        $configFlags = $this->extractComposerOptimizationFlags($composerConfig);

        $scriptsConfig = $composerConfig['scripts'] ?? [];
        if (! is_array($scriptsConfig)) {
            $scriptsConfig = [];
        }

        $scriptsRunOptimization = $this->composerScriptsRunOptimization($scriptsConfig);

        // Check if autoloader is optimized
        $vendorDirectory = $this->vendorDirectory($composerConfig);
        $isOptimized = $this->isAutoloaderOptimized($composerConfig, $vendorDirectory);
        $isAuthoritative = $this->isClassMapAuthoritative($vendorDirectory);

        if (! $isOptimized && ! $isAuthoritative) {
            $message = $configFlags['optimize']
                ? 'Composer config enables "optimize-autoloader" but the generated autoload files are not optimized'
                : "Composer autoloader is not optimized in {$environment} environment";

            $issues[] = $this->createIssue(
                message: $message,
                location: null,
                severity: Severity::High,
                recommendation: 'Run "composer dump-autoload -o" or "composer install --optimize-autoloader" in production. This converts PSR-4/PSR-0 rules into classmap rules for improved performance. Add this to your deployment script for best results.',
                metadata: [
                    'optimized' => false,
                    'authoritative' => false,
                    'environment' => $environment,
                    'configured_optimize' => $configFlags['optimize'],
                    'configured_authoritative' => $configFlags['authoritative'],
                    'configured_via_scripts' => $scriptsRunOptimization,
                    'detected_via' => 'autoload_classmap.php',
                ]
            );
        }

        // Recommend authoritative classmap for even better performance
        if ($isOptimized && ! $isAuthoritative) {
            $message = $configFlags['authoritative']
                ? 'Composer config enables classmap authoritative mode but the generated autoload files are not authoritative'
                : 'Composer autoloader could use authoritative classmap for better performance';

            $issues[] = $this->createIssue(
                message: $message,
                location: null,
                severity: Severity::Low,
                recommendation: 'For even better performance, use "composer dump-autoload --classmap-authoritative" or add "classmap-authoritative": true to composer.json config. This prevents the autoloader from falling back to filesystem checks, providing faster class loading. Only enable this if your application does not rely on runtime class discovery.',
                metadata: [
                    'optimized' => true,
                    'authoritative' => false,
                    'environment' => $environment,
                    'configured_optimize' => $configFlags['optimize'],
                    'configured_authoritative' => $configFlags['authoritative'],
                    'configured_via_scripts' => $scriptsRunOptimization,
                    'detected_via' => 'autoload_real.php',
                ]
            );
        }

        if (count($issues) === 0) {
            return $this->passed("Composer autoloader is properly optimized for {$environment} environment");
        }

        return $this->resultBySeverity(
            sprintf('Found %d autoloader optimization issue(s)', count($issues)),
            $issues
        );
    }

    /**
     * @param  array<string, mixed>  $composerConfig
     */
    private function isAutoloaderOptimized(array $composerConfig, string $vendorDirectory): bool
    {
        $classMap = $this->includeGeneratedArray($vendorDirectory, 'autoload_classmap.php');

        if ($classMap === null) {
            return false;
        }

        $parser = new AstParser;
        $read = fn (array $autoload): RootAutoload => new RootAutoload($parser, $autoload, $this->getBasePath(), $vendorDirectory);

        $autoload = $this->autoloadSection($composerConfig, 'autoload');
        $autoloadDev = $this->autoloadSection($composerConfig, 'autoload-dev');
        $psr4 = $this->includeGeneratedArray($vendorDirectory, 'autoload_psr4.php');
        $psr0 = $this->includeGeneratedArray($vendorDirectory, 'autoload_namespaces.php');

        // A dump that merged autoload-dev in lists the rules only autoload-dev has. Without such a
        // rule, the installed mode decides, as it is the one a dump defaults to.
        $devRules = array_diff($read($autoloadDev)->rules(), $read($autoload)->rules());
        $isDev = $devRules !== [] && $psr4 !== null && $psr0 !== null
            ? array_intersect($devRules, $read(['psr-4' => $psr4, 'psr-0' => $psr0])->rules()) !== []
            : ($this->readJson($vendorDirectory.'/composer/installed.json')['dev'] ?? null) === true;

        if ($isDev) {
            $autoload = array_merge_recursive($autoload, $autoloadDev);
        }

        // Without prefixes in composer.json, the generated PSR-4 rules that point outside the
        // vendor directory stand in for them.
        if ($read($autoload)->rules() === []) {
            $vendor = (realpath($vendorDirectory) ?: $vendorDirectory).'/';
            $autoload['psr-4'] = array_map(
                static fn (mixed $directories): array => array_filter((array) $directories, static fn (mixed $directory): bool => is_string($directory) && ! str_starts_with($directory, $vendor)),
                $psr4 ?? []
            );
        }

        // When -o adds nothing, the dump mode cannot be told apart: no finding.
        return $read($autoload)->isOptimizedIn($classMap) ?? true;
    }

    /**
     * @param  array<string, mixed>  $composerConfig
     * @return array<mixed>
     */
    private function autoloadSection(array $composerConfig, string $section): array
    {
        $rules = $composerConfig[$section] ?? null;

        return is_array($rules) ? $rules : [];
    }

    /**
     * Load one of the array files Composer generates in the vendor directory's composer/.
     *
     * @return array<mixed>|null null when the file is missing or does not return an array
     */
    private function includeGeneratedArray(string $vendorDirectory, string $file): ?array
    {
        $path = $vendorDirectory.'/composer/'.$file;

        if (! file_exists($path)) {
            return null;
        }

        $level = ob_get_level();
        ob_start();

        // A truncated or hand-edited file can be a parse error, throw while it runs, or print.
        try {
            /** @var mixed $contents */
            $contents = @include $path;
        } catch (\Throwable) {
            return null;
        } finally {
            while (ob_get_level() > $level) {
                ob_end_clean();
            }
        }

        return is_array($contents) ? $contents : null;
    }

    private function isClassMapAuthoritative(string $vendorDirectory): bool
    {
        $autoloadRealPath = $vendorDirectory.'/composer/autoload_real.php';

        if (! file_exists($autoloadRealPath)) {
            return false;
        }

        $content = FileParser::readFile($autoloadRealPath);

        if (is_null($content)) {
            return false;
        }

        // Check if setClassMapAuthoritative is called with true
        // Use regex to handle formatting variations and whitespace
        return preg_match('/setClassMapAuthoritative\s*\(\s*true\s*\)/', $content) === 1;
    }

    /**
     * @return array<string, mixed>
     */
    private function getComposerConfig(): array
    {
        return $this->readJson($this->buildPath('composer.json'));
    }

    /**
     * @return array<string, mixed> empty when the file is missing, unreadable or not a JSON object
     */
    private function readJson(string $path): array
    {
        if (! file_exists($path)) {
            return [];
        }

        $content = FileParser::readFile($path);
        if ($content === null) {
            return [];
        }

        $decoded = json_decode($content, true);

        // Check for JSON parsing errors
        if (json_last_error() !== JSON_ERROR_NONE) {
            return [];
        }

        return is_array($decoded) ? $decoded : [];
    }

    /**
     * @param  array<string, mixed>  $composerConfig
     * @return array{optimize: bool, authoritative: bool}
     */
    private function extractComposerOptimizationFlags(array $composerConfig): array
    {
        $config = [];

        if (isset($composerConfig['config']) && is_array($composerConfig['config'])) {
            $config = $composerConfig['config'];
        }

        return [
            'optimize' => isset($config['optimize-autoloader']) ? (bool) $config['optimize-autoloader'] : false,
            'authoritative' => isset($config['classmap-authoritative']) ? (bool) $config['classmap-authoritative'] : false,
        ];
    }

    /**
     * @param  array<string, mixed>  $scripts
     */
    private function composerScriptsRunOptimization(array $scripts): bool
    {
        foreach ($scripts as $commands) {
            foreach ($this->normalizeScriptCommands($commands) as $command) {
                $commandLower = strtolower($command);

                // Skip obvious false positives (echo, comments, string literals)
                if (preg_match('/^\s*(echo|#|\/\/|\/\*)/', $commandLower) ||
                    str_contains($commandLower, 'echo ')) {
                    continue;
                }

                // Check for the short flags (-o, -a) and the aliases of dump-autoload, within one command
                if (preg_match('/composer[^;&|\n]*\s(?:(?:install|update|require|remove)|(?<dump>dump(?:-?autoload)?))(?=\s)[^;&|"\'\n]*\s(?:-[a-ce-z]*[oa][a-z]*|--classmap-authoritative|--(?(dump)optimize|optimize-autoloader))(?![\w=-])/', $commandLower) === 1) {
                    return true;
                }

                // Check for composer dump-autoload with optimization flags
                // Require both "composer" and "dump-autoload" in the same command
                if (str_contains($commandLower, 'composer') && str_contains($commandLower, 'dump-autoload')) {
                    // Check for -o or --optimize flags
                    if (preg_match('/\s-o[a-z]*\b/', $commandLower) ||
                        str_contains($commandLower, '--optimize') ||
                        str_contains($commandLower, '--classmap-authoritative')) {
                        return true;
                    }
                }

                // Check for composer install/update with optimization flags
                if (str_contains($commandLower, 'composer install') || str_contains($commandLower, 'composer update')) {
                    if (str_contains($commandLower, '--optimize-autoloader') ||
                        str_contains($commandLower, '--classmap-authoritative')) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /**
     * @return array<int, string>
     */
    private function normalizeScriptCommands(mixed $commands): array
    {
        if (is_string($commands)) {
            return [$commands];
        }

        if (is_array($commands)) {
            $normalized = [];
            foreach ($commands as $command) {
                if (is_string($command)) {
                    $normalized[] = $command;
                }
            }

            return $normalized;
        }

        return [];
    }
}
