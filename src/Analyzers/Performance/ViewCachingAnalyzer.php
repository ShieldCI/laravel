<?php

declare(strict_types=1);

namespace ShieldCI\Analyzers\Performance;

use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Filesystem\Filesystem;
use Illuminate\Support\Collection;
use Illuminate\View\Factory;
use Illuminate\View\FileViewFinder;
use ShieldCI\AnalyzersCore\Abstracts\AbstractAnalyzer;
use ShieldCI\AnalyzersCore\Contracts\ResultInterface;
use ShieldCI\AnalyzersCore\Enums\Category;
use ShieldCI\AnalyzersCore\Enums\Severity;
use ShieldCI\AnalyzersCore\Support\PlatformDetector;
use ShieldCI\AnalyzersCore\ValueObjects\AnalyzerMetadata;
use Symfony\Component\Finder\Finder;

/**
 * Analyzes view caching freshness using timestamp comparison.
 *
 * Uses timestamp-based analysis to detect view caching status by:
 * - Finding the newest blade file modification time
 * - Finding the newest compiled view modification time
 * - Comparing timestamps to determine if cache is fresh
 *
 * Checks:
 * - Whether compiled views exist
 * - Whether compiled views are newer than all blade files
 *
 * This approach avoids the complexity of hash verification and handles
 * Laravel's inlining of includes, components, and slots.
 */
class ViewCachingAnalyzer extends AbstractAnalyzer
{
    /**
     * View caching checks are not applicable in CI environments.
     */
    public static bool $runInCI = false;

    /**
     * This analyzer is only relevant in production and staging environments.
     *
     * In local/development, views are automatically compiled on-demand,
     * which is fine for development purposes.
     *
     * @var array<string>
     */
    protected ?array $relevantEnvironments = ['production', 'staging'];

    private ?string $deploymentPlatformOverride = null;

    public function __construct(
        private Filesystem $files,
        private Config $config
    ) {
        $this->configRepository = $config;
    }

    protected function metadata(): AnalyzerMetadata
    {
        return new AnalyzerMetadata(
            id: 'view-caching',
            name: 'View Caching Analyzer',
            description: 'Ensures Blade views are properly compiled and cached for optimal performance',
            category: Category::Performance,
            severity: Severity::Medium,
            tags: ['cache', 'views', 'blade', 'performance', 'optimization'],
            timeToFix: 5
        );
    }

    public function shouldRun(): bool
    {
        if (! $this->isRelevantForCurrentEnvironment()) {
            return false;
        }

        // Timestamp-based freshness is meaningless on Vapor: the build copies every
        // file (resetting blade mtimes) and the artifact is unzipped onto a read-only
        // Lambda FS, so mtime ordering does not reflect real staleness. View caching
        // there is a build-time concern (vapor.yml), not fixable at runtime.
        if ($this->isVapor()) {
            return false;
        }

        return true;
    }

    public function getSkipReason(): string
    {
        if (! $this->isRelevantForCurrentEnvironment()) {
            $currentEnv = $this->getEnvironment();
            $relevantEnvs = implode(', ', $this->relevantEnvironments ?? []);

            return "Not relevant in '{$currentEnv}' environment (only relevant in: {$relevantEnvs})";
        }

        if ($this->isVapor()) {
            return 'Not applicable on Laravel Vapor - view caching is handled at build time and the read-only Lambda filesystem makes timestamp-based freshness checks unreliable';
        }

        return 'Analyzer is not applicable in current context';
    }

    /**
     * Override deployment platform detection (testing only).
     */
    public function setDeploymentPlatform(string $platform): void
    {
        $this->deploymentPlatformOverride = $platform;
    }

    /**
     * Check if the application is deployed on Laravel Vapor.
     */
    private function isVapor(): bool
    {
        if ($this->deploymentPlatformOverride !== null) {
            return $this->deploymentPlatformOverride === 'vapor';
        }

        return PlatformDetector::isLaravelVapor($this->getBasePath());
    }

    protected function runAnalysis(): ResultInterface
    {
        $environment = $this->getEnvironment();

        $compiledPath = $this->config->get('view.compiled');

        // A malformed compiled path is a fact about the user's configuration, not a
        // failure of this analyzer, so it is reported as a finding like every other
        // verdict here. As an errored result it carried no issue, which left it
        // unbaselineable and unsuppressible.
        if (! is_string($compiledPath)) {
            return $this->failed(
                'View compiled path is not a string',
                [
                    $this->createIssue(
                        message: 'View compiled path is not a string',
                        location: null,
                        severity: Severity::Medium,
                        recommendation: 'Set the compiled view path to a writable directory. Laravel cannot compile a Blade template without a string path, so every view render fails at runtime.',
                        metadata: ['type' => get_debug_type($compiledPath), 'environment' => $environment]
                    ),
                ]
            );
        }

        $newestBladeMtime = $this->getNewestBladeTimestamp();

        // No blade files found = passed (nothing to cache)
        if ($newestBladeMtime === null) {
            return $this->passed('No Blade templates found to cache');
        }

        if (! is_dir($compiledPath)) {
            $issues = [
                $this->createIssue(
                    message: 'Compiled views directory does not exist - view cache has not been generated',
                    location: null,
                    severity: $this->metadata()->severity,
                    recommendation: 'Run "php artisan view:cache" as part of your deployment process to generate compiled views.',
                    metadata: [
                        'environment' => $environment,
                        'compiled_path' => $this->getRelativePath($compiledPath),
                        'newest_blade_mtime' => date('Y-m-d H:i:s', $newestBladeMtime),
                    ]
                ),
            ];

            return $this->resultBySeverity('View cache has not been generated', $issues);
        }

        $newestCompiledMtime = $this->getNewestCompiledTimestamp($compiledPath);

        // Blade files exist but no compiled views = not cached at all
        if ($newestCompiledMtime === null) {
            $issues = [
                $this->createIssue(
                    message: 'No compiled views found - view cache has not been generated',
                    location: null,
                    severity: $this->metadata()->severity,
                    recommendation: 'Run "php artisan view:cache" as part of your deployment process to pre-compile all Blade templates. This eliminates on-demand compilation overhead in production.',
                    metadata: [
                        'environment' => $environment,
                        'compiled_path' => $this->getRelativePath($compiledPath),
                        'newest_blade_mtime' => date('Y-m-d H:i:s', $newestBladeMtime),
                    ]
                ),
            ];

            return $this->resultBySeverity('View cache has not been generated', $issues);
        }

        // Blade files newer than newest compiled = stale cache
        if ($newestBladeMtime > $newestCompiledMtime) {
            $staleDuration = max(0, $newestBladeMtime - $newestCompiledMtime);

            $issues = [
                $this->createIssue(
                    message: sprintf(
                        'View cache is stale - Blade templates were modified %s after cache was generated',
                        $this->humanDuration($staleDuration)
                    ),
                    location: null,
                    severity: $this->metadata()->severity,
                    recommendation: 'Run "php artisan view:cache" to regenerate the view cache. Add this command to your deployment script after any code changes.',
                    metadata: [
                        'environment' => $environment,
                        'newest_blade_mtime' => date('Y-m-d H:i:s', $newestBladeMtime),
                        'newest_compiled_mtime' => date('Y-m-d H:i:s', $newestCompiledMtime),
                        'stale_by_seconds' => $staleDuration,
                        'cache_age_seconds' => max(0, time() - $newestCompiledMtime),
                    ]
                ),
            ];

            return $this->resultBySeverity('View cache is stale', $issues);
        }

        $cacheAge = max(0, time() - $newestCompiledMtime);

        return $this->passed(sprintf(
            'View cache is fresh in %s environment (cached %s ago)',
            $environment,
            $this->humanDuration($cacheAge)
        ));
    }

    /**
     * Get view paths to check for freshness.
     *
     * By default, only returns application view paths (e.g., resources/views).
     * Package views (from hints) are excluded by default to avoid false positives
     * when composer install/update changes vendor file timestamps.
     *
     * Set 'shieldci.analyzers.performance.view-caching.include_package_views' to true to include them.
     *
     * @return Collection<int, string>
     */
    private function getViewPaths(): Collection
    {
        try {
            /** @var Factory $viewFactory */
            $viewFactory = app('view');
            $finder = $viewFactory->getFinder();

            /** @var FileViewFinder $finder */
            $paths = collect($finder->getPaths());

            // Only include package views if explicitly configured
            $includePackageViews = $this->config->get('shieldci.analyzers.performance.view-caching.include_package_views', false);

            if ($includePackageViews) {
                /** @var Collection<int, string> $hintPaths */
                $hintPaths = collect($finder->getHints())->flatten()->filter(fn ($v) => is_string($v))->values();
                $paths = $paths->merge($hintPaths);
            }

            /** @var Collection<int, string> $result */
            $result = $paths->unique()->values();

            return $result;
        } catch (\Throwable $e) {
            // Fallback to default resource/views path if view factory not available
            return collect([resource_path('views')]);
        }
    }

    /**
     * Get the newest modification timestamp across all blade files.
     */
    private function getNewestBladeTimestamp(): ?int
    {
        $newest = 0;

        $this->getViewPaths()->each(function (string $path) use (&$newest) {
            if (empty(trim($path)) || ! is_dir($path)) {
                return;
            }

            try {
                $finder = Finder::create()
                    ->in($path)
                    ->ignoreUnreadableDirs()
                    ->name('*.blade.php')
                    ->files();

                foreach ($finder as $file) {
                    $mtime = $file->getMTime();
                    if ($mtime > $newest) {
                        $newest = $mtime;
                    }
                }
            } catch (\Throwable $e) {
                // Skip paths that cause errors
            }
        });

        return $newest > 0 ? $newest : null;
    }

    /**
     * Get the newest modification timestamp from compiled views.
     *
     * When view:cache runs, all compiled views get similar timestamps.
     * The newest compiled file represents when the cache was last generated.
     * If any blade file is newer than this, the cache is stale.
     */
    private function getNewestCompiledTimestamp(string $compiledPath): ?int
    {
        $globResult = $this->files->glob("{$compiledPath}/*.php");

        if ($globResult === false || empty($globResult)) {
            return null;
        }

        $newest = 0;

        foreach ($globResult as $file) {
            $mtime = @filemtime($file);
            if ($mtime !== false && $mtime > $newest) {
                $newest = $mtime;
            }
        }

        return $newest > 0 ? $newest : null;
    }

    /**
     * Format a duration in seconds to a human-readable string.
     */
    private function humanDuration(int $seconds): string
    {
        if ($seconds < 60) {
            return $seconds === 1 ? '1 second' : "{$seconds} seconds";
        }

        if ($seconds < 3600) {
            $minutes = (int) floor($seconds / 60);

            return $minutes === 1 ? '1 minute' : "{$minutes} minutes";
        }

        if ($seconds < 86400) {
            $hours = (int) floor($seconds / 3600);

            return $hours === 1 ? '1 hour' : "{$hours} hours";
        }

        $days = (int) floor($seconds / 86400);

        return $days === 1 ? '1 day' : "{$days} days";
    }
}
