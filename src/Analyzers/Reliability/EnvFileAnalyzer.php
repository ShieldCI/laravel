<?php

declare(strict_types=1);

namespace ShieldCI\Analyzers\Reliability;

use ShieldCI\AnalyzersCore\Abstracts\AbstractFileAnalyzer;
use ShieldCI\AnalyzersCore\Contracts\ResultInterface;
use ShieldCI\AnalyzersCore\Enums\Category;
use ShieldCI\AnalyzersCore\Enums\Severity;
use ShieldCI\AnalyzersCore\ValueObjects\AnalyzerMetadata;
use ShieldCI\Concerns\DetectsDeploymentPlatform;

/**
 * Checks if .env file exists in the application.
 *
 * Checks for:
 * - Presence of .env file
 * - Critical for application functionality
 */
class EnvFileAnalyzer extends AbstractFileAnalyzer
{
    use DetectsDeploymentPlatform;

    public static bool $runInCI = false;

    public function shouldRun(): bool
    {
        return ! $this->isVaporOrServerless() && ! $this->isLaravelCloud();
    }

    public function getSkipReason(): string
    {
        if ($this->isLaravelCloud()) {
            return 'Laravel Cloud writes a platform-managed .env; its existence and contents are controlled by the platform, not the application';
        }

        return 'Vapor removes the plain .env file from the deployment; environment variables are provided via Vapor UI (SSM Parameter Store, plaintext vars, or encrypted environment files)';
    }

    protected function metadata(): AnalyzerMetadata
    {
        return new AnalyzerMetadata(
            id: 'env-file-exists',
            name: 'Environment File Existence Analyzer',
            description: 'Ensures .env file exists for application configuration',
            category: Category::Reliability,
            severity: Severity::Critical,
            tags: ['environment', 'configuration', 'deployment'],
            timeToFix: 5
        );
    }

    protected function runAnalysis(): ResultInterface
    {
        $basePath = $this->getBasePath();

        $envPath = $this->getEnvPath($basePath);

        // Check if .env is a broken symlink (must check before file_exists)
        if (is_link($envPath) && ! file_exists($envPath)) {
            $target = readlink($envPath);
            $target = $target === false || $target === '' ? null : $this->getRelativePath($target);

            return $this->resultBySeverity(
                'Application .env symlink is broken',
                [$this->createIssueWithSnippet(
                    message: 'The .env file is a broken symlink',
                    filePath: $envPath,
                    lineNumber: null,
                    severity: $this->metadata()->severity,
                    recommendation: sprintf('Fix the broken symlink. Target: %s', $target ?? 'unknown'),
                    metadata: [
                        'env_path' => $this->getRelativePath($envPath),
                        'is_symlink' => true,
                        'symlink_target' => $target,
                        'target_exists' => false,
                        'code' => 'broken-symlink',
                    ]
                )]
            );
        }

        // Check if .env exists
        if (! file_exists($envPath)) {
            return $this->createMissingEnvIssue($envPath, $basePath);
        }

        // Check if .env is readable
        if (! is_readable($envPath)) {
            return $this->resultBySeverity(
                'Application .env file is not readable',
                [$this->createIssueWithSnippet(
                    message: 'The .env file exists but is not readable',
                    filePath: $envPath,
                    lineNumber: null,
                    severity: $this->metadata()->severity,
                    recommendation: 'Fix file permissions to make .env readable. Run: chmod 600 .env',
                    metadata: [
                        'env_path' => $this->getRelativePath($envPath),
                        'is_readable' => false,
                        'code' => 'not-readable',
                    ]
                )]
            );
        }

        // Check if .env is empty
        $stat = @stat($envPath);
        if ($stat !== false && $stat['size'] === 0) {
            return $this->resultBySeverity(
                'Application .env file is empty',
                [$this->createIssueWithSnippet(
                    message: 'The .env file exists but contains no configuration',
                    filePath: $envPath,
                    lineNumber: null,
                    severity: $this->metadata()->severity,
                    recommendation: 'Add environment variables to your .env file. At minimum, configure: APP_KEY, APP_ENV, APP_DEBUG, DB_CONNECTION',
                    metadata: [
                        'env_path' => $this->getRelativePath($envPath),
                        'is_empty' => true,
                        'code' => 'empty-file',
                    ]
                )]
            );
        }

        return $this->passed('.env file exists and is valid');
    }

    /**
     * Create issue for missing .env file.
     */
    private function createMissingEnvIssue(string $envPath, string $basePath): ResultInterface
    {
        $envExamplePath = $this->getEnvExamplePath($basePath);
        $envExampleExists = file_exists($envExamplePath);

        return $this->resultBySeverity(
            'Application .env file is missing',
            [$this->createIssueWithSnippet(
                message: 'The .env file does not exist',
                filePath: $envPath,
                lineNumber: null,
                severity: Severity::Critical,
                recommendation: $this->buildRecommendation($envExampleExists),
                metadata: [
                    'env_path' => $this->getRelativePath($envPath),
                    'env_example_exists' => $envExampleExists,
                    'code' => 'missing-file',
                ]
            )]
        );
    }

    /**
     * Get the .env file path.
     */
    private function getEnvPath(string $basePath): string
    {
        if ($basePath === '') {
            return '.env';
        }

        return rtrim($basePath, DIRECTORY_SEPARATOR).DIRECTORY_SEPARATOR.'.env';
    }

    /**
     * Get the .env.example file path.
     */
    private function getEnvExamplePath(string $basePath): string
    {
        if ($basePath === '') {
            return '.env.example';
        }

        return rtrim($basePath, DIRECTORY_SEPARATOR).DIRECTORY_SEPARATOR.'.env.example';
    }

    /**
     * Build recommendation message based on whether .env.example exists.
     */
    private function buildRecommendation(bool $envExampleExists): string
    {
        if ($envExampleExists) {
            return sprintf(
                <<<'RECOMMENDATION'
Create a .env file in your application root directory by copying .env.example.

Unix/Linux:
  %s

Windows:
  %s

After creating the file, configure your environment variables with appropriate values for your environment.

Without a .env file, your application cannot load configuration and will fail to run.
RECOMMENDATION,
                'cp .env.example .env',
                'copy .env.example .env'
            );
        }

        return <<<'RECOMMENDATION'
Create a .env file in your application root directory. Without a .env file, your application cannot load configuration and will fail to run.

Note: Consider creating a .env.example file as a template for your team members.
RECOMMENDATION;
    }
}
