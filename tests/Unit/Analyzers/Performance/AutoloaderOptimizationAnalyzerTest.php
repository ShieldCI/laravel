<?php

declare(strict_types=1);

namespace ShieldCI\Tests\Unit\Analyzers\Performance;

use Illuminate\Contracts\Config\Repository as Config;
use PHPUnit\Framework\Attributes\DataProvider;
use ShieldCI\Analyzers\Performance\AutoloaderOptimizationAnalyzer;
use ShieldCI\AnalyzersCore\Contracts\AnalyzerInterface;
use ShieldCI\AnalyzersCore\Contracts\ResultInterface;
use ShieldCI\AnalyzersCore\Enums\Severity;
use ShieldCI\Tests\AnalyzerTestCase;
use ShieldCI\Tests\ClearsComposerVendorDir;

class AutoloaderOptimizationAnalyzerTest extends AnalyzerTestCase
{
    use ClearsComposerVendorDir;

    protected function setUp(): void
    {
        parent::setUp();

        $this->clearComposerVendorDir();
    }

    protected function tearDown(): void
    {
        $this->restoreComposerVendorDir();

        parent::tearDown();
    }

    protected function createAnalyzer(): AnalyzerInterface
    {
        return new AutoloaderOptimizationAnalyzer;
    }

    public function test_skips_in_local_environment(): void
    {
        $tempDir = $this->createTempDirectory([
            'vendor/autoload.php' => '<?php // Autoloader',
        ]);

        config(['app.env' => 'local']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Should skip in local environment (not relevant)
        $this->assertSkipped($result);
        $this->assertStringContainsString('local', $result->getMessage());
        $this->assertStringContainsString('production', $result->getMessage());
    }

    public function test_runs_in_production_environment(): void
    {
        $tempDir = $this->createTempDirectory([
            ...$this->composerOutput('plain'),
        ]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Should run in production (relevant environment)
        $this->assertNotEquals('skipped', $result->getStatus()->value);
    }

    public function test_runs_in_staging_environment(): void
    {
        $tempDir = $this->createTempDirectory([
            ...$this->composerOutput('plain'),
        ]);

        config(['app.env' => 'staging']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Should run in staging (relevant environment)
        $this->assertNotEquals('skipped', $result->getStatus()->value);
    }

    public function test_skips_when_vendor_not_found_in_production(): void
    {
        $tempDir = $this->createTempDirectory([]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertSkipped($result);
        $this->assertStringContainsString('vendor directory', $result->getMessage());
    }

    public function test_fails_when_autoloader_not_optimized_in_production(): void
    {
        // What plain `composer dump-autoload` writes: autoload_static.php exists with its
        // ComposerStaticInit class, but no App\ class is in the classmap.
        $tempDir = $this->createTempDirectory([
            'composer.json' => $this->composerJson(),
            ...$this->composerOutput('plain'),
        ]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('not optimized', $result);

        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertEquals(Severity::High, $issues[0]->severity);
        $this->assertFalse($issues[0]->metadata['optimized']);
        $this->assertSame('autoload_classmap.php', $issues[0]->metadata['detected_via']);
    }

    public function test_fails_when_plain_dump_classmap_holds_only_vendor_classes(): void
    {
        // A dependency autoloaded through `classmap` fills the classmap in every dump mode,
        // so its size says nothing about -o: only the application's own classes do.
        $vendorClasses = [];
        for ($i = 1; $i <= 60; $i++) {
            $vendorClasses[] = "Acme\\Legacy\\Widget{$i}";
        }

        $tempDir = $this->createTempDirectory([
            'composer.json' => $this->composerJson(),
            ...$this->composerOutput('plain', classmapClasses: $vendorClasses),
        ]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('not optimized', $result);
    }

    public function test_does_not_report_unoptimized_when_no_autoload_prefixes_are_declared(): void
    {
        // Neither the root package nor any dependency declares a PSR-4/PSR-0 prefix, so the
        // classmap cannot show whether -o ran: no High issue rather than a guess.
        $tempDir = $this->createTempDirectory([
            'composer.json' => $this->composerJson(psr4: []),
            ...$this->composerOutput('plain', psr4: [], projectClasses: []),
        ]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('authoritative', $result);

        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertEquals(Severity::Low, $issues[0]->severity);
    }

    public function test_fails_when_plain_dump_and_prefixes_come_from_autoload_psr4(): void
    {
        // No `autoload` section in composer.json: the generated autoload_psr4.php supplies
        // the prefixes to look for.
        $tempDir = $this->createTempDirectory([
            'composer.json' => $this->composerJson(psr4: []),
            ...$this->composerOutput('plain'),
        ]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('not optimized', $result);
    }

    public function test_treats_optimized_dump_as_optimized_when_prefixes_come_from_autoload_psr4(): void
    {
        $tempDir = $this->createTempDirectory([
            'composer.json' => $this->composerJson(psr4: []),
            ...$this->composerOutput('optimized'),
        ]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('could use authoritative classmap', $result);
    }

    public function test_ignores_the_empty_psr0_fallback_prefix(): void
    {
        // A PSR-0 "" prefix matches every class name, so a dependency's class in the classmap
        // matches it too; only a class from src/ shows that -o ran.
        $tempDir = $this->createTempDirectory([
            'composer.json' => $this->composerJson(['autoload' => ['psr-0' => ['' => 'src/']]], psr4: []),
            ...$this->composerOutput('plain', psr4: [], projectClasses: ['Billing_Invoice'], classmapClasses: ['Acme\\Legacy\\Widget'], psr0: ['' => 'src']),
        ]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('not optimized', $result);
    }

    public function test_reads_psr0_prefixes_from_composer_json(): void
    {
        $composerJson = $this->composerJson(['autoload' => ['psr-0' => ['Legacy_' => 'lib/']]], psr4: []);

        $plainDir = $this->createTempDirectory([
            'composer.json' => $composerJson,
            ...$this->composerOutput('plain', psr4: [], projectClasses: ['Legacy_Invoice'], psr0: ['Legacy_' => 'lib']),
        ]);
        $optimizedDir = $this->createTempDirectory([
            'composer.json' => $composerJson,
            ...$this->composerOutput('optimized', psr4: [], projectClasses: ['Legacy_Invoice'], psr0: ['Legacy_' => 'lib']),
        ]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($plainDir);
        $plain = $analyzer->analyze();

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($optimizedDir);
        $optimized = $analyzer->analyze();

        $this->assertFailed($plain);
        $this->assertHasIssueContaining('not optimized', $plain);
        $this->assertWarning($optimized);
        $this->assertHasIssueContaining('could use authoritative classmap', $optimized);
    }

    public function test_ignores_autoload_dev_prefixes(): void
    {
        // Only the `autoload` section describes the production classes -o adds.
        $tempDir = $this->createTempDirectory([
            'composer.json' => $this->composerJson(['autoload-dev' => ['psr-4' => ['Tests\\' => 'tests/']]]),
            ...$this->composerOutput('plain', rootClassmap: ['Tests\\TestCase' => 'tests/TestCase.php']),
        ]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('not optimized', $result);
    }

    public function test_reports_when_config_enables_optimize_without_optimized_files(): void
    {
        $composerJson = $this->composerJson([
            'config' => [
                'optimize-autoloader' => true,
            ],
        ]);

        $tempDir = $this->createTempDirectory([
            'composer.json' => $composerJson,
            ...$this->composerOutput('plain'),
        ]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('config enables "optimize-autoloader"', $result);
    }

    public function test_detects_composer_scripts_with_optimization_flags(): void
    {
        $composerJson = $this->composerJson([
            'scripts' => [
                'post-install-cmd' => [
                    'composer dump-autoload -o',
                ],
                'post-update-cmd' => [
                    'composer install --optimize-autoloader',
                ],
            ],
        ]);

        $tempDir = $this->createTempDirectory([
            'composer.json' => $composerJson,
            ...$this->composerOutput('plain'),
        ]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);

        $issues = $result->getIssues();
        $this->assertNotEmpty($issues);
        $firstIssue = $issues[0];
        $this->assertArrayHasKey('configured_via_scripts', $firstIssue->metadata);
        $this->assertTrue($firstIssue->metadata['configured_via_scripts']);
    }

    public function test_strips_a_leading_backslash_from_root_prefixes(): void
    {
        // Composer accepts "\App\" and writes the classmap keys without the leading backslash.
        $tempDir = $this->createTempDirectory([
            'composer.json' => $this->composerJson(psr4: ['\\App\\' => 'app/']),
            ...$this->composerOutput('optimized'),
        ]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('could use authoritative classmap', $result);
    }

    public function test_truncated_classmap_reads_as_not_optimized_instead_of_erroring(): void
    {
        $tempDir = $this->createTempDirectory([
            'composer.json' => $this->composerJson(),
            ...$this->composerOutput('plain'),
            'vendor/composer/autoload_classmap.php' => "<?php\nreturn array(\n    'Acme\\\\Widget' => \n",
        ]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('not optimized', $result);
    }

    public function test_truncated_autoload_psr4_leaves_the_dump_mode_undetermined_instead_of_erroring(): void
    {
        $tempDir = $this->createTempDirectory([
            'composer.json' => $this->composerJson(psr4: []),
            ...$this->composerOutput('plain'),
            'vendor/composer/autoload_psr4.php' => "<?php\nreturn array(\n    'Acme\\\\' => array(\n",
        ]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('could use authoritative classmap', $result);
    }

    /**
     * @dataProvider wholeDirectoryExclusionProvider
     *
     * @param  array<string, string|list<string>>  $psr4
     * @param  list<string>  $excluded
     */
    #[DataProvider('wholeDirectoryExclusionProvider')]
    public function test_does_not_report_unoptimized_when_the_root_prefix_directory_is_excluded_from_the_classmap(array $psr4, array $excluded): void
    {
        // -o leaves excluded directories out of the classmap, so no App\ class can show up
        // and the autoload_psr4.php fallback must not bring the prefix back either.
        $sources = [];
        foreach ((array) $psr4['App\\'] as $directory) {
            $sources[trim($directory, './').'/Models/User.php'] = self::classSource('App\\Models\\User');
        }

        $tempDir = $this->createTempDirectory([
            ...$sources,
            'composer.json' => $this->composerJson(['autoload' => [
                'psr-4' => $psr4,
                'exclude-from-classmap' => $excluded,
            ]]),
            ...$this->composerOutput('optimized', projectClasses: []),
        ]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('could use authoritative classmap', $result);
    }

    /**
     * @return array<string, array{array<string, string|list<string>>, list<string>}>
     */
    public static function wholeDirectoryExclusionProvider(): array
    {
        return [
            'same directory' => [['App\\' => 'app/'], ['app/']],
            'dot-slash and no trailing slash' => [['App\\' => './app/'], ['app']],
            'parent directory' => [['App\\' => 'app/Domain'], ['./app/']],
            'every directory of a list' => [['App\\' => ['app/', 'modules/']], ['app', 'modules/']],
            'leading slash' => [['App\\' => 'app/'], ['/app/']],
            'recursive glob' => [['App\\' => 'app/'], ['app/**']],
            'dot-slash recursive glob' => [['App\\' => 'app/'], ['./app/**']],
            'single-level glob' => [['App\\' => 'app/'], ['app/*']],
            'dot-slash single-level glob' => [['App\\' => 'app/'], ['./app/*']],
        ];
    }

    /**
     * @dataProvider partialExclusionProvider
     *
     * @param  array<string, string|list<string>>  $psr4
     * @param  list<string>  $excluded
     */
    #[DataProvider('partialExclusionProvider')]
    public function test_still_reports_unoptimized_when_the_exclusion_does_not_cover_the_prefix(array $psr4, array $excluded): void
    {
        $tempDir = $this->createTempDirectory([
            'composer.json' => $this->composerJson(['autoload' => [
                'psr-4' => $psr4,
                'exclude-from-classmap' => $excluded,
            ]]),
            ...$this->composerOutput('plain'),
            'modules/Billing/Invoice.php' => self::classSource('App\\Billing\\Invoice'),
        ]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('not optimized', $result);
    }

    /**
     * @return array<string, array{array<string, string|list<string>>, list<string>}>
     */
    public static function partialExclusionProvider(): array
    {
        return [
            'subdirectory only' => [['App\\' => 'app/'], ['app/Legacy']],
            'sibling with a shared name prefix' => [['App\\' => 'app/'], ['application/']],
            'one directory of a list' => [['App\\' => ['app/', 'modules/']], ['app/']],
            'glob below the directory' => [['App\\' => 'app/'], ['app/*/Legacy']],
        ];
    }

    public function test_fallback_ignores_dependency_prefixes_whose_classes_ship_in_a_classmap(): void
    {
        // nette/utils and nette/schema (in every Laravel 9+ install) declare both a PSR-4
        // prefix and a `classmap`, so even a plain dump lists Nette\ classes. Only the
        // root package's own rules, under the project and outside vendor/, may stand in.
        $tempDir = $this->createTempDirectory([
            'composer.json' => '{ not json',
            ...$this->composerOutput('plain', classmapClasses: ['Nette\\Schema\\Expect', 'Nette\\Utils\\Arrays'], vendorPsr4: self::LARAVEL_VENDOR_PSR4),
        ]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('not optimized', $result);
    }

    public function test_fallback_reads_an_optimized_dump_from_the_root_prefix_alongside_dependency_prefixes(): void
    {
        $tempDir = $this->createTempDirectory([
            'composer.json' => '{ not json',
            ...$this->composerOutput('optimized', classmapClasses: ['Nette\\Schema\\Expect', 'Nette\\Utils\\Arrays'], vendorPsr4: self::LARAVEL_VENDOR_PSR4),
        ]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('could use authoritative classmap', $result);
    }

    public function test_recommends_authoritative_when_optimized_but_not_authoritative(): void
    {
        // `composer dump-autoload -o`: the App\ classes join the classmap.
        $tempDir = $this->createTempDirectory([
            'composer.json' => $this->composerJson(),
            ...$this->composerOutput('optimized'),
        ]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('could use authoritative classmap', $result);

        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertEquals(Severity::Low, $issues[0]->severity);
        $this->assertTrue($issues[0]->metadata['optimized']);
        $this->assertSame('autoload_real.php', $issues[0]->metadata['detected_via']);
    }

    public function test_passes_when_fully_optimized_with_authoritative(): void
    {
        // `composer dump-autoload --classmap-authoritative`
        $tempDir = $this->createTempDirectory([
            'composer.json' => $this->composerJson(),
            ...$this->composerOutput('authoritative'),
        ]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_skip_reason_mentions_environment_when_not_relevant(): void
    {
        $tempDir = $this->createTempDirectory([
            'vendor/autoload.php' => '<?php // Autoloader',
        ]);

        config(['app.env' => 'local']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertSkipped($result);

        // Skip message should clearly state why
        $message = $result->getMessage();
        $this->assertStringContainsString('local', $message);
        $this->assertStringContainsString('production', $message);
        $this->assertStringContainsString('staging', $message);
    }

    public function test_skips_in_development_environment(): void
    {
        $tempDir = $this->createTempDirectory([
            'vendor/autoload.php' => '<?php // Autoloader',
        ]);

        config(['app.env' => 'development']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertSkipped($result);
        $this->assertStringContainsString('development', $result->getMessage());
    }

    public function test_skips_in_testing_environment(): void
    {
        $tempDir = $this->createTempDirectory([
            'vendor/autoload.php' => '<?php // Autoloader',
        ]);

        config(['app.env' => 'testing']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertSkipped($result);
        $this->assertStringContainsString('testing', $result->getMessage());
    }

    public function test_runs_in_production_us_variant_with_mapping(): void
    {
        // Configure environment mapping
        /** @var Config $config */
        $config = $this->app?->make('config') ?? app('config');
        $config->set('shieldci.environment_mapping', [
            'production-us' => 'production',
        ]);
        $config->set('app.env', 'production-us');

        $tempDir = $this->createTempDirectory([
            ...$this->composerOutput('plain'),
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Should run (production-us maps to production)
        $this->assertNotEquals('skipped', $result->getStatus()->value);
    }

    public function test_runs_in_production_1_variant_with_mapping(): void
    {
        // Configure environment mapping
        /** @var Config $config */
        $config = $this->app?->make('config') ?? app('config');
        $config->set('shieldci.environment_mapping', [
            'production-1' => 'production',
        ]);
        $config->set('app.env', 'production-1');

        $tempDir = $this->createTempDirectory([
            ...$this->composerOutput('plain'),
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Should run (production-1 maps to production)
        $this->assertNotEquals('skipped', $result->getStatus()->value);
    }

    public function test_runs_in_staging_preview_variant_with_mapping(): void
    {
        // Configure environment mapping
        /** @var Config $config */
        $config = $this->app?->make('config') ?? app('config');
        $config->set('shieldci.environment_mapping', [
            'staging-preview' => 'staging',
        ]);
        $config->set('app.env', 'staging-preview');

        $tempDir = $this->createTempDirectory([
            ...$this->composerOutput('plain'),
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Should run (staging-preview maps to staging)
        $this->assertNotEquals('skipped', $result->getStatus()->value);
    }

    public function test_skips_in_demo_environment_without_mapping(): void
    {
        // No environment mapping configured for 'demo'
        /** @var Config $config */
        $config = $this->app?->make('config') ?? app('config');
        $config->set('app.env', 'demo');

        $tempDir = $this->createTempDirectory([
            'vendor/autoload.php' => '<?php // Autoloader',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Should skip (demo doesn't map to production or staging)
        $this->assertSkipped($result);
        $this->assertStringContainsString('demo', $result->getMessage());
    }

    public function test_fails_when_classmap_file_missing_in_production(): void
    {
        $tempDir = $this->createTempDirectory([
            'vendor/autoload.php' => '<?php // Autoloader',
            // No autoload_classmap.php file
        ]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('not optimized', $result);
    }

    public function test_fails_when_classmap_returns_non_array(): void
    {
        $tempDir = $this->createTempDirectory([
            'vendor/autoload.php' => '<?php // Autoloader',
            'vendor/composer/autoload_classmap.php' => '<?php return "not an array";',
        ]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('not optimized', $result);
    }

    public function test_handles_non_string_paths_in_classmap(): void
    {
        $tempDir = $this->createTempDirectory([
            'composer.json' => $this->composerJson(),
            ...$this->composerOutput('authoritative'),
            'app/ValidClass.php' => '<?php namespace App; class ValidClass {}',
        ]);

        // Create classmap with non-string values (should be skipped gracefully)
        $classmap = <<<PHP
<?php
return [
    'App\\\\ValidClass' => '{$tempDir}/app/ValidClass.php',
    'InvalidClass' => null,
    'EmptyClass' => '',
    'ArrayClass' => [],
];
PHP;

        file_put_contents($tempDir.'/vendor/composer/autoload_classmap.php', $classmap);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Should pass because ValidClass is a project class (non-string values are skipped)
        $this->assertPassed($result);
    }

    public function test_handles_windows_paths_with_drive_letters(): void
    {
        $tempDir = $this->createTempDirectory([
            'composer.json' => $this->composerJson(),
            ...$this->composerOutput('authoritative'),
            'app/MyClass.php' => '<?php namespace App; class MyClass {}',
        ]);

        // Create Windows-style path with backslashes
        $windowsPath = str_replace('/', '\\', $tempDir.'\\app\\MyClass.php');

        $classmap = <<<PHP
<?php
return [
    'App\\\\MyClass' => '{$windowsPath}',
];
PHP;

        file_put_contents($tempDir.'/vendor/composer/autoload_classmap.php', $classmap);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Should pass (Windows-style backslashes are normalized)
        $this->assertPassed($result);
    }

    public function test_handles_paths_with_parent_directory_references(): void
    {
        $tempDir = $this->createTempDirectory([
            'composer.json' => $this->composerJson(),
            ...$this->composerOutput('authoritative'),
            'app/MyClass.php' => '<?php namespace App; class MyClass {}',
        ]);

        // Use path with .. references that resolves back to app/MyClass.php
        $classmap = <<<PHP
<?php
return [
    'App\\\\MyClass' => '{$tempDir}/vendor/../app/MyClass.php',
];
PHP;

        file_put_contents($tempDir.'/vendor/composer/autoload_classmap.php', $classmap);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Should pass (path normalization handles .. and resolves to existing file)
        $this->assertPassed($result);
    }

    public function test_fails_when_classmap_holds_only_root_classmap_entries(): void
    {
        // A root `classmap` rule (database/seeds on older skeletons) puts its classes in the
        // classmap in every dump mode; they are not the PSR-4 classes -o adds.
        $tempDir = $this->createTempDirectory([
            'composer.json' => $this->composerJson(['autoload' => [
                'psr-4' => ['App\\' => 'app/'],
                'classmap' => ['database/seeds'],
            ]]),
            ...$this->composerOutput('plain', classmapClasses: ['DatabaseSeeder', 'UserSeeder']),
        ]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('not optimized', $result);

        $issues = $result->getIssues();
        $this->assertEquals(Severity::High, $issues[0]->severity);
    }

    public function test_handles_invalid_composer_json(): void
    {
        $tempDir = $this->createTempDirectory([
            'composer.json' => '{invalid json',
            ...$this->composerOutput('plain'),
        ]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Should fail (not optimized, but won't crash on invalid JSON)
        $this->assertFailed($result);
        $this->assertHasIssueContaining('not optimized', $result);
    }

    public function test_handles_non_array_config_in_composer_json(): void
    {
        $composerJson = $this->composerJson([
            'config' => 'invalid',
        ]);

        $tempDir = $this->createTempDirectory([
            'composer.json' => $composerJson,
            ...$this->composerOutput('plain'),
        ]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Should fail gracefully (treats as no config)
        $this->assertFailed($result);
        $this->assertHasIssueContaining('not optimized', $result);

        $issues = $result->getIssues();
        $this->assertFalse($issues[0]->metadata['configured_optimize']);
    }

    public function test_handles_invalid_script_command_types(): void
    {
        $composerJson = $this->composerJson([
            'scripts' => [
                'post-install-cmd' => 123,
                'post-update-cmd' => null,
                'pre-install-cmd' => false,
            ],
        ]);

        $tempDir = $this->createTempDirectory([
            'composer.json' => $composerJson,
            ...$this->composerOutput('plain'),
        ]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Should handle gracefully (invalid script types are ignored)
        $this->assertFailed($result);

        $issues = $result->getIssues();
        $this->assertFalse($issues[0]->metadata['configured_via_scripts']);
    }

    public function test_detects_composer_update_with_optimization(): void
    {
        $composerJson = $this->composerJson([
            'scripts' => [
                'post-update-cmd' => 'composer update --optimize-autoloader',
            ],
        ]);

        $tempDir = $this->createTempDirectory([
            'composer.json' => $composerJson,
            ...$this->composerOutput('plain'),
        ]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $issues = $result->getIssues();
        $this->assertNotEmpty($issues);
        $this->assertTrue($issues[0]->metadata['configured_via_scripts']);
    }

    public function test_handles_authoritative_config_without_optimize(): void
    {
        $composerJson = $this->composerJson([
            'config' => [
                'classmap-authoritative' => true,
            ],
        ]);

        $tempDir = $this->createTempDirectory([
            'composer.json' => $composerJson,
            ...$this->composerOutput('plain'),
        ]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Should fail (authoritative config but not actually optimized)
        $this->assertFailed($result);

        $issues = $result->getIssues();
        $this->assertFalse($issues[0]->metadata['configured_optimize']);
        $this->assertTrue($issues[0]->metadata['configured_authoritative']);
    }

    public function test_detects_multiple_optimization_flags_in_script(): void
    {
        $composerJson = $this->composerJson([
            'scripts' => [
                'post-install-cmd' => 'composer dump-autoload -o --classmap-authoritative',
            ],
        ]);

        $tempDir = $this->createTempDirectory([
            'composer.json' => $composerJson,
            ...$this->composerOutput('plain'),
        ]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $issues = $result->getIssues();
        $this->assertNotEmpty($issues);
        $this->assertTrue($issues[0]->metadata['configured_via_scripts']);
    }

    public function test_detects_short_flag_optimization_in_scripts(): void
    {
        $composerJson = $this->composerJson([
            'scripts' => [
                'post-install-cmd' => 'composer dump-autoload -o',
            ],
        ]);

        $tempDir = $this->createTempDirectory([
            'composer.json' => $composerJson,
            ...$this->composerOutput('plain'),
        ]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $issues = $result->getIssues();
        $this->assertTrue($issues[0]->metadata['configured_via_scripts']);
    }

    /**
     * @dataProvider scriptOptimizationProvider
     */
    #[DataProvider('scriptOptimizationProvider')]
    public function test_reads_whether_a_composer_script_optimizes_the_autoloader(string $command, bool $expected): void
    {
        $tempDir = $this->createTempDirectory([
            'composer.json' => $this->composerJson(['scripts' => ['deploy' => $command]]),
            ...$this->composerOutput('plain'),
        ]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $issues = $analyzer->analyze()->getIssues();

        $this->assertCount(1, $issues);
        $this->assertSame($expected, $issues[0]->metadata['configured_via_scripts']);
    }

    /**
     * @return array<string, array{string, bool}>
     */
    public static function scriptOptimizationProvider(): array
    {
        return [
            'composer install --no-dev -o' => ['composer install --no-dev -o', true],
            'composer install --no-dev -a' => ['composer install --no-dev -a', true],
            'composer install -no' => ['composer install -no', true],
            'composer update -o' => ['composer update -o', true],
            'composer require acme/billing -o' => ['composer require acme/billing -o', true],
            'composer remove acme/billing -a' => ['composer remove acme/billing -a', true],
            'composer require acme/billing --optimize-autoloader' => ['composer require acme/billing --optimize-autoloader', true],
            'composer dump -o' => ['composer dump -o', true],
            'composer dump --optimize' => ['composer dump --optimize', true],
            'composer dumpautoload -o' => ['composer dumpautoload -o', true],
            'composer dump-autoload -a' => ['composer dump-autoload -a', true],
            '@composer dump -o' => ['@composer dump -o', true],
            'php composer.phar install -o' => ['php composer.phar install -o', true],
            '$(which composer) install -o' => ['$(which composer) install -o', true],
            'npm ci && composer install -o && php artisan optimize' => ['npm ci && composer install -o && php artisan optimize', true],
            'docker compose run --rm app composer install --no-dev -o' => ['docker compose run --rm app composer install --no-dev -o', true],
            'ssh deploy@example.com "composer install --no-dev -o"' => ['ssh deploy@example.com "composer install --no-dev -o"', true],
            '(cd backend && composer install -o)' => ['(cd backend && composer install -o)', true],
            'composer install --no-dev' => ['composer install --no-dev', false],
            'composer install --only-production' => ['composer install --only-production', false],
            'composer install --apcu-autoloader' => ['composer install --apcu-autoloader', false],
            'composer install --optimize' => ['composer install --optimize', false],
            'composer dump-autoload --no-dev' => ['composer dump-autoload --no-dev', false],
            'composer install -dapp' => ['composer install -dapp', false],
            'composer validate -a' => ['composer validate -a', false],
            'composer show -o' => ['composer show -o', false],
            'composer install && curl -o build.zip https://example.com' => ['composer install && curl -o build.zip https://example.com', false],
            'composer dump-autoload; ls -a' => ['composer dump-autoload; ls -a', false],
            'composer dump-autoload | tee -a build.log' => ['composer dump-autoload | tee -a build.log', false],
            'git commit -m "composer update deps" -a' => ['git commit -m "composer update deps" -a', false],
            'npx concurrently "composer install --no-dev" "ls -a"' => ['npx concurrently "composer install --no-dev" "ls -a"', false],
            'echo composer dump -o' => ['echo composer dump -o', false],
            '# composer install -o' => ['# composer install -o', false],
        ];
    }

    public function test_handles_mixed_slash_paths_in_classmap(): void
    {
        $tempDir = $this->createTempDirectory([
            'composer.json' => $this->composerJson(),
            ...$this->composerOutput('authoritative'),
            'app/MyClass.php' => '<?php namespace App; class MyClass {}',
        ]);

        // Create path with mixed slashes (backslashes and forward slashes)
        $mixedPath = str_replace('/', '\\', $tempDir).'\\app/MyClass.php';

        $classmap = <<<PHP
<?php
return [
    'App\\\\MyClass' => '{$mixedPath}',
];
PHP;

        file_put_contents($tempDir.'/vendor/composer/autoload_classmap.php', $classmap);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Should pass (path normalization handles mixed slashes and file exists)
        $this->assertPassed($result);
    }

    public function test_handles_paths_with_dot_segments(): void
    {
        $tempDir = $this->createTempDirectory([
            'composer.json' => $this->composerJson(),
            ...$this->composerOutput('authoritative'),
            'app/MyClass.php' => '<?php namespace App; class MyClass {}',
        ]);

        // Use path with . segments (current directory references)
        $classmap = <<<PHP
<?php
return [
    'App\\\\MyClass' => '{$tempDir}/./app/./MyClass.php',
];
PHP;

        file_put_contents($tempDir.'/vendor/composer/autoload_classmap.php', $classmap);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Should pass (path normalization handles . segments and file exists)
        $this->assertPassed($result);
    }

    public function test_fails_when_scripts_config_is_non_array(): void
    {
        $composerJson = $this->composerJson([
            'scripts' => 'not an array',
        ]);

        $tempDir = $this->createTempDirectory([
            'composer.json' => $composerJson,
            ...$this->composerOutput('plain'),
        ]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Should fail gracefully (non-array scripts treated as empty)
        $this->assertFailed($result);

        $issues = $result->getIssues();
        $this->assertFalse($issues[0]->metadata['configured_via_scripts']);
    }

    public function test_detects_authoritative_with_formatting_variations(): void
    {
        // Test different formatting variations of setClassMapAuthoritative(true)
        $formattingVariations = [
            'setClassMapAuthoritative(true)',           // Standard
            'setClassMapAuthoritative( true )',         // Spaces inside
            'setClassMapAuthoritative (true)',          // Space before paren
            'setClassMapAuthoritative  (  true  )',     // Multiple spaces
            "setClassMapAuthoritative(\ntrue\n)",       // Newlines
            "setClassMapAuthoritative(\ttrue\t)",       // Tabs
        ];

        config(['app.env' => 'production']);

        foreach ($formattingVariations as $variation) {
            $authoritativeContent = <<<PHP
<?php
\$loader->{$variation};
PHP;

            $tempDir = $this->createTempDirectory([
                'composer.json' => $this->composerJson(),
                ...$this->composerOutput('plain'),
                'vendor/composer/autoload_real.php' => $authoritativeContent,
            ]);

            $analyzer = $this->createAnalyzer();
            $analyzer->setBasePath($tempDir);

            $result = $analyzer->analyze();

            // Should pass for all formatting variations
            $this->assertPassed($result);
        }
    }

    public function test_ignores_echo_statements_in_scripts(): void
    {
        $composerJson = $this->composerJson([
            'scripts' => [
                'post-install-cmd' => [
                    "echo 'run composer dump-autoload -o later'",
                    "echo 'Remember to optimize with composer install --optimize-autoloader'",
                ],
            ],
        ]);

        $tempDir = $this->createTempDirectory([
            'composer.json' => $composerJson,
            ...$this->composerOutput('plain'),
        ]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);

        $issues = $result->getIssues();
        $this->assertNotEmpty($issues);
        $firstIssue = $issues[0];
        $this->assertArrayHasKey('configured_via_scripts', $firstIssue->metadata);
        // Should be false since echo statements shouldn't count
        $this->assertFalse($firstIssue->metadata['configured_via_scripts']);
    }

    public function test_requires_composer_and_dump_autoload_in_same_command(): void
    {
        // These commands should NOT be detected (missing "composer" keyword)
        $composerJson = $this->composerJson([
            'scripts' => [
                'post-install-cmd' => [
                    'dump-autoload -o',  // Missing "composer" - won't match
                    './vendor/bin/dump-autoload -o',  // Custom script, not composer
                ],
            ],
        ]);

        $tempDir = $this->createTempDirectory([
            'composer.json' => $composerJson,
            ...$this->composerOutput('plain'),
        ]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);

        $issues = $result->getIssues();
        $this->assertNotEmpty($issues);
        $firstIssue = $issues[0];
        $this->assertArrayHasKey('configured_via_scripts', $firstIssue->metadata);
        // Should be false since "composer" keyword is required
        $this->assertFalse($firstIssue->metadata['configured_via_scripts']);
    }

    public function test_detects_actual_composer_optimization_commands(): void
    {
        $composerJson = $this->composerJson([
            'scripts' => [
                'post-install-cmd' => [
                    'composer dump-autoload -o',  // Valid optimization command
                ],
            ],
        ]);

        $tempDir = $this->createTempDirectory([
            'composer.json' => $composerJson,
            ...$this->composerOutput('plain'),
        ]);

        config(['app.env' => 'production']);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);

        $issues = $result->getIssues();
        $this->assertNotEmpty($issues);
        $firstIssue = $issues[0];
        $this->assertArrayHasKey('configured_via_scripts', $firstIssue->metadata);
        // Should be true - this is a real composer optimization command
        $this->assertTrue($firstIssue->metadata['configured_via_scripts']);
    }

    public function test_fails_when_a_plain_dump_holds_root_classmap_classes_under_a_root_prefix(): void
    {
        // "classmap": ["app/Legacy"] puts App\Legacy\Old in the classmap in every dump mode.
        $composerJson = $this->composerJson(['autoload' => [
            'psr-4' => ['App\\' => 'app/'],
            'classmap' => ['app/Legacy'],
        ]]);
        $rootClassmap = ['App\\Legacy\\Old' => 'app/Legacy/Old.php'];

        $this->assertNotOptimized($this->analyzeProject([
            'composer.json' => $composerJson,
            ...$this->composerOutput('plain', rootClassmap: $rootClassmap),
        ]));
        $this->assertNotReportedUnoptimized($this->analyzeProject([
            'composer.json' => $composerJson,
            ...$this->composerOutput('optimized', rootClassmap: $rootClassmap),
        ]));
    }

    /**
     * @dataProvider rootClassmapRuleProvider
     */
    #[DataProvider('rootClassmapRuleProvider')]
    public function test_root_classmap_rules_take_their_classes_out_of_the_comparison(string $rule): void
    {
        // Every class is brought in by the classmap rule, so -o has nothing to add.
        $this->assertNotReportedUnoptimized($this->analyzeProject([
            'composer.json' => $this->composerJson(['autoload' => [
                'psr-4' => ['App\\' => 'app/'],
                'classmap' => [$rule, false],
            ]]),
            ...$this->composerOutput('plain', projectClasses: [], rootClassmap: ['App\\Legacy\\Old' => 'app/Legacy/Old.php']),
        ]));
    }

    public function test_a_root_classmap_rule_does_not_cover_a_sibling_directory_with_a_longer_name(): void
    {
        $this->assertNotOptimized($this->analyzeProject([
            'composer.json' => $this->composerJson(['autoload' => [
                'psr-4' => ['App\\' => 'app/'],
                'classmap' => ['app/Legacy'],
            ]]),
            'app/Legacy2/Invoice.php' => self::classSource('App\\Legacy2\\Invoice'),
            ...$this->composerOutput('plain', projectClasses: [], rootClassmap: ['App\\Legacy\\Old' => 'app/Legacy/Old.php']),
        ]));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function rootClassmapRuleProvider(): array
    {
        return [
            'directory' => ['app/Legacy/'],
            'single file' => ['app/Legacy/Old.php'],
            'glob' => ['app/Leg*'],
            'whole project' => ['./'],
        ];
    }

    public function test_fails_when_a_plain_dump_holds_dependency_classes_under_a_root_prefix(): void
    {
        $composerJson = $this->composerJson(psr4: ['Acme\\' => 'src/']);
        $output = fn (string $mode): array => $this->composerOutput(
            $mode === 'plain' ? 'plain' : 'optimized',
            psr4: ['Acme\\' => 'src'],
            projectClasses: ['Acme\\Kernel'],
            classmapClasses: ['Acme\\Legacy\\Foo'],
        );

        $this->assertNotOptimized($this->analyzeProject(['composer.json' => $composerJson, ...$output('plain')]));
        $this->assertNotReportedUnoptimized($this->analyzeProject(['composer.json' => $composerJson, ...$output('optimized')]));
    }

    public function test_a_class_a_dependency_already_maps_is_not_evidence_of_a_plain_dump(): void
    {
        // The first file Composer finds for a class wins, so -o leaves the dependency's entry.
        $this->assertNotReportedUnoptimized($this->analyzeProject([
            'composer.json' => $this->composerJson(psr4: ['Acme\\' => 'src/']),
            'src/Legacy/Foo.php' => self::classSource('Acme\\Legacy\\Foo'),
            ...$this->composerOutput('optimized', psr4: ['Acme\\' => 'src'], projectClasses: [], classmapClasses: ['Acme\\Legacy\\Foo']),
        ]));
    }

    public function test_does_not_report_unoptimized_when_several_exclusions_together_cover_every_class(): void
    {
        $composerJson = $this->composerJson(['autoload' => [
            'psr-4' => ['App\\' => 'app/'],
            'exclude-from-classmap' => ['app/Models', 'app/Providers'],
        ]]);
        $excluded = [
            'composer.json' => $composerJson,
            'app/Models/User.php' => self::classSource('App\\Models\\User'),
            'app/Providers/AppServiceProvider.php' => self::classSource('App\\Providers\\AppServiceProvider'),
        ];

        $this->assertNotReportedUnoptimized($this->analyzeProject([
            ...$excluded,
            ...$this->composerOutput('optimized', projectClasses: []),
        ]));

        // One class outside the exclusions tells the two dumps apart again.
        $this->assertNotOptimized($this->analyzeProject([
            ...$excluded,
            ...$this->composerOutput('plain', projectClasses: ['App\\Jobs\\Sync']),
        ]));
        $this->assertNotReportedUnoptimized($this->analyzeProject([
            ...$excluded,
            ...$this->composerOutput('optimized', projectClasses: ['App\\Jobs\\Sync']),
        ]));
    }

    /**
     * @dataProvider exclusionPatternProvider
     */
    #[DataProvider('exclusionPatternProvider')]
    public function test_matches_exclusions_per_file_as_composer_compiles_them(mixed $pattern, string $class, bool $excluded): void
    {
        $result = $this->analyzeProject([
            'composer.json' => $this->composerJson(['autoload' => [
                'psr-4' => ['App\\' => 'app/'],
                'exclude-from-classmap' => [$pattern],
            ]]),
            ...$this->composerOutput('plain', projectClasses: [$class]),
        ]);

        $excluded ? $this->assertNotReportedUnoptimized($result) : $this->assertNotOptimized($result);
    }

    /**
     * @return array<string, array{mixed, string, bool}>
     */
    public static function exclusionPatternProvider(): array
    {
        return [
            'single file' => ['app/Models/User.php', 'App\\Models\\User', true],
            'glob in the middle' => ['app/*/Legacy', 'App\\Billing\\Legacy\\Invoice', true],
            'single star stops at a directory' => ['app/*/Legacy', 'App\\Billing\\Eu\\Legacy\\Invoice', false],
            'double star crosses directories' => ['app/**/Legacy', 'App\\Billing\\Eu\\Legacy\\Invoice', true],
            'part of a name' => ['app/Mod', 'App\\Models\\User', false],
            'partial glob' => ['app/Mod*', 'App\\Models\\User', true],
            'regex characters are literal' => ['app/M.dels', 'App\\Models\\User', false],
            'doubled slashes and dot-slash' => ['./app//Models/', 'App\\Models\\User', true],
            'parent directory outside the project' => ['../app/Models', 'App\\Models\\User', false],
            'parent directory that does not exist' => ['../../../../../../../../../../../../nope/../app', 'App\\Models\\User', false],
            'not a string' => [12, 'App\\Models\\User', false],
        ];
    }

    /**
     * @dataProvider nothingToOptimizeProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('nothingToOptimizeProvider')]
    public function test_does_not_report_unoptimized_when_optimizing_adds_no_class(array $files): void
    {
        $this->assertNotReportedUnoptimized($this->analyzeProject([
            'composer.json' => $this->composerJson(),
            ...$files,
            ...$this->composerOutput('optimized', projectClasses: []),
        ]));
    }

    /**
     * @return array<string, array{array<string, string>}>
     */
    public static function nothingToOptimizeProvider(): array
    {
        return [
            'functions only' => [['app/helpers.php' => "<?php\n\nnamespace App;\n\nfunction money(): string\n{\n    return '';\n}\n"]],
            'empty directory' => [['app/.gitkeep' => '']],
            'missing directory' => [[]],
            'class outside its path' => [['app/Thing.php' => "<?php\n\nnamespace App\\Other;\n\nclass Thing {}\n"]],
            'class name in another case' => [['app/Thing.php' => "<?php\n\nnamespace App;\n\nclass thing {}\n"]],
            'anonymous class' => [['app/Thing.php' => "<?php\n\nnamespace App;\n\nreturn new class {};\n"]],
            'comment instead of a space after the keyword' => [['app/Thing.php' => "<?php\n\nnamespace App;\n\nclass/* x */Thing {}\n"]],
            'version control directory' => [['app/CVS/Thing.php' => "<?php\n\nnamespace App\\CVS;\n\nclass Thing {}\n", 'app/_svn/Thing.php' => "<?php\n\nnamespace App\\_svn;\n\nclass Thing {}\n"]],
            'other extension' => [['app/Thing.php.bak' => "<?php\n\nnamespace App;\n\nclass Thing {}\n"]],
        ];
    }

    public function test_a_file_that_cannot_be_parsed_supports_no_claim(): void
    {
        // Composer reads App\Thing out of this file all the same, so -o does add it. Without a
        // parsed declaration the plain dump is not reported.
        $this->assertNotReportedUnoptimized($this->analyzeProject([
            'composer.json' => $this->composerJson(),
            'app/Thing.php' => "<?php\n\nnamespace App;\n\nclass Thing {\n",
            ...$this->composerOutput('plain', projectClasses: []),
        ]));
    }

    public function test_reads_every_declaration_and_extension_composer_scans(): void
    {
        foreach (['interface Thing {}' => 'inc', 'enum Thing {}' => 'hh', 'if (true) { class Thing {} }' => 'php'] as $declaration => $extension) {
            $this->assertNotOptimized($this->analyzeProject([
                'composer.json' => $this->composerJson(),
                "app/Thing.{$extension}" => "<?php\n\nnamespace App;\n\n{$declaration}\n",
                ...$this->composerOutput('plain', projectClasses: []),
            ]));
        }
    }

    public function test_psr0_classes_must_match_their_path_and_prefix(): void
    {
        $composerJson = $this->composerJson(['autoload' => ['psr-0' => ['Legacy' => 'lib/']]], psr4: []);

        $this->assertNotReportedUnoptimized($this->analyzeProject([
            'composer.json' => $composerJson,
            'lib/Other/Invoice.php' => self::classSource('Other_Invoice'),
            'lib/Legacy/Wrong.php' => self::classSource('Legacy_Right'),
            ...$this->composerOutput('optimized', psr4: [], projectClasses: []),
        ]));
        $this->assertNotOptimized($this->analyzeProject([
            'composer.json' => $composerJson,
            ...$this->composerOutput('plain', psr4: [], projectClasses: ['Legacy\\Tax_Rate'], psr0: ['Legacy' => 'lib']),
        ]));
    }

    public function test_a_class_added_after_an_optimized_dump_does_not_read_as_unoptimized(): void
    {
        $this->assertNotReportedUnoptimized($this->analyzeProject([
            'composer.json' => $this->composerJson(),
            'app/Added.php' => self::classSource('App\\Added'),
            ...$this->composerOutput('optimized'),
        ]));
    }

    public function test_a_classmap_entry_whose_file_is_gone_still_shows_an_optimized_dump(): void
    {
        $tempDir = $this->createTempDirectory([
            'composer.json' => $this->composerJson(),
            'app/Added.php' => self::classSource('App\\Added'),
            ...$this->composerOutput('optimized', projectClasses: ['App\\Removed']),
        ]);
        unlink($tempDir.'/app/Removed.php');

        $this->assertNotReportedUnoptimized($this->analyzeInProduction($tempDir));
    }

    public function test_vendor_classes_under_a_root_prefix_directory_do_not_count(): void
    {
        // The prefix directory is the project root, which holds vendor/; -o skips vendor/.
        $composerJson = $this->composerJson(psr4: ['App\\' => '']);
        $vendorClass = ['vendor/acme/Widget.php' => self::classSource('App\\vendor\\acme\\Widget')];

        $this->assertNotReportedUnoptimized($this->analyzeProject([
            'composer.json' => $composerJson,
            ...$vendorClass,
            ...$this->composerOutput('optimized', projectClasses: []),
        ]));
        $this->assertNotOptimized($this->analyzeProject([
            'composer.json' => $composerJson,
            ...$vendorClass,
            ...$this->composerOutput('plain', psr4: ['App\\' => '.'], projectClasses: ['App\\Kernel']),
        ]));
    }

    public function test_reads_a_release_directory_behind_a_symlink(): void
    {
        foreach (['plain', 'optimized'] as $mode) {
            $tempDir = $this->createTempDirectory($this->prefixPaths('releases/5/', [
                'composer.json' => $this->composerJson(['autoload' => [
                    'psr-4' => ['App\\' => 'app/'],
                    'exclude-from-classmap' => ['app/Providers'],
                ]]),
                ...$this->composerOutput($mode),
            ]));
            symlink($tempDir.'/releases/5', $tempDir.'/current');

            $result = $this->analyzeInProduction($tempDir.'/current');

            $mode === 'plain' ? $this->assertNotOptimized($result) : $this->assertNotReportedUnoptimized($result);
        }
    }

    public function test_reads_a_symlinked_prefix_directory(): void
    {
        $tempDir = $this->createTempDirectory([
            'project/composer.json' => $this->composerJson(),
            'shared/User.php' => self::classSource('App\\User'),
            ...$this->prefixPaths('project/', $this->composerOutput('plain', projectClasses: [])),
        ]);
        symlink($tempDir.'/shared', $tempDir.'/project/app');

        $this->assertNotOptimized($this->analyzeInProduction($tempDir.'/project'));
    }

    public function test_symlinks_back_to_an_enclosing_directory_are_not_followed_again(): void
    {
        // Two links double the walk at every level down to the system's limit on nested links,
        // so following them again turns this into a test that takes far too long.
        $tempDir = $this->createTempDirectory([
            'composer.json' => $this->composerJson(),
            'app/helpers.php' => '<?php',
            ...$this->composerOutput('optimized', projectClasses: []),
        ]);
        symlink($tempDir.'/app', $tempDir.'/app/one');
        symlink($tempDir.'/app', $tempDir.'/app/two');

        $this->assertNotReportedUnoptimized($this->analyzeInProduction($tempDir));
    }

    /**
     * @dataProvider symlinkedExclusionProvider
     *
     * @param  array<string, list<string>>  $rules
     */
    #[DataProvider('symlinkedExclusionProvider')]
    public function test_an_exclusion_matches_a_symlink_target_only_when_it_concerns_the_scanned_directory(array $rules, string $target, bool $excluded): void
    {
        foreach (['plain', 'optimized'] as $mode) {
            $tempDir = $this->createTempDirectory([
                'composer.json' => $this->composerJson(['autoload' => ['psr-4' => ['App\\' => 'app/'], ...$rules]]),
                ...$this->composerOutput($excluded ? 'plain' : $mode, projectClasses: ['App\\Sub\\User']),
                $target => self::classSource('App\\Sub\\User'),
            ]);
            unlink($tempDir.'/app/Sub/User.php');
            symlink($tempDir.'/'.$target, $tempDir.'/app/Sub/User.php');
            symlink($tempDir.'/nowhere.php', $tempDir.'/app/Dangling.php');

            $result = $this->analyzeInProduction($tempDir);

            $excluded || $mode === 'optimized' ? $this->assertNotReportedUnoptimized($result) : $this->assertNotOptimized($result);
        }
    }

    /**
     * @return array<string, array{array<string, list<string>>, string, bool}>
     */
    public static function symlinkedExclusionProvider(): array
    {
        return [
            'target in an unrelated directory' => [['exclude-from-classmap' => ['generated/']], 'generated/User.php', false],
            'target in an unrelated directory a classmap rule scans' => [['exclude-from-classmap' => ['generated/'], 'classmap' => ['generated/']], 'generated/User.php', false],
            // Composer drops no exclusion for a glob, so only the PSR-4 scan adds the class.
            'link in a directory a classmap glob scans' => [['exclude-from-classmap' => ['generated/'], 'classmap' => ['app/S*']], 'generated/User.php', false],
            'link in a directory a classmap rule scans' => [['exclude-from-classmap' => ['generated/'], 'classmap' => ['app/Sub']], 'generated/User.php', true],
            'target below the scanned directory' => [['exclude-from-classmap' => ['app/Generated/']], 'app/Generated/Account.php', true],
            'glob from the project root' => [['exclude-from-classmap' => ['**/Generated']], 'lib/Generated/User.php', true],
        ];
    }

    public function test_an_unreadable_directory_or_file_does_not_stop_the_scan(): void
    {
        if (! function_exists('posix_geteuid') || posix_geteuid() === 0) {
            $this->markTestSkipped('Permissions do not restrict this user.');
        }

        $tempDir = $this->createTempDirectory([
            'composer.json' => $this->composerJson(),
            'app/Aaa/Locked.php' => self::classSource('App\\Aaa\\Locked'),
            'app/Abc.php' => self::classSource('App\\Abc'),
            ...$this->composerOutput('plain', projectClasses: ['App\\Zed\\Open']),
        ]);
        chmod($tempDir.'/app/Aaa', 0000);
        chmod($tempDir.'/app/Abc.php', 0000);

        try {
            $result = $this->analyzeInProduction($tempDir);
        } finally {
            chmod($tempDir.'/app/Aaa', 0755);
            chmod($tempDir.'/app/Abc.php', 0644);
        }

        $this->assertNotOptimized($result);
    }

    public function test_fallback_from_autoload_psr4_applies_the_declared_exclusions(): void
    {
        $this->assertNotReportedUnoptimized($this->analyzeProject([
            'composer.json' => $this->composerJson(['autoload' => ['exclude-from-classmap' => ['app/']]], psr4: []),
            'app/Models/User.php' => self::classSource('App\\Models\\User'),
            ...$this->composerOutput('optimized', projectClasses: []),
        ]));
    }

    /**
     * @dataProvider nulByteProvider
     *
     * @param  array<string, mixed>  $rules
     */
    #[DataProvider('nulByteProvider')]
    public function test_paths_holding_a_nul_byte_are_skipped(array $rules): void
    {
        $this->assertNotOptimized($this->analyzeProject([
            'composer.json' => $this->composerJson(['autoload' => array_replace_recursive(['psr-4' => ['App\\' => 'app/']], $rules)]),
            ...$this->composerOutput('plain'),
        ]));
    }

    /**
     * @return array<string, array{array<string, mixed>}>
     */
    public static function nulByteProvider(): array
    {
        return [
            'PSR-4 directory' => [['psr-4' => ['Broken\\' => "lib\0"]]],
            'classmap path' => [['classmap' => ["lib\0"]]],
            'classmap glob' => [['classmap' => ["lib*\0"]]],
            'exclusion' => [['exclude-from-classmap' => ["../app\0"]]],
        ];
    }

    public function test_a_nul_byte_in_a_classmap_file_path_is_skipped(): void
    {
        $this->assertNotOptimized($this->analyzeProject([
            'composer.json' => $this->composerJson(),
            ...$this->composerOutput('plain'),
            'vendor/composer/autoload_classmap.php' => '<?php return ["App\\\\Models\\\\Gone" => "app/Models/Gone.php\\0"];',
        ]));
    }

    public function test_a_nul_byte_in_the_vendor_directory_reads_as_a_missing_one(): void
    {
        $tempDir = $this->createTempDirectory([
            'composer.json' => $this->composerJson(['config' => ['vendor-dir' => "lib\0/vendor"]]),
            ...$this->composerOutput('plain'),
        ]);

        $this->assertSkipped($this->analyzeInProduction($tempDir));
        $this->usingServerValues(
            ['COMPOSER_VENDOR_DIR' => "deps\0/vendor"],
            fn () => $this->assertSkipped($this->analyzeInProduction($tempDir)),
        );
    }

    /**
     * @dataProvider unusualPrefixProvider
     */
    #[DataProvider('unusualPrefixProvider')]
    public function test_reads_unusually_spelled_rules(string $prefix, string $directory): void
    {
        $tempDir = $this->createTempDirectory($this->composerOutput('plain'));
        file_put_contents($tempDir.'/composer.json', $this->composerJson(psr4: [
            $prefix => str_replace('{base}', ltrim((string) realpath($tempDir), '/'), $directory),
        ]));

        $this->assertNotOptimized($this->analyzeInProduction($tempDir));
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function unusualPrefixProvider(): array
    {
        return [
            'leading backslash' => ['\\App\\', 'app/'],
            'more parent directories than the path has' => ['App\\', str_repeat('../', 40).'{base}/app'],
        ];
    }

    /**
     * @dataProvider devRuleProvider
     *
     * @param  array<string, mixed>  $autoload
     * @param  array<string, mixed>  $autoloadDev
     * @param  bool  $dev  the mode installed.json records
     * @param  bool  $distinct  whether an optimized dump adds a class in that mode
     */
    #[DataProvider('devRuleProvider')]
    public function test_autoload_dev_rules_count_when_dev_dependencies_are_installed(array $autoload, array $autoloadDev, bool $dev, bool $distinct): void
    {
        $result = $this->analyzeProject([
            'composer.json' => $this->composerJson(['autoload' => $autoload, 'autoload-dev' => $autoloadDev]),
            'tests/TestCase.php' => self::classSource('Tests\\TestCase'),
            ...$this->composerOutput('plain', psr4: ['App\\' => 'app', ...($dev && isset($autoloadDev['psr-4']) ? ['Tests\\' => 'tests'] : [])]),
            'vendor/composer/installed.json' => (string) json_encode(['packages' => [], 'dev' => $dev]),
        ]);

        $distinct ? $this->assertNotOptimized($result) : $this->assertNotReportedUnoptimized($result);
    }

    /**
     * @return array<string, array{array<string, mixed>, array<string, mixed>, bool, bool}>
     */
    public static function devRuleProvider(): array
    {
        $app = ['psr-4' => ['App\\' => 'app/']];
        $models = [...$app, 'exclude-from-classmap' => ['app/Models']];
        $tests = ['psr-4' => ['Tests\\' => 'tests/']];

        return [
            'exclusion, dev' => [$app, ['exclude-from-classmap' => ['app/']], true, false],
            'exclusion, no dev' => [$app, ['exclude-from-classmap' => ['app/']], false, true],
            'exclusions in both sections, dev' => [$models, ['exclude-from-classmap' => ['app/Providers']], true, false],
            'exclusions in both sections, no dev' => [$models, ['exclude-from-classmap' => ['app/Providers']], false, true],
            'classmap, dev' => [$app, ['classmap' => ['app/']], true, false],
            'classmap, no dev' => [$app, ['classmap' => ['app/']], false, true],
            'classes of the same prefix, dev' => [[...$app, 'exclude-from-classmap' => ['app/']], ['psr-4' => ['App\\' => 'tests/', 'Tests\\' => 'tests/']], true, true],
            'test classes, dev' => [[...$app, 'exclude-from-classmap' => ['app/']], $tests, true, true],
            'test classes, no dev' => [[...$app, 'exclude-from-classmap' => ['app/']], $tests, false, false],
        ];
    }

    /**
     * @dataProvider dumpModeProvider
     *
     * @param  bool  $installed  the mode installed.json records
     * @param  bool|null  $dumped  whether the dump merged autoload-dev; null when its files cannot say
     */
    #[DataProvider('dumpModeProvider')]
    public function test_the_dump_decides_whether_autoload_dev_was_merged(string $standard, bool $installed, ?bool $dumped, bool $distinct): void
    {
        // `dump-autoload --no-dev` after a dev install leaves "dev": true in installed.json, and
        // `dump-autoload --dev` after a --no-dev install leaves "dev": false.
        $generated = $standard === 'psr-4' ? 'autoload_psr4.php' : 'autoload_namespaces.php';
        $rules = "'App\\\\' => array(dirname(__DIR__, 2).'/app')";
        $rules .= $dumped === true ? ", 'Tests\\\\' => array(dirname(__DIR__, 2).'/tests')" : '';

        $result = $this->analyzeProject([
            'composer.json' => $this->composerJson([
                'autoload' => [$standard => ['App\\' => 'app/'], 'exclude-from-classmap' => ['app/']],
                'autoload-dev' => [$standard => ['App\\' => './app', 'Tests\\' => 'tests/']],
            ]),
            'tests/TestCase.php' => self::classSource('Tests\\TestCase'),
            'tests/Tests/TestCase.php' => self::classSource('Tests\\TestCase'),
            ...$this->composerOutput('plain', psr4: [], projectClasses: []),
            'vendor/composer/'.$generated => $dumped === null ? '<?php return 1;' : "<?php return array({$rules});",
            'vendor/composer/installed.json' => (string) json_encode(['packages' => [], 'dev' => $installed]),
        ]);

        $distinct ? $this->assertNotOptimized($result) : $this->assertNotReportedUnoptimized($result);
    }

    /**
     * @return array<string, array{string, bool, bool|null, bool}>
     */
    public static function dumpModeProvider(): array
    {
        return [
            'dev install, no-dev dump' => ['psr-4', true, false, false],
            'no-dev install, dev dump' => ['psr-4', false, true, true],
            'dev install, no-dev dump, PSR-0' => ['psr-0', true, false, false],
            'no-dev install, dev dump, PSR-0' => ['psr-0', false, true, true],
            'dev install, unreadable dump' => ['psr-4', true, null, true],
            'no-dev install, unreadable dump' => ['psr-4', false, null, false],
            'dev install, unreadable dump, PSR-0' => ['psr-0', true, null, true],
        ];
    }

    /**
     * @dataProvider similarRuleProvider
     *
     * @param  array<string, mixed>  $autoload
     * @param  array<string, mixed>  $autoloadDev
     * @param  array<string, string>  $psr4
     * @param  array<string, string>  $psr0
     */
    #[DataProvider('similarRuleProvider')]
    public function test_a_dev_rule_is_told_from_a_similar_root_rule(array $autoload, array $autoloadDev, array $psr4, array $psr0): void
    {
        // Dumped with --no-dev after a dev install.
        $this->assertNotReportedUnoptimized($this->analyzeProject([
            'composer.json' => $this->composerJson(['autoload' => $autoload, 'autoload-dev' => $autoloadDev]),
            'tests/Fake.php' => self::classSource('App\\Fake'),
            ...$this->composerOutput('plain', psr4: $psr4, psr0: $psr0, projectClasses: []),
            ...($psr0 === [] ? [] : ['vendor/composer/autoload_namespaces.php' => "<?php return array('App\\\\' => array(dirname(__DIR__, 2).'/tests'));"]),
            'vendor/composer/installed.json' => '{"packages": [], "dev": true}',
        ]));
    }

    /**
     * @return array<string, array{array<string, mixed>, array<string, mixed>, array<string, string>, array<string, string>}>
     */
    public static function similarRuleProvider(): array
    {
        return [
            'another directory' => [['psr-4' => ['App\\' => 'app/']], ['psr-4' => ['App\\' => 'tests/']], ['App\\' => 'app'], []],
            'another standard' => [['psr-0' => ['App\\' => 'tests/']], ['psr-4' => ['App\\' => 'tests/']], [], ['App\\' => 'tests']],
        ];
    }

    public function test_dependency_rules_do_not_stand_in_for_missing_root_prefixes_through_a_symlink(): void
    {
        $tempDir = $this->createTempDirectory([
            'releases/5/composer.json' => $this->composerJson(psr4: []),
            'releases/5/vendor/acme/pkg/src/Widget.php' => self::classSource('Acme\\Widget'),
            ...$this->prefixPaths('releases/5/', $this->composerOutput('plain', psr4: [], projectClasses: [], vendorPsr4: ['Acme\\' => ['acme/pkg/src']])),
        ]);
        symlink($tempDir.'/releases/5', $tempDir.'/current');

        $this->assertNotReportedUnoptimized($this->analyzeInProduction($tempDir.'/current'));
    }

    public function test_reads_a_root_rule_that_points_into_the_vendor_directory(): void
    {
        $composerJson = $this->composerJson(psr4: ['Extra\\' => 'vendor/extra/src']);
        $output = fn (string $mode): array => $this->composerOutput(
            $mode === 'plain' ? 'plain' : 'optimized',
            psr4: ['Extra\\' => 'vendor/extra/src'],
            projectClasses: ['Extra\\Widget'],
        );

        $this->assertNotOptimized($this->analyzeProject(['composer.json' => $composerJson, ...$output('plain')]));
        $this->assertNotReportedUnoptimized($this->analyzeProject(['composer.json' => $composerJson, ...$output('optimized')]));
    }

    public function test_a_dependency_classmap_below_a_root_rule_proves_neither_dump_mode(): void
    {
        $files = [
            'composer.json' => $this->composerJson(psr4: ['Extra\\' => 'vendor/acme/legacy/src/Extra']),
            'vendor/acme/legacy/src/Extra/Widget.php' => self::classSource('Extra\\Widget'),
            ...$this->composerOutput('plain', psr4: [], projectClasses: [], classmapClasses: ['Extra\\Widget']),
        ];

        $this->assertNotReportedUnoptimized($this->analyzeProject($files));
        $this->assertNotOptimized($this->analyzeProject([
            ...$files,
            'vendor/acme/legacy/src/Extra/Unmapped.php' => self::classSource('Extra\\Unmapped'),
        ]));
    }

    public function test_a_dev_classmap_rule_does_not_make_a_plain_dump_look_optimized(): void
    {
        $composerJson = $this->composerJson([
            'autoload' => ['psr-4' => ['App\\' => 'app/', 'Database\\Seeders\\' => 'database/seeders/']],
            'autoload-dev' => ['classmap' => ['database/']],
        ]);
        $rootClassmap = ['Database\\Seeders\\DatabaseSeeder' => 'database/seeders/DatabaseSeeder.php'];
        $installed = ['vendor/composer/installed.json' => '{"packages":[],"dev":true}'];

        $this->assertNotOptimized($this->analyzeProject([
            'composer.json' => $composerJson,
            ...$this->composerOutput('plain', rootClassmap: $rootClassmap),
            ...$installed,
        ]));
        $this->assertNotReportedUnoptimized($this->analyzeProject([
            'composer.json' => $composerJson,
            ...$this->composerOutput('optimized', rootClassmap: $rootClassmap),
            ...$installed,
        ]));
    }

    public function test_a_parent_vendor_directory_is_the_same_through_a_release_symlink(): void
    {
        foreach (['plain', 'optimized'] as $mode) {
            $tempDir = $this->createTempDirectory([
                'releases/5/composer.json' => $this->composerJson(['config' => ['vendor-dir' => '../VD']], psr4: []),
                'releases/VD/acme/pkg/src/Widget.php' => self::classSource('Acme\\Widget'),
                ...$this->prefixPaths('releases/', $this->composerOutput($mode, psr4: [], projectClasses: [], vendorPsr4: ['Acme\\' => ['acme/pkg/src']], vendorDir: 'VD')),
            ]);
            symlink($tempDir.'/releases/5', $tempDir.'/current');

            $this->assertNotReportedUnoptimized($this->analyzeInProduction($tempDir.'/releases/5'));
            $this->assertNotReportedUnoptimized($this->analyzeInProduction($tempDir.'/current'));
        }
    }

    public function test_malformed_autoload_rules_are_skipped(): void
    {
        $this->assertNotOptimized($this->analyzeProject([
            'composer.json' => $this->composerJson(['autoload' => [
                'psr-4' => ['App\\' => [null, 'app/'], 'Broken\\' => 5, 0 => 'lib/'],
                'psr-0' => 'src/',
                'classmap' => 'app/',
            ]]),
            ...$this->composerOutput('plain'),
        ]));
    }

    public function test_reads_the_vendor_directory_config_names(): void
    {
        $composerJson = $this->composerJson(['config' => ['vendor-dir' => 'lib/vendor']]);

        $this->assertNotOptimized($this->analyzeProject([
            'composer.json' => $composerJson,
            ...$this->composerOutput('plain', vendorDir: 'lib/vendor'),
        ]));
        $this->assertNotReportedUnoptimized($this->analyzeProject([
            'composer.json' => $composerJson,
            ...$this->composerOutput('optimized', vendorDir: 'lib/vendor'),
        ]));
        $this->assertPassed($this->analyzeProject([
            'composer.json' => $composerJson,
            ...$this->composerOutput('authoritative', vendorDir: 'lib/vendor'),
        ]));
    }

    public function test_ignores_a_stale_vendor_directory_beside_the_configured_one(): void
    {
        $composerJson = $this->composerJson(['config' => ['vendor-dir' => 'lib/vendor']]);

        $this->assertNotReportedUnoptimized($this->analyzeProject([
            'composer.json' => $composerJson,
            ...$this->composerOutput('plain'),
            ...$this->composerOutput('optimized', vendorDir: 'lib/vendor'),
        ]));
        $this->assertNotOptimized($this->analyzeProject([
            'composer.json' => $composerJson,
            ...$this->composerOutput('authoritative'),
            ...$this->composerOutput('plain', vendorDir: 'lib/vendor'),
        ]));
        $this->assertSkipped($this->analyzeProject([
            'composer.json' => $composerJson,
            ...$this->composerOutput('plain'),
        ]));
    }

    /**
     * @dataProvider vendorDirEnvironmentProvider
     */
    #[DataProvider('vendorDirEnvironmentProvider')]
    public function test_composer_vendor_dir_environment_variable_wins_over_config(string $value): void
    {
        $tempDir = $this->createTempDirectory([
            'composer.json' => $this->composerJson(['config' => ['vendor-dir' => 'lib/vendor']]),
            ...$this->composerOutput('plain', vendorDir: 'lib/vendor'),
            ...$this->composerOutput('optimized', vendorDir: 'deps'),
        ]);

        $this->usingServerValues(
            ['COMPOSER_VENDOR_DIR' => str_replace('{base}', $tempDir, $value), 'HOME' => $tempDir],
            fn () => $this->assertNotReportedUnoptimized($this->analyzeInProduction($tempDir)),
        );
    }

    /**
     * @return array<string, array{string}>
     */
    public static function vendorDirEnvironmentProvider(): array
    {
        return [
            'relative' => ['deps/'],
            'absolute' => ['{base}/deps'],
            'home directory' => ['~/deps'],
            'variable' => ['$HOME/deps'],
            'Windows-style variable' => ['%HOME%/deps'],
        ];
    }

    public function test_an_empty_composer_vendor_dir_leaves_the_configured_directory(): void
    {
        $tempDir = $this->createTempDirectory([
            'composer.json' => $this->composerJson(['config' => ['vendor-dir' => 'lib/vendor']]),
            ...$this->composerOutput('plain', vendorDir: 'lib/vendor'),
        ]);

        $this->usingServerValues(
            ['COMPOSER_VENDOR_DIR' => ''],
            fn () => $this->assertNotOptimized($this->analyzeInProduction($tempDir)),
        );
    }

    /**
     * @dataProvider unusableClassmapProvider
     */
    #[DataProvider('unusableClassmapProvider')]
    public function test_an_unusable_classmap_file_reads_as_not_optimized_without_output(string $contents): void
    {
        $tempDir = $this->createTempDirectory([
            'composer.json' => $this->composerJson(),
            ...$this->composerOutput('plain'),
            'vendor/composer/autoload_classmap.php' => $contents,
        ]);

        $level = ob_get_level();
        ob_start();

        try {
            $result = $this->analyzeInProduction($tempDir);
            $levelAfter = ob_get_level();
        } finally {
            $output = '';
            while (ob_get_level() > $level) {
                $output = ob_get_clean().$output;
            }
        }

        $this->assertSame('', $output);
        $this->assertSame($level + 1, $levelAfter);
        $this->assertNotOptimized($result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function unusableClassmapProvider(): array
    {
        return [
            'missing class' => ['<?php return array(\\Acme\\Missing::X => 1);'],
            'thrown exception' => ["<?php throw new RuntimeException('broken');"],
            'not PHP' => ["garbled\n"],
            'output before a throw' => ['garbled <?php return array(\\Acme\\Missing::X => 1);'],
            'open buffer' => ["garbled <?php ob_start(); echo 'more';"],
        ];
    }

    /**
     * @param  array<string, string>  $files
     */
    private function analyzeProject(array $files): ResultInterface
    {
        return $this->analyzeInProduction($this->createTempDirectory($files));
    }

    private function analyzeInProduction(string $basePath): ResultInterface
    {
        config(['app.env' => 'production']);

        $analyzer = new AutoloaderOptimizationAnalyzer;
        $analyzer->setBasePath($basePath);

        return $analyzer->analyze();
    }

    private function assertNotOptimized(ResultInterface $result): void
    {
        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('Composer autoloader is not optimized', $result);
        $this->assertSame(Severity::High, $result->getIssues()[0]->severity);
    }

    private function assertNotReportedUnoptimized(ResultInterface $result): void
    {
        $this->assertWarning($result);
        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('could use authoritative classmap', $result);
        $this->assertSame(Severity::Low, $result->getIssues()[0]->severity);
    }

    /**
     * @param  array<string, string>  $files
     * @return array<string, string>
     */
    private function prefixPaths(string $prefix, array $files): array
    {
        return array_combine(array_map(static fn (string $path): string => $prefix.$path, array_keys($files)), $files);
    }

    /**
     * Run a callback with $_SERVER entries set, and put the old ones back.
     *
     * @param  array<string, string>  $variables
     * @param  callable(): void  $callback
     */
    private function usingServerValues(array $variables, callable $callback): void
    {
        $server = $_SERVER;
        $_SERVER = array_merge($_SERVER, $variables);

        try {
            $callback();
        } finally {
            $_SERVER = $server;
        }
    }

    private const COMPOSER_HASH = '0d15ea5e0d15ea5e0d15ea5e0d15ea5e';

    private const LARAVEL_VENDOR_PSR4 = [
        'Nette\\' => ['nette/schema/src', 'nette/utils/src'],
        'Illuminate\\' => ['laravel/framework/src/Illuminate'],
    ];

    /**
     * A root composer.json whose `autoload` section declares the given PSR-4 prefixes.
     *
     * @param  array<string, mixed>  $extra  top-level keys merged over the manifest
     * @param  array<string, string|list<string>>  $psr4  namespace prefix => directories; [] omits `autoload`
     */
    private function composerJson(array $extra = [], array $psr4 = ['App\\' => 'app/']): string
    {
        $manifest = ['name' => 'acme/shop', 'require' => ['php' => '^8.2']];

        if ($psr4 !== []) {
            $manifest['autoload'] = ['psr-4' => $psr4];
        }

        return (string) json_encode(array_merge($manifest, $extra), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
    }

    /**
     * The vendor/ files `composer dump-autoload` writes, shaped like Composer 2.9 output.
     *
     * The modes differ the way Composer's do: 'optimized' (-o) and 'authoritative'
     * (--classmap-authoritative) add the PSR-4/PSR-0 classes to the classmap, and only
     * 'authoritative' calls setClassMapAuthoritative(true). Classes from `classmap` rules
     * are in the classmap in every mode. The project classes' own source files come with it.
     *
     * @param  'plain'|'optimized'|'authoritative'  $mode
     * @param  array<string, string>  $psr4  namespace prefix => directory, as autoload_psr4.php lists it
     * @param  list<string>  $projectClasses  classes under the PSR-4/PSR-0 prefixes
     * @param  list<string>  $classmapClasses  classes from a dependency's `classmap` autoload rules
     * @param  array<string, list<string>>  $vendorPsr4  dependency prefix => directories under vendor/
     * @param  array<string, string>  $psr0  PSR-0 prefix => directory of the root package
     * @param  array<string, string>  $rootClassmap  class => project file, from a root `classmap` rule
     * @param  string  $vendorDir  the vendor directory, relative to the project
     * @return array<string, string>
     */
    private function composerOutput(
        string $mode,
        array $psr4 = ['App\\' => 'app'],
        array $projectClasses = ['App\\Models\\User', 'App\\Providers\\AppServiceProvider'],
        array $classmapClasses = [],
        array $vendorPsr4 = [],
        array $psr0 = [],
        array $rootClassmap = [],
        string $vendorDir = 'vendor',
    ): array {
        $hash = self::COMPOSER_HASH;
        $sources = [];

        // class => [vendor-relative?, path]
        $classes = ['Composer\\InstalledVersions' => [true, '/composer/InstalledVersions.php']];

        foreach ($classmapClasses as $class) {
            $classes[$class] = [true, '/acme/legacy/src/'.str_replace('\\', '/', $class).'.php'];
        }

        foreach ($rootClassmap as $class => $file) {
            $classes[$class] = [false, '/'.$file];
            $sources[$file] = self::classSource($class);
        }

        foreach ($projectClasses as $class) {
            $file = self::classFile($class, $psr4, $psr0);
            $sources[$file] = self::classSource($class);

            if ($mode !== 'plain') {
                $classes[$class] = [false, '/'.$file];
            }
        }

        ksort($classes);

        $classmapEntries = '';
        $staticClassmapEntries = '';
        foreach ($classes as $class => [$inVendor, $path]) {
            $key = var_export($class, true);
            $classmapEntries .= "    {$key} => ".($inVendor ? '$vendorDir' : '$baseDir')." . '{$path}',\n";
            $staticClassmapEntries .= "        {$key} => __DIR__ . '".($inVendor ? '/..' : '/../..')."' . '{$path}',\n";
        }

        $psr4Entries = '';
        $prefixLengths = [];
        $prefixDirs = '';
        foreach ($psr4 as $prefix => $directory) {
            $key = var_export($prefix, true);
            $psr4Entries .= "    {$key} => array(\$baseDir . '/{$directory}'),\n";
            $prefixLengths[$prefix[0]][] = "            {$key} => ".strlen($prefix).",\n";
            $prefixDirs .= "        {$key} =>\n        array (\n            0 => __DIR__ . '/../..' . '/{$directory}',\n        ),\n";
        }

        foreach ($vendorPsr4 as $prefix => $directories) {
            $key = var_export($prefix, true);
            $psr4Entries .= "    {$key} => array(".implode(', ', array_map(static fn (string $directory): string => "\$vendorDir . '/{$directory}'", $directories))."),\n";
            $prefixLengths[$prefix[0]][] = "            {$key} => ".strlen($prefix).",\n";
            $staticDirs = '';
            foreach ($directories as $index => $directory) {
                $staticDirs .= "            {$index} => __DIR__ . '/..' . '/{$directory}',\n";
            }
            $prefixDirs .= "        {$key} =>\n        array (\n{$staticDirs}        ),\n";
        }

        $prefixLengthEntries = '';
        foreach ($prefixLengths as $letter => $entries) {
            $prefixLengthEntries .= "        '{$letter}' =>\n        array (\n".implode('', $entries)."        ),\n";
        }

        $header = static fn (string $file): string => "<?php\n\n// {$file} @generated by Composer\n\n\$vendorDir = dirname(__DIR__);\n\$baseDir = dirname(\$vendorDir, ".(substr_count($vendorDir, '/') + 1).");\n\n";
        $authoritative = $mode === 'authoritative' ? "        \$loader->setClassMapAuthoritative(true);\n" : '';

        return [
            ...$sources,
            $vendorDir.'/autoload.php' => "<?php\n\n// autoload.php @generated by Composer\n\nrequire_once __DIR__ . '/composer/autoload_real.php';\n\nreturn ComposerAutoloaderInit{$hash}::getLoader();\n",
            $vendorDir.'/composer/autoload_classmap.php' => $header('autoload_classmap.php')."return array(\n{$classmapEntries});\n",
            $vendorDir.'/composer/autoload_psr4.php' => $header('autoload_psr4.php')."return array(\n{$psr4Entries});\n",
            $vendorDir.'/composer/autoload_namespaces.php' => $header('autoload_namespaces.php')."return array(\n);\n",
            $vendorDir.'/composer/autoload_static.php' => <<<PHP
<?php

// autoload_static.php @generated by Composer

namespace Composer\Autoload;

class ComposerStaticInit{$hash}
{
    public static \$prefixLengthsPsr4 = array (
{$prefixLengthEntries}    );

    public static \$prefixDirsPsr4 = array (
{$prefixDirs}    );

    public static \$classMap = array (
{$staticClassmapEntries}    );

    public static function getInitializer(ClassLoader \$loader)
    {
        return \Closure::bind(function () use (\$loader) {
            \$loader->prefixLengthsPsr4 = ComposerStaticInit{$hash}::\$prefixLengthsPsr4;
            \$loader->prefixDirsPsr4 = ComposerStaticInit{$hash}::\$prefixDirsPsr4;
            \$loader->classMap = ComposerStaticInit{$hash}::\$classMap;

        }, null, ClassLoader::class);
    }
}

PHP,
            $vendorDir.'/composer/autoload_real.php' => <<<PHP
<?php

// autoload_real.php @generated by Composer

class ComposerAutoloaderInit{$hash}
{
    private static \$loader;

    public static function getLoader()
    {
        if (null !== self::\$loader) {
            return self::\$loader;
        }

        self::\$loader = \$loader = new \Composer\Autoload\ClassLoader(\dirname(__DIR__));

        require __DIR__ . '/autoload_static.php';
        call_user_func(\Composer\Autoload\ComposerStaticInit{$hash}::getInitializer(\$loader));

{$authoritative}        \$loader->register(true);

        return \$loader;
    }
}

PHP,
        ];
    }

    /**
     * The file a PSR-4 or PSR-0 rule maps a class to.
     *
     * @param  array<string, string>  $psr4
     * @param  array<string, string>  $psr0
     */
    private static function classFile(string $class, array $psr4, array $psr0): string
    {
        foreach ($psr4 as $prefix => $directory) {
            if (str_starts_with($class, $prefix)) {
                return $directory.'/'.str_replace('\\', '/', substr($class, strlen($prefix))).'.php';
            }
        }

        foreach ($psr0 as $prefix => $directory) {
            if (str_starts_with($class, $prefix)) {
                return $directory.'/'.str_replace(['\\', '_'], '/', $class).'.php';
            }
        }

        throw new \LogicException("No rule maps {$class}.");
    }

    private static function classSource(string $class): string
    {
        $position = strrpos($class, '\\');
        $namespace = $position === false ? '' : 'namespace '.substr($class, 0, $position).";\n\n";

        return "<?php\n\n{$namespace}class ".($position === false ? $class : substr($class, $position + 1))."\n{\n}\n";
    }
}
