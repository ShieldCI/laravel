<?php

declare(strict_types=1);

namespace ShieldCI\Tests\Unit\Analyzers\Security;

use PHPUnit\Framework\Attributes\DataProvider;
use ShieldCI\Analyzers\Security\DebugModeAnalyzer;
use ShieldCI\AnalyzersCore\Contracts\AnalyzerInterface;
use ShieldCI\AnalyzersCore\Contracts\ResultInterface;
use ShieldCI\AnalyzersCore\Enums\Severity;
use ShieldCI\Tests\AnalyzerTestCase;

class DebugModeAnalyzerTest extends AnalyzerTestCase
{
    protected function createAnalyzer(): AnalyzerInterface
    {
        return new DebugModeAnalyzer($this->parser);
    }

    // =================================================================
    // .env File Tests
    // =================================================================

    public function test_passes_when_app_env_is_local(): void
    {
        $envContent = <<<'ENV'
APP_DEBUG=true
APP_ENV=local
ENV;

        $tempDir = $this->createTempDirectory(['.env' => $envContent]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_app_debug_true_in_production_env(): void
    {
        $envContent = <<<'ENV'
APP_DEBUG=true
APP_ENV=production
ENV;

        $tempDir = $this->createTempDirectory(['.env' => $envContent]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('APP_DEBUG', $result);
        $issues = $result->getIssues();
        $this->assertEquals(Severity::Critical, $issues[0]->severity);
    }

    public function test_detects_app_debug_true_in_staging_env(): void
    {
        $envContent = <<<'ENV'
APP_DEBUG=true
APP_ENV=staging
ENV;

        $tempDir = $this->createTempDirectory(['.env' => $envContent]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('APP_DEBUG', $result);
        $issues = $result->getIssues();
        $this->assertEquals(Severity::Critical, $issues[0]->severity);
    }

    public function test_ignores_commented_app_debug(): void
    {
        $envContent = <<<'ENV'
# APP_DEBUG=true
APP_DEBUG=false
ENV;

        $tempDir = $this->createTempDirectory(['.env' => $envContent]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_app_debug_with_spaces(): void
    {
        $envContent = <<<'ENV'
APP_DEBUG  =  true
ENV;

        $tempDir = $this->createTempDirectory(['.env' => $envContent]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('APP_DEBUG', $result);
    }

    public function test_passes_when_app_env_is_development(): void
    {
        $envContent = <<<'ENV'
APP_DEBUG=true
APP_ENV=development
ENV;

        $tempDir = $this->createTempDirectory(['.env' => $envContent]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_when_app_env_is_unrecognized_non_production(): void
    {
        // 'test', 'dev', 'qa', 'sandbox' etc. are not in ['production','staging']
        // so they should be treated as non-production and the check should be skipped.
        foreach (['test', 'dev', 'qa', 'sandbox'] as $env) {
            $envContent = "APP_DEBUG=true\nAPP_ENV={$env}";
            $tempDir = $this->createTempDirectory(['.env' => $envContent]);

            $analyzer = $this->createAnalyzer();
            $analyzer->setBasePath($tempDir);

            $result = $analyzer->analyze();

            $this->assertPassed($result);
        }
    }

    public function test_includes_metadata_for_env_issues(): void
    {
        $envContent = <<<'ENV'
APP_DEBUG=true
APP_ENV=production
ENV;

        $tempDir = $this->createTempDirectory(['.env' => $envContent]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $issues = $result->getIssues();
        $this->assertArrayHasKey('file', $issues[0]->metadata);
        $this->assertArrayHasKey('env_var', $issues[0]->metadata);
        $this->assertArrayHasKey('app_env', $issues[0]->metadata);
        $this->assertEquals('APP_DEBUG', $issues[0]->metadata['env_var']);
        $this->assertEquals('production', $issues[0]->metadata['app_env']);
    }

    public function test_handles_missing_env_files(): void
    {
        $tempDir = $this->createTempDirectory([]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertSkipped($result);
    }

    public function test_passes_with_debug_disabled(): void
    {
        $envContent = <<<'ENV'
APP_DEBUG=false
APP_ENV=production
ENV;

        $tempDir = $this->createTempDirectory(['.env' => $envContent]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_severity_critical_for_production_env(): void
    {
        $envContent = <<<'ENV'
APP_DEBUG=true
APP_ENV=production
ENV;

        $tempDir = $this->createTempDirectory(['.env' => $envContent]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $issues = $result->getIssues();
        $this->assertEquals(Severity::Critical, $issues[0]->severity);
    }

    public function test_passes_when_app_env_is_testing(): void
    {
        $envContent = <<<'ENV'
APP_DEBUG=true
APP_ENV=testing
ENV;

        $tempDir = $this->createTempDirectory(['.env' => $envContent]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_app_debug_without_app_env(): void
    {
        $envContent = 'APP_DEBUG=true';

        $tempDir = $this->createTempDirectory(['.env' => $envContent]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('APP_DEBUG', $result);
    }

    // =================================================================
    // Config File Tests
    // =================================================================

    public function test_detects_hardcoded_debug_true_in_app_config(): void
    {
        $appConfig = <<<'PHP'
<?php
return [
    'debug' => true,
];
PHP;

        $tempDir = $this->createTempDirectory([
            'config/app.php' => $appConfig,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('hardcoded', $result);
        $issues = $result->getIssues();
        $this->assertEquals(Severity::Critical, $issues[0]->severity);
    }

    public function test_ignores_env_based_debug_config(): void
    {
        $appConfig = <<<'PHP'
<?php
return [
    'debug' => env('APP_DEBUG', false),
];
PHP;

        $tempDir = $this->createTempDirectory([
            'config/app.php' => $appConfig,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_handles_missing_config_files(): void
    {
        $tempDir = $this->createTempDirectory([]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertSkipped($result);
    }

    public function test_includes_metadata_for_config_issues(): void
    {
        $appConfig = <<<'PHP'
<?php
return [
    'debug' => true,
];
PHP;

        $tempDir = $this->createTempDirectory([
            'config/app.php' => $appConfig,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $issues = $result->getIssues();
        $this->assertArrayHasKey('file', $issues[0]->metadata);
        $this->assertArrayHasKey('config_key', $issues[0]->metadata);
        $this->assertEquals('debug', $issues[0]->metadata['config_key']);
    }

    public function test_ignores_env_debug_with_false_default_in_production(): void
    {
        $appConfig = <<<'PHP'
<?php
return [
    'debug' => env('APP_DEBUG', false),
    'env' => env('APP_ENV', 'production'),
];
PHP;

        $tempDir = $this->createTempDirectory([
            'config/app.php' => $appConfig,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_ignores_debug_hide_check_for_local_env(): void
    {
        $appConfig = <<<'PHP'
<?php
return [
    'debug' => env('APP_DEBUG', true),
    'env' => env('APP_ENV', 'local'),
];
PHP;

        $tempDir = $this->createTempDirectory([
            'config/app.php' => $appConfig,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_severity_critical_for_hardcoded_debug(): void
    {
        $appConfig = <<<'PHP'
<?php
return ['debug' => true];
PHP;

        $tempDir = $this->createTempDirectory([
            'config/app.php' => $appConfig,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $issues = $result->getIssues();
        $this->assertEquals(Severity::Critical, $issues[0]->severity);
    }

    /** @dataProvider commentedHardcodedDebugProvider */
    #[DataProvider('commentedHardcodedDebugProvider')]
    public function test_ignores_hardcoded_debug_true_in_comments(string $commented): void
    {
        $appConfig = "<?php\n\nreturn [\n{$commented}\n    'debug' => (bool) env('APP_DEBUG', false),\n];\n";

        $tempDir = $this->createTempDirectory([
            'config/app.php' => $appConfig,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $this->assertPassed($analyzer->analyze());
    }

    /**
     * @return array<string, array{string}>
     */
    public static function commentedHardcodedDebugProvider(): array
    {
        return [
            'double-slash comment' => ["    // 'debug' => true,"],
            'hash comment' => ["    # 'debug' => true,"],
            'docblock prose' => ["    /*\n     * Never ship 'debug' => true to a live server.\n     */"],
            'inline block comment' => ["    /* 'debug' => true, */"],
        ];
    }

    public function test_detects_hardcoded_debug_true_with_env_in_trailing_comment(): void
    {
        $appConfig = <<<'PHP'
<?php

return [
    'name' => 'Inventory',
    'debug' => true, // restore 'debug' => env('APP_DEBUG') before release
];
PHP;

        $tempDir = $this->createTempDirectory([
            'config/app.php' => $appConfig,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertSame('Debug mode hardcoded to true in config/app.php', $issues[0]->message);
        $this->assertEquals(Severity::Critical, $issues[0]->severity);
        $this->assertSame(5, $issues[0]->location?->line);
    }

    public function test_ignores_debug_key_nested_under_another_config_key(): void
    {
        $appConfig = <<<'PHP'
<?php

return [
    'debug' => (bool) env('APP_DEBUG', false),
    'reporting' => [
        'debug' => true,
    ],
];
PHP;

        $tempDir = $this->createTempDirectory([
            'config/app.php' => $appConfig,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $this->assertPassed($analyzer->analyze());
    }

    public function test_reports_hardcoded_debug_on_the_key_line(): void
    {
        $appConfig = <<<'PHP'
<?php

return [
    'name' => env('APP_NAME', 'Inventory'),

    'env' => env('APP_ENV', 'production'),

    'debug' => true,

    'url' => env('APP_URL', 'http://localhost'),
];
PHP;

        $tempDir = $this->createTempDirectory([
            'config/app.php' => $appConfig,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $issues = $analyzer->analyze()->getIssues();

        $this->assertCount(1, $issues);
        $this->assertSame('Debug mode hardcoded to true in config/app.php', $issues[0]->message);
        $this->assertSame(8, $issues[0]->location?->line);
    }

    // =================================================================
    // Debug Function Tests
    // =================================================================

    public function test_detects_dd_function(): void
    {
        $code = <<<'PHP'
<?php
namespace App\Http\Controllers;

class TestController
{
    public function index()
    {
        dd($data);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Controllers/TestController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('dd()', $result);
        $issues = $result->getIssues();
        $this->assertEquals(Severity::High, $issues[0]->severity);
    }

    public function test_detects_dump_function(): void
    {
        $code = <<<'PHP'
<?php
dump($variable);
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/Debug.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('dump()', $result);
    }

    public function test_detects_var_dump_function(): void
    {
        $code = <<<'PHP'
<?php
var_dump($data);
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Helpers/test.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('var_dump()', $result);
    }

    public function test_detects_print_r_function(): void
    {
        $code = <<<'PHP'
<?php
print_r($array);
PHP;

        $tempDir = $this->createTempDirectory([
            'app/helpers.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('print_r()', $result);
    }

    public function test_detects_var_export_function(): void
    {
        $code = <<<'PHP'
<?php
var_export($data);
PHP;

        $tempDir = $this->createTempDirectory([
            'app/debug.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('var_export()', $result);
        $issues = $result->getIssues();
        $this->assertEquals(Severity::Medium, $issues[0]->severity);
    }

    /** @dataProvider truthyReturnFlagCallsProvider */
    #[DataProvider('truthyReturnFlagCallsProvider')]
    public function test_ignores_returnable_debug_functions_with_truthy_return_flag(string $call): void
    {
        $tempDir = $this->createTempDirectory([
            'app/Reports/Formatter.php' => "<?php\n\$text = {$call};\n",
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function truthyReturnFlagCallsProvider(): array
    {
        return [
            'var_export true' => ['var_export($order, true)'],
            'print_r uppercase TRUE' => ['print_r($order, TRUE)'],
            'var_export fully qualified true' => ['var_export($order, \true)'],
            'print_r integer 1' => ['print_r($order, 1)'],
            'var_export named return' => ['var_export($order, return: true)'],
            'print_r named return first' => ['print_r(return: true, value: $order)'],
            'fully qualified function name' => ['\print_r($order, true)'],
            'print_r passed to a logger' => ['\Illuminate\Support\Facades\Log::info(print_r($order, true))'],
        ];
    }

    /** @dataProvider printingReturnableCallsProvider */
    #[DataProvider('printingReturnableCallsProvider')]
    public function test_flags_returnable_debug_functions_without_constant_truthy_return_flag(string $call, string $function): void
    {
        $tempDir = $this->createTempDirectory([
            'app/Reports/Formatter.php' => "<?php\n{$call};\n",
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining("Debug function {$function}()", $result);
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function printingReturnableCallsProvider(): array
    {
        return [
            'print_r false' => ['print_r($order, false)', 'print_r'],
            'var_export integer 0' => ['var_export($order, 0)', 'var_export'],
            'var_export variable flag' => ['var_export($order, $asString)', 'var_export'],
            'print_r unpacked arguments' => ['print_r(...$arguments)', 'print_r'],
            'print_r unpacked constant flag' => ['print_r($order, ...[false])', 'print_r'],
            'print_r first-class callable' => ['$printer = print_r(...)', 'print_r'],
            'var_export named return false' => ['var_export(return: false, value: $order)', 'var_export'],
            'var_export named value only' => ['var_export(value: $order)', 'var_export'],
            'print_r returned into echo' => ["echo '<pre>' . print_r(\$order, true) . '</pre>'", 'print_r'],
            'var_export returned into print' => ['print var_export($order, true)', 'var_export'],
            'print_r returned into short echo tag' => ['?><?= print_r($order, true) ?><?php ', 'print_r'],
            'print_r returned through a call into echo' => ['echo strtoupper(print_r($order, true))', 'print_r'],
        ];
    }

    public function test_flags_returned_debug_output_passed_to_exit_in_console_commands(): void
    {
        $code = <<<'PHP'
<?php
die(print_r($order, true));
exit(var_export($order, true));
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Console/Commands/ExportOrders.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertIssueCount(2, $result);
        $this->assertHasIssueContaining('Debug function print_r()', $result);
        $this->assertHasIssueContaining('Debug function var_export()', $result);
    }

    public function test_return_flag_exemption_does_not_apply_to_variadic_dump_functions(): void
    {
        $code = <<<'PHP'
<?php
var_dump($order, true);
dump($order, true);
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Reports/Formatter.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertIssueCount(2, $result);
        $this->assertHasIssueContaining('Debug function var_dump()', $result);
        $this->assertHasIssueContaining('Debug function dump()', $result);
        foreach ($result->getIssues() as $issue) {
            $this->assertEquals(Severity::High, $issue->severity);
        }
    }

    public function test_ignores_debug_backtrace_function(): void
    {
        $code = <<<'PHP'
<?php
$trace = debug_backtrace();
PHP;

        $tempDir = $this->createTempDirectory([
            'app/debug.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_debug_print_backtrace_function(): void
    {
        $code = <<<'PHP'
<?php
debug_print_backtrace();
PHP;

        $tempDir = $this->createTempDirectory([
            'app/debug.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('debug_print_backtrace()', $result);
    }

    public function test_detects_ray_function(): void
    {
        $code = <<<'PHP'
<?php
ray($data);
PHP;

        $tempDir = $this->createTempDirectory([
            'app/debug.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $issues = $result->getIssues();
        $this->assertEquals(Severity::High, $issues[0]->severity);
    }

    public function test_detects_error_reporting_e_all(): void
    {
        $code = <<<'PHP'
<?php

error_reporting(E_ALL);
PHP;

        $tempDir = $this->createTempDirectory([
            'app/bootstrap.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('Verbose error reporting', $result);
    }

    public function test_detects_ini_set_display_errors(): void
    {
        $code = <<<'PHP'
<?php
ini_set('display_errors', 1);
PHP;

        $tempDir = $this->createTempDirectory([
            'app/bootstrap.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('display_errors', $result);
    }

    public function test_ignores_debug_functions_in_test_files(): void
    {
        $code = <<<'PHP'
<?php
namespace Tests\Unit;

class ExampleTest
{
    public function testDebug()
    {
        dd($data);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'tests/Unit/ExampleTest.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['tests']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_ignores_debug_functions_in_seeders(): void
    {
        $code = <<<'PHP'
<?php
namespace Database\Seeders;

class DatabaseSeeder
{
    public function run()
    {
        dump('Seeding...');
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'database/seeders/DatabaseSeeder.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['database']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_ignores_debug_functions_in_factories(): void
    {
        $code = <<<'PHP'
<?php
namespace Database\Factories;

class UserFactory
{
    public function definition()
    {
        var_dump('Factory');
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'database/factories/UserFactory.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['database']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_includes_metadata_for_function_issues(): void
    {
        $code = <<<'PHP'
<?php
dd($data);
PHP;

        $tempDir = $this->createTempDirectory([
            'app/test.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $issues = $result->getIssues();
        $this->assertArrayHasKey('function', $issues[0]->metadata);
        $this->assertEquals('dd', $issues[0]->metadata['function']);
    }

    public function test_severity_high_for_critical_functions(): void
    {
        $code = <<<'PHP'
<?php
dd($data);
dump($other);
var_dump($more);
print_r($array);
PHP;

        $tempDir = $this->createTempDirectory([
            'app/test.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $issues = $result->getIssues();
        // All HIGH_SEVERITY_FUNCTIONS should be High
        foreach ($issues as $issue) {
            $this->assertEquals(Severity::High, $issue->severity);
        }
    }

    // =================================================================
    // Composer Package Tests
    // =================================================================

    public function test_detects_debugbar_in_require(): void
    {
        $composer = <<<'JSON'
{
    "require": {
        "php": "^8.1",
        "barryvdh/laravel-debugbar": "^3.8"
    }
}
JSON;

        $tempDir = $this->createTempDirectory([
            'composer.json' => $composer,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('Debugbar', $result);
    }

    public function test_detects_telescope_in_require(): void
    {
        $composer = <<<'JSON'
{
    "require": {
        "laravel/telescope": "^4.0"
    }
}
JSON;

        $tempDir = $this->createTempDirectory([
            'composer.json' => $composer,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('Telescope', $result);
    }

    public function test_detects_ray_in_require(): void
    {
        $composer = <<<'JSON'
{
    "require": {
        "spatie/laravel-ray": "^1.0"
    }
}
JSON;

        $tempDir = $this->createTempDirectory([
            'composer.json' => $composer,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('Ray', $result);
    }

    public function test_detects_dump_server_in_require(): void
    {
        $composer = <<<'JSON'
{
    "require": {
        "beyondcode/laravel-dump-server": "^1.0"
    }
}
JSON;

        $tempDir = $this->createTempDirectory([
            'composer.json' => $composer,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('Dump Server', $result);
    }

    public function test_passes_when_debug_packages_in_require_dev(): void
    {
        $composer = <<<'JSON'
{
    "require": {
        "php": "^8.1"
    },
    "require-dev": {
        "barryvdh/laravel-debugbar": "^3.8",
        "laravel/telescope": "^4.0"
    }
}
JSON;

        $tempDir = $this->createTempDirectory([
            'composer.json' => $composer,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_handles_missing_composer_json(): void
    {
        $tempDir = $this->createTempDirectory([
            '.env' => 'APP_DEBUG=false',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_includes_metadata_for_package_issues(): void
    {
        $composer = <<<'JSON'
{
    "require": {
        "barryvdh/laravel-debugbar": "^3.8"
    }
}
JSON;

        $tempDir = $this->createTempDirectory([
            'composer.json' => $composer,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $issues = $result->getIssues();
        $this->assertArrayHasKey('package', $issues[0]->metadata);
        $this->assertEquals('barryvdh/laravel-debugbar', $issues[0]->metadata['package']);
    }

    public function test_multiple_debug_packages_in_require(): void
    {
        $composer = <<<'JSON'
{
    "require": {
        "barryvdh/laravel-debugbar": "^3.8",
        "laravel/telescope": "^4.0",
        "spatie/laravel-ray": "^1.0"
    }
}
JSON;

        $tempDir = $this->createTempDirectory([
            'composer.json' => $composer,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $issues = $result->getIssues();
        $this->assertCount(3, $issues);
    }

    // =================================================================
    // shouldRun Tests
    // =================================================================

    public function test_should_run_with_env_file(): void
    {
        $tempDir = $this->createTempDirectory([
            '.env' => 'APP_DEBUG=false',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $this->assertTrue($analyzer->shouldRun());
    }

    public function test_should_run_with_config_directory(): void
    {
        $tempDir = $this->createTempDirectory([
            'config/app.php' => '<?php return [];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $this->assertTrue($analyzer->shouldRun());
    }

    public function test_should_run_with_composer_json(): void
    {
        $tempDir = $this->createTempDirectory([
            'composer.json' => '{"require": {}}',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $this->assertTrue($analyzer->shouldRun());
    }

    public function test_should_not_run_without_files(): void
    {
        $tempDir = $this->createTempDirectory([]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertSkipped($result);
    }

    // =================================================================
    // Metadata Tests
    // =================================================================

    public function test_all_issues_include_metadata(): void
    {
        $envContent = 'APP_DEBUG=true';
        $appConfig = '<?php return ["debug" => true];';
        $code = '<?php dd($data);';
        $composer = '{"require": {"barryvdh/laravel-debugbar": "^3.8"}}';

        $tempDir = $this->createTempDirectory([
            '.env' => $envContent,
            'config/app.php' => $appConfig,
            'app/test.php' => $code,
            'composer.json' => $composer,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $issues = $result->getIssues();
        foreach ($issues as $issue) {
            $this->assertNotEmpty($issue->metadata, 'All issues should have metadata');
        }
    }

    public function test_metadata_structure_consistency(): void
    {
        $code = '<?php dd($data); ray($test);';

        $tempDir = $this->createTempDirectory([
            'app/test.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $issues = $result->getIssues();
        // Both debug function issues should have consistent metadata structure
        foreach ($issues as $issue) {
            $this->assertArrayHasKey('function', $issue->metadata);
            $this->assertArrayHasKey('file', $issue->metadata);
        }
    }

    // =================================================================
    // Script Termination Function Tests (exit/die)
    // =================================================================

    public function test_detects_exit_function_in_code(): void
    {
        $code = <<<'PHP'
<?php
namespace App\Http\Controllers;

class TestController
{
    public function index()
    {
        if ($error) {
            exit('Error occurred');
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Controllers/TestController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('exit()', $result);
        $issues = $result->getIssues();
        $this->assertEquals('termination', $issues[0]->metadata['type']);
    }

    public function test_detects_die_function_in_code(): void
    {
        $code = <<<'PHP'
<?php
namespace App\Services;

class PaymentService
{
    public function process()
    {
        die('Fatal error');
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/PaymentService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('die()', $result);
        $issues = $result->getIssues();
        $this->assertEquals('termination', $issues[0]->metadata['type']);
    }

    public function test_ignores_exit_in_console_commands(): void
    {
        $code = <<<'PHP'
<?php
namespace App\Console\Commands;

use Illuminate\Console\Command;

class ImportData extends Command
{
    public function handle()
    {
        if (!$this->validate()) {
            exit(1);
        }
        exit(0);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Console/Commands/ImportData.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Should pass - exit codes in Console Commands are legitimate
        $this->assertPassed($result);
    }

    public function test_exit_severity_is_medium(): void
    {
        $code = <<<'PHP'
<?php
exit('error');
PHP;

        $tempDir = $this->createTempDirectory([
            'app/test.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertEquals(Severity::Medium, $issues[0]->severity);
    }

    public function test_die_severity_is_medium(): void
    {
        $code = <<<'PHP'
<?php
die('error');
PHP;

        $tempDir = $this->createTempDirectory([
            'app/test.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertEquals(Severity::Medium, $issues[0]->severity);
    }

    public function test_ignores_method_calls_named_exit(): void
    {
        $code = <<<'PHP'
<?php
namespace App\Services;

class GameService
{
    public function process()
    {
        $this->exit();
        $game->exit();
        self::exit();
        GameHelper::exit();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/GameService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Should pass - these are method calls, not the exit() function
        $this->assertPassed($result);
    }

    public function test_ignores_exit_function_definitions(): void
    {
        $code = <<<'PHP'
<?php
namespace App\Services;

class GameService
{
    public function exit()
    {
        // This is a method definition, not a function call
        return $this->cleanup();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/GameService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Should pass - this is a function definition
        $this->assertPassed($result);
    }

    public function test_exit_recommendation_suggests_abort(): void
    {
        $code = <<<'PHP'
<?php
exit('error');
PHP;

        $tempDir = $this->createTempDirectory([
            'app/test.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $issues = $result->getIssues();
        $this->assertStringContainsString('abort()', $issues[0]->recommendation);
        $this->assertStringContainsString('exit() directly', $issues[0]->recommendation);
    }

    public function test_detects_both_exit_and_die_in_same_file(): void
    {
        $code = <<<'PHP'
<?php
if ($error1) {
    exit('Error 1');
}
if ($error2) {
    die('Error 2');
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/test.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $issues = $result->getIssues();
        $this->assertCount(2, $issues);

        $functions = array_map(fn ($i) => $i->metadata['function'], $issues);
        $this->assertContains('exit', $functions);
        $this->assertContains('die', $functions);
    }

    public function test_ignores_exit_in_test_files(): void
    {
        $code = <<<'PHP'
<?php
namespace Tests\Unit;

class ExitTest
{
    public function testExit()
    {
        exit(1);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'tests/Unit/ExitTest.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['tests']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    /**
     * Files are classified by their path inside the project, so a checkout under a directory
     * named like a tests, seeder or command folder is still checked (#732).
     *
     * @dataProvider ancestorDirectoryProvider
     */
    #[DataProvider('ancestorDirectoryProvider')]
    public function test_directories_above_the_base_path_do_not_classify_the_project(string $ancestor): void
    {
        $result = $this->analyzeReportsIn($ancestor, 'app/Http/Reports.php');

        $this->assertIssueCount(2, $result);
        $this->assertHasIssueContaining('Debug function dd()', $result);
        $this->assertHasIssueContaining('Script termination function exit()', $result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function ancestorDirectoryProvider(): array
    {
        return [
            'tests' => ['srv/tests/storefront'],
            'Tests' => ['srv/Tests/storefront'],
            'test' => ['srv/test/storefront'],
            'Test' => ['srv/Test/storefront'],
            'seeders' => ['srv/database/seeders/storefront'],
            'migrations' => ['srv/database/migrations/storefront'],
            'factories' => ['srv/database/factories/storefront'],
            'console commands' => ['srv/build/Console/Commands/storefront'],
        ];
    }

    /**
     * @dataProvider skippedProjectDirectoryProvider
     */
    #[DataProvider('skippedProjectDirectoryProvider')]
    public function test_a_test_or_database_directory_inside_the_project_is_still_skipped(string $path): void
    {
        $this->assertPassed($this->analyzeReportsIn('srv/storefront', $path));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function skippedProjectDirectoryProvider(): array
    {
        return [
            'tests' => ['tests/Support/Reports.php'],
            'seeders' => ['database/seeders/Reports.php'],
            'migrations' => ['database/migrations/Reports.php'],
            'factories' => ['database/factories/Reports.php'],
            'pre-Laravel 8 seeds' => ['database/seeds/Reports.php'],
            'module seeder' => ['Modules/Blog/Database/Seeders/BlogSeeder.php'],
            'module factory' => ['Modules/Blog/Database/Factories/BlogFactory.php'],
            'module migration' => ['Modules/Blog/Database/Migrations/2024_01_01_000000_create_posts.php'],
            'module tests' => ['Modules/Blog/Tests/Unit/BlogTest.php'],
            'test case' => ['tests/Unit/BlogTest.php'],
            'singular test at the root' => ['test/Unit/BlogTest.php'],
            'upper-case singular Test at the root' => ['Test/Feature/BlogTest.php'],
            'package migration' => ['packages/acme/blog/database/migrations/2024_01_01_000000_create_posts.php'],
            'app-modules tests' => ['app-modules/blog/tests/Unit/Blog.php'],
            'package tests' => ['packages/acme/blog/tests/Blog.php'],
            'upper-case tests under app' => ['app/Services/TESTS/Runner.php'],
            'tests under controllers' => ['app/Http/Controllers/Tests/ResultController.php'],
            'tests under a module app' => ['Modules/Blog/app/Tests/Runner.php'],
            'tests in an app module' => ['app/Modules/Shop/Tests/Feature/CartTest.php'],
            'database migrations under app' => ['app/Database/Migrations/Runner.php'],
            'database factories under app' => ['app/Support/Database/Factories/ConnectionResolver.php'],
            'database seeds under app' => ['app/Domain/Database/Seeds/Runner.php'],
            'database seeders under a module app' => ['Modules/Blog/app/Database/Seeders/Runner.php'],
            'migrations in an app module' => ['app/Modules/Shop/Database/Migrations/2024_01_01_000000_backfill_carts.php'],
            'lower-case migrations in an app module' => ['app/Modules/Shop/database/migrations/2024_01_01_000000_create_carts.php'],
        ];
    }

    /**
     * Only a singular test directory at the project root holds tests; one deeper down, or a
     * root directory or file merely named like one, is application code and still checked (#928).
     *
     * @dataProvider reportedTestLikePathProvider
     */
    #[DataProvider('reportedTestLikePathProvider')]
    public function test_a_test_like_path_outside_a_root_test_directory_is_application_code(string $path): void
    {
        $result = $this->analyzeReportsIn('srv/storefront', $path);

        $this->assertIssueCount(2, $result);
        $this->assertHasIssueContaining('Debug function dd()', $result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function reportedTestLikePathProvider(): array
    {
        return [
            'Test under controllers' => ['app/Http/Controllers/Test/Reports.php'],
            'test in an app module' => ['app/Modules/Shop/Test/Reports.php'],
            'testing at the root' => ['testing/Reports.php'],
            'tests-legacy at the root' => ['tests-legacy/Reports.php'],
            'test.php at the root' => ['test.php'],
        ];
    }

    /**
     * A class extending Laravel's Factory, Seeder or Migration, or a base factory or seeder
     * named like one, is a development file wherever it sits, with the parent read through
     * the file's imports, an alias or a fully qualified name.
     *
     * @dataProvider developmentParentProvider
     */
    #[DataProvider('developmentParentProvider')]
    public function test_a_class_extending_laravel_scaffolding_is_a_development_file(string $path, string $imports, string $extends): void
    {
        $this->assertPassed($this->analyzeReportsIn('srv/storefront', $path, $imports, $extends));
    }

    /**
     * @return array<string, array{string, string, string}>
     */
    public static function developmentParentProvider(): array
    {
        return [
            'imported factory' => ['app/Domain/Blog/Factories/PostFactory.php', 'use Illuminate\Database\Eloquent\Factories\Factory;', 'extends Factory'],
            'aliased seeder' => ['app/Domain/Catalog/CatalogSeeder.php', 'use Illuminate\Database\Seeder as BaseSeeder;', 'extends BaseSeeder'],
            'fully qualified seeder' => ['Modules/Blog/app/Seeding/BlogSeeder.php', '', 'extends \Illuminate\Database\Seeder'],
            'factory extending a base factory' => ['app/Domain/Blog/PostFactory.php', '', 'extends BaseFactory'],
            'seeder extending a base seeder' => ['app/Domain/Catalog/CatalogSeeder.php', 'use App\Support\Seeding\CatalogBaseSeeder;', 'extends CatalogBaseSeeder'],
            'migration outside a migrations directory' => ['packages/acme/billing/src/migrations/2024_01_01_000000_create_invoices.php', 'use Illuminate\Database\Migrations\Migration;', 'extends Migration'],
        ];
    }

    /**
     * Only Laravel's own Factory, Seeder and Migration, or a base named like a factory or
     * seeder, count: a parent of the same bare short name from another namespace, a parent
     * named like neither, or a Migration parent in a file not named like a migration leaves
     * the class application code.
     *
     * @dataProvider unrelatedParentProvider
     */
    #[DataProvider('unrelatedParentProvider')]
    public function test_a_class_extending_another_parent_is_application_code(string $path, string $imports, string $extends): void
    {
        $result = $this->analyzeReportsIn('srv/storefront', $path, $imports, $extends);

        $this->assertIssueCount(2, $result);
        $this->assertHasIssueContaining('Debug function dd()', $result);
        $this->assertHasIssueContaining('Script termination function exit()', $result);
    }

    /**
     * @return array<string, array{string, string, string}>
     */
    public static function unrelatedParentProvider(): array
    {
        return [
            'factory imported from another namespace' => ['app/Services/ClientFactory.php', 'use App\Support\Factory;', 'extends Factory'],
            'factory resolved against the own namespace' => ['app/Services/ClientFactory.php', '', 'extends Factory'],
            'seeder imported from another namespace' => ['app/Services/CatalogSeeder.php', 'use Acme\Seeding\Seeder;', 'extends Seeder'],
            'factory extending a class not named like a factory' => ['app/Services/ClientFactory.php', '', 'extends Client'],
            'seeder extending a class not named like a seeder' => ['app/Services/CatalogSeeder.php', '', 'extends Something'],
            'migration-named file extending another class' => ['packages/acme/billing/src/migrations/2024_01_01_000000_create_invoices.php', 'use App\Support\Runner;', 'extends Runner'],
            'migration parent in a file not named like a migration' => ['packages/acme/billing/src/InvoiceTable.php', 'use Illuminate\Database\Migrations\Migration;', 'extends Migration'],
        ];
    }

    /**
     * A class named like a factory, test or seeder is application code unless it sits in a
     * tests or database directory or, for a factory or seeder, extends Laravel's Factory or
     * Seeder or a base named like one.
     *
     * @dataProvider fixtureNamedApplicationFileProvider
     */
    #[DataProvider('fixtureNamedApplicationFileProvider')]
    public function test_a_class_named_like_a_fixture_outside_its_directory_is_application_code(string $path): void
    {
        $result = $this->analyzeReportsIn('srv/storefront', $path);

        $this->assertIssueCount(2, $result);
        $this->assertHasIssueContaining('Debug function dd()', $result);
        $this->assertHasIssueContaining('Script termination function exit()', $result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function fixtureNamedApplicationFileProvider(): array
    {
        return [
            'factory suffix' => ['app/Services/InvoiceFactory.php'],
            'test suffix' => ['app/Services/RetryTest.php'],
            'seeder suffix' => ['app/Services/CatalogSeeder.php'],
        ];
    }

    public function test_a_command_inside_the_project_may_still_exit(): void
    {
        $result = $this->analyzeReportsIn('srv/storefront', 'app/Console/Commands/Reports.php');

        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('Debug function dd()', $result);
    }

    /**
     * A dd() and an exit(), at $path inside a project whose base path is $base below the
     * temp directory.
     * $imports, when given, is written above the class and $extends onto its declaration.
     */
    private function analyzeReportsIn(string $base, string $path, string $imports = '', string $extends = ''): ResultInterface
    {
        $code = <<<'PHP'
<?php

namespace App\Http;

class Reports
{
    public function show($report)
    {
        dd($report);
        exit(1);
    }
}
PHP;

        $code = str_replace("\nclass Reports\n", "\n".($imports === '' ? '' : $imports."\n\n").'class Reports'.($extends === '' ? '' : ' '.$extends)."\n", $code);

        $tempDir = $this->createTempDirectory([
            "{$base}/{$path}" => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir.'/'.$base);
        $analyzer->setPaths(['.']);

        return $analyzer->analyze();
    }

    /**
     * Laravel's migrations are anonymous classes, so the declaration read for its parent may
     * have no name.
     */
    public function test_an_anonymous_migration_outside_a_migrations_directory_is_a_development_file(): void
    {
        $this->assertPassed($this->analyzeAnonymousMigrationExtending('Illuminate\Database\Migrations\Migration'));
    }

    public function test_an_anonymous_class_in_a_migration_named_file_extending_another_class_is_application_code(): void
    {
        $result = $this->analyzeAnonymousMigrationExtending('App\Support\Runner');

        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('Debug function dd()', $result);
    }

    /**
     * A migration-named file outside any migrations directory, returning an anonymous class
     * that extends $parent and calls dd().
     */
    private function analyzeAnonymousMigrationExtending(string $parent): ResultInterface
    {
        $short = substr($parent, (int) strrpos($parent, '\\') + 1);

        $tempDir = $this->createTempDirectory([
            'packages/acme/billing/src/migrations/2024_01_01_000000_create_invoices.php' => <<<PHP
<?php

use {$parent};

return new class extends {$short}
{
    public function up(): void
    {
        dd('x');
    }
};
PHP,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        return $analyzer->analyze();
    }
}
