<?php

declare(strict_types=1);

namespace ShieldCI\Tests\Unit\Analyzers\Reliability;

use Composer\InstalledVersions;
use Illuminate\Config\Repository;
use Illuminate\Support\Facades\Artisan;
use Mockery;
use Mockery\MockInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use ShieldCI\AnalyzerManager;
use ShieldCI\Analyzers\Reliability\PHPStanAnalyzer;
use ShieldCI\AnalyzersCore\Contracts\AnalyzerInterface;
use ShieldCI\AnalyzersCore\Contracts\ResultInterface;
use ShieldCI\AnalyzersCore\Enums\Severity;
use ShieldCI\AnalyzersCore\Enums\Status;
use ShieldCI\AnalyzersCore\Results\AnalysisResult;
use ShieldCI\Commands\AnalyzeCommand;
use ShieldCI\Support\ResultCaveat;
use ShieldCI\Tests\AnalyzerTestCase;
use ShieldCI\Tests\Concerns\RunsRealPHPStan;
use ShieldCI\ValueObjects\FilterResult;
use Symfony\Component\Process\Exception\ProcessTimedOutException;

class PHPStanAnalyzerTest extends AnalyzerTestCase
{
    use RunsRealPHPStan;

    /**
     * Messages Larastan builds from fixed literals, quoted as its rules emit them.
     */
    private const COLLECTION_MESSAGE = "Called 'count' on Laravel collection, but could have been retrieved as a query.";

    private const ENV_MESSAGE = "Called 'env' outside of the config directory which returns null when the config is cached, use 'config'.";

    private const RELATION_MESSAGE = "Relation 'widgets' is not found in App\Models\Team model.";

    /**
     * The generated config and base path of the last analyzeWithRecordedPhpstanArguments() run.
     */
    private string $recordedConfig = '';

    private string $recordedBasePath = '';

    /**
     * @param  array<string, mixed>  $config
     */
    protected function createAnalyzer(array $config = []): AnalyzerInterface
    {
        $reliabilityConfig = [
            'enabled' => true,
            'phpstan' => [
                // array_key_exists rather than ??, so a test can configure an explicit null.
                'level' => array_key_exists('level', $config) ? $config['level'] : 5,
                'paths' => $config['paths'] ?? ['app'],
                'categories' => $config['categories'] ?? [
                    'dead-code',
                    'deprecated-code',
                    'foreach-iterable',
                    'invalid-function-calls',
                    'invalid-imports',
                    'invalid-method-calls',
                    'invalid-method-overrides',
                    'invalid-offset-access',
                    'invalid-property-access',
                    'missing-model-relation',
                    'missing-return-statement',
                    'undefined-constant',
                    'undefined-variable',
                ],
                'disabled_categories' => $config['disabled_categories'] ?? [],
            ],
        ];

        $configRepo = new Repository([
            'shieldci' => [
                'analyzers' => [
                    'reliability' => $reliabilityConfig,
                ],
            ],
        ]);

        return new PHPStanAnalyzer($configRepo);
    }

    public function test_passes_with_valid_code(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class ValidService
{
    public function process(string $input): string
    {
        return strtoupper($input);
    }

    public function calculate(int $a, int $b): int
    {
        return $a + $b;
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Services/ValidService.php' => $code]);

        // Create mock PHPStan that returns no issues
        $this->writePHPStanStub($tempDir, $this->createMockPHPStanScript([]));

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_undefined_variable(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class InvalidService
{
    public function process()
    {
        return $undefinedVariable;
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Services/InvalidService.php' => $code]);
        $filePath = $tempDir.'/app/Services/InvalidService.php';

        // Create mock PHPStan that returns undefined variable issue
        $this->writePHPStanStub($tempDir, $this->createMockPHPStanScript([
            [
                'file' => $filePath,
                'line' => 9,
                'message' => 'Undefined variable: $undefinedVariable',
            ],
        ]));

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('Undefined Variables', $result);
    }

    public function test_detects_undefined_method(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class UserService
{
    public function getUser()
    {
        $user = new \stdClass();
        return $user->undefinedMethod();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Services/UserService.php' => $code]);
        $filePath = $tempDir.'/app/Services/UserService.php';

        // Create mock PHPStan that returns method call issue
        $this->writePHPStanStub($tempDir, $this->createMockPHPStanScript([
            [
                'file' => $filePath,
                'line' => 10,
                'message' => 'Call to an undefined method stdClass::undefinedMethod().',
            ],
        ]));

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('Invalid Method Calls', $result);
    }

    public function test_detects_missing_return_statement(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class CalculatorService
{
    public function calculate(int $a, int $b): int
    {
        $result = $a + $b;
        // Missing return statement
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Services/CalculatorService.php' => $code]);
        $filePath = $tempDir.'/app/Services/CalculatorService.php';

        // Create mock PHPStan that returns missing return issue
        $this->writePHPStanStub($tempDir, $this->createMockPHPStanScript([
            [
                'file' => $filePath,
                'line' => 8,
                'message' => 'Method App\Services\CalculatorService::calculate() should return int but return statement is missing.',
            ],
        ]));

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('Missing Return Statements', $result);
    }

    public function test_honours_ignore_errors_from_a_phpstan_dist_neon(): void
    {
        // phpstan.dist.neon is one of the names PHPStan picks up on its own, so an error
        // the project ignores there must not be reported either.
        $result = $this->inRealPHPStanProject([
            'app/Services/ReportBuilder.php' => <<<'PHP'
            <?php

            namespace App\Services;

            class ReportBuilder
            {
                public function build(): void
                {
                    $this->assembleSections();
                }
            }
            PHP,
            'phpstan.dist.neon' => "parameters:\n    ignoreErrors:\n        - identifier: method.notFound\n",
        ], function (string $tempDir): ResultInterface {
            $analyzer = $this->createAnalyzer();
            $analyzer->setBasePath($tempDir);
            $analyzer->setPaths(['app']);

            return $analyzer->analyze();
        });

        $this->assertPassed($result);
    }

    public function test_respects_disabled_categories(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class ServiceWithIssues
{
    public function process()
    {
        return $undefinedVariable;
    }

    public function calculate(int $a, int $b): int
    {
        $result = $a + $b;
        // Missing return
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Services/ServiceWithIssues.php' => $code]);
        $filePath = $tempDir.'/app/Services/ServiceWithIssues.php';

        // Create mock PHPStan with both issues
        $this->writePHPStanStub($tempDir, $this->createMockPHPStanScript([
            [
                'file' => $filePath,
                'line' => 9,
                'message' => 'Undefined variable: $undefinedVariable',
            ],
            [
                'file' => $filePath,
                'line' => 13,
                'message' => 'Method should return int but return statement is missing.',
            ],
        ]));

        // Disable undefined-variable category
        $analyzer = $this->createAnalyzer([
            'disabled_categories' => ['undefined-variable'],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Should still detect missing return, but not undefined variable
        $this->assertFailed($result);
        $issues = $result->getIssues();
        $messages = array_map(fn ($issue) => $issue->message, $issues);

        // Should not contain undefined variable
        foreach ($messages as $msg) {
            $this->assertStringNotContainsString('Undefined Variables detected', $msg);
        }

        // Should contain missing return
        $this->assertHasIssueContaining('Missing Return Statements', $result);
    }

    public function test_respects_custom_categories(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class ServiceWithMultipleIssues
{
    public function process()
    {
        return $undefinedVariable;
    }

    public function getUser()
    {
        $user = new \stdClass();
        return $user->undefinedMethod();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Services/ServiceWithMultipleIssues.php' => $code]);
        $filePath = $tempDir.'/app/Services/ServiceWithMultipleIssues.php';

        // Create mock PHPStan with both issues
        $this->writePHPStanStub($tempDir, $this->createMockPHPStanScript([
            [
                'file' => $filePath,
                'line' => 9,
                'message' => 'Undefined variable: $undefinedVariable',
            ],
            [
                'file' => $filePath,
                'line' => 15,
                'message' => 'Call to an undefined method stdClass::undefinedMethod().',
            ],
        ]));

        // Only enable undefined-variable category
        $analyzer = $this->createAnalyzer([
            'categories' => ['undefined-variable'],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Should only detect undefined variable, not method call
        $this->assertFailed($result);
        $this->assertHasIssueContaining('Undefined Variables', $result);

        $issues = $result->getIssues();
        $messages = array_map(fn ($issue) => $issue->message, $issues);

        // Should not contain method call issues
        foreach ($messages as $msg) {
            $this->assertStringNotContainsString('Invalid Method Calls', $msg);
        }
    }

    public function test_handles_phpstan_not_available(): void
    {
        // Create temp directory without vendor/bin/phpstan
        $tempDir = $this->createTempDirectory([]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Should return warning, not error or pass
        $this->assertWarning($result);
        $this->assertStringContainsString('PHPStan is not available', $result->getMessage());
    }

    public function test_respects_custom_phpstan_level(): void
    {
        [$result, $config] = $this->analyzeAtLevel(8, '2.2.17');

        $this->assertPassed($result);
        $this->assertStringContainsString("level: 8\n", (string) $config);
    }

    public function test_honours_the_projects_ignore_errors(): void
    {
        // collection-call-optimization empties the project's ignoreErrors for its own run.
        // This analyzer reports every rule, so the project's ignore list must still apply.
        $result = $this->inRealPHPStanProject([
            'app/Services/LedgerService.php' => <<<'PHP'
            <?php

            namespace App\Services;

            class LedgerService
            {
                public function close(): void
                {
                    $this->reconcile();
                }
            }
            PHP,
            'phpstan.neon' => "parameters:\n    ignoreErrors:\n        - identifier: method.notFound\n",
        ], function (string $tempDir): ResultInterface {
            $analyzer = $this->createAnalyzer();
            $analyzer->setBasePath($tempDir);
            $analyzer->setPaths(['app']);

            return $analyzer->analyze();
        });

        $this->assertPassed($result);
    }

    public function test_passes_max_level_through_to_phpstan(): void
    {
        // 'max' used to fail is_numeric() and quietly run at level 5, so asking for the
        // strictest checks returned a pass from medium-strength ones.
        [$result, $config] = $this->analyzeAtLevel('max', '1.12.34');

        $this->assertPassed($result);
        $this->assertStringContainsString("level: max\n", (string) $config);
    }

    public function test_accepts_an_integer_string_level(): void
    {
        // env('SHIELDCI_PHPSTAN_LEVEL', 5) returns a string whenever the variable is set.
        [$result, $config] = $this->analyzeAtLevel('8', '2.2.17');

        $this->assertPassed($result);
        $this->assertStringContainsString("level: 8\n", (string) $config);
    }

    /**
     * @dataProvider wholeNumberLevelProvider
     */
    #[DataProvider('wholeNumberLevelProvider')]
    public function test_accepts_a_whole_number_level_in_any_numeric_form(float|string $level): void
    {
        [$result, $config] = $this->analyzeAtLevel($level, '2.2.17');

        $this->assertPassed($result);
        $this->assertStringContainsString("level: 8\n", (string) $config);
    }

    /**
     * @return array<string, array{float|string}>
     */
    public static function wholeNumberLevelProvider(): array
    {
        return [
            // A numeric cast such as (float) env(...) yields a float.
            'whole float' => [8.0],
            'whole decimal string' => ['8.0'],
            // A quoted .env value keeps its spaces.
            'padded integer string' => [' 8 '],
        ];
    }

    public function test_null_level_runs_at_the_default_level(): void
    {
        [$result, $config] = $this->analyzeAtLevel(null, '2.2.17');

        $this->assertPassed($result);
        $this->assertStringContainsString("level: 5\n", (string) $config);
    }

    public function test_level_10_runs_on_phpstan_2(): void
    {
        [$result, $config] = $this->analyzeAtLevel(10, '2.2.17');

        $this->assertPassed($result);
        $this->assertStringContainsString("level: 10\n", (string) $config);
    }

    public function test_level_10_on_phpstan_1_errors_without_running_phpstan(): void
    {
        [$result, $config] = $this->analyzeAtLevel(10, '1.12.34');

        $this->assertError($result);
        $this->assertNull($config, 'PHPStan should not have been started');
        $this->assertSame(
            "PHPStan level 10 requires PHPStan 2, but the installed version is 1.12.34, so static analysis was not run. Set shieldci.analyzers.reliability.phpstan.level to 0-9, or 'max'",
            $result->getMessage()
        );
    }

    /**
     * @dataProvider nonexistentLevelProvider
     */
    #[DataProvider('nonexistentLevelProvider')]
    public function test_nonexistent_level_errors_without_running_phpstan(int|float|string $level, string $shown): void
    {
        [$result, $config] = $this->analyzeAtLevel($level, '2.2.17');

        $this->assertError($result);
        $this->assertNull($config, 'PHPStan should not have been started');
        $this->assertSame(
            "PHPStan level {$shown} does not exist in the installed PHPStan 2.2.17, so static analysis was not run. Set shieldci.analyzers.reliability.phpstan.level to 0-10, or 'max'",
            $result->getMessage()
        );
    }

    /**
     * @return array<string, array{int|float|string, string}>
     */
    public static function nonexistentLevelProvider(): array
    {
        return [
            'above the highest level' => [11, '11'],
            'negative' => [-1, '-1'],
            'negative integer string' => ['-1', '-1'],
            // Shown as configured: the int cast saturates to PHP_INT_MAX.
            'integer string beyond the int range' => ['99999999999999999999', '99999999999999999999'],
            // 2^64: the int cast wraps it around to 0, a level that exists.
            'float beyond the int range' => [1.8446744073709552E+19, '1.8446744073709552E+19'],
        ];
    }

    /**
     * @dataProvider nonIntegerLevelProvider
     */
    #[DataProvider('nonIntegerLevelProvider')]
    public function test_non_integer_level_errors_without_running_phpstan(mixed $level, string $shown): void
    {
        [$result, $config] = $this->analyzeAtLevel($level, '2.2.17');

        $this->assertError($result);
        $this->assertNull($config, 'PHPStan should not have been started');
        $this->assertSame(
            "PHPStan level {$shown} is not an integer, so static analysis was not run. Set shieldci.analyzers.reliability.phpstan.level to 0-10, or 'max'",
            $result->getMessage()
        );
    }

    /**
     * @return array<string, array{mixed, string}>
     */
    public static function nonIntegerLevelProvider(): array
    {
        return [
            'word' => ['eight', "'eight'"],
            // Decimals used to be truncated without notice.
            'float' => [8.9, '8.9'],
            'decimal string' => ['8.9', "'8.9'"],
            // PHPStan itself only knows the lowercase keyword.
            'uppercase keyword' => ['MAX', "'MAX'"],
            'boolean' => [true, 'true'],
            'array' => [[8], 'array'],
        ];
    }

    public function test_level_10_runs_when_the_installed_version_is_unknown(): void
    {
        // Without Composer's metadata no level inside the supported range is refused.
        [$result, $config] = $this->analyzeAtLevel(10, null);

        $this->assertPassed($result);
        $this->assertStringContainsString("level: 10\n", (string) $config);
    }

    public function test_nonexistent_level_errors_when_the_installed_version_is_unknown(): void
    {
        [$result, $config] = $this->analyzeAtLevel(11, null);

        $this->assertError($result);
        $this->assertNull($config, 'PHPStan should not have been started');
        $this->assertSame(
            "PHPStan level 11 does not exist, so static analysis was not run. Set shieldci.analyzers.reliability.phpstan.level to 0-10, or 'max'",
            $result->getMessage()
        );
    }

    public function test_respects_custom_paths(): void
    {
        $appCode = <<<'PHP'
<?php

namespace App\Services;

class AppService
{
    public function process()
    {
        return $undefinedVariable;
    }
}
PHP;

        $srcCode = <<<'PHP'
<?php

namespace Src\Services;

class SrcService
{
    public function process()
    {
        return $anotherUndefinedVariable;
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/AppService.php' => $appCode,
            'src/Services/SrcService.php' => $srcCode,
        ]);

        $appFilePath = $tempDir.'/app/Services/AppService.php';

        // Create mock PHPStan with only app issues (not src issues)
        $this->writePHPStanStub($tempDir, $this->createMockPHPStanScript([
            [
                'file' => $appFilePath,
                'line' => 9,
                'message' => 'Undefined variable: $undefinedVariable',
            ],
        ]));

        // Only analyze 'app' directory
        $analyzer = $this->createAnalyzer([
            'paths' => ['app'],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Should detect issues in app, but not src
        $this->assertFailed($result);
        $issues = $result->getIssues();

        foreach ($issues as $issue) {
            // All issues should be from app directory
            $this->assertNotNull($issue->location);
            $this->assertStringContainsString('app', $issue->location->file);
            $this->assertStringNotContainsString('src', $issue->location->file);
        }
    }

    /**
     * PHPStan used to be invoked with no path argument at all when both keys held [].
     *
     * The nested get() defaults that were supposed to catch this only fire for a key that is
     * absent, so a published config emptying either one survived both of them and reached
     * PHPStanRunner as an empty list. PHPStan aborts before it writes a report in that state,
     * which the analyzer can only report as a failed run.
     */
    public function test_falls_back_to_app_when_both_configured_path_lists_are_empty(): void
    {
        $recorded = $this->analyzeWithRecordedPhpstanArguments([
            'analyzers' => ['reliability' => ['enabled' => true, 'phpstan' => ['paths' => []]]],
            'paths' => ['analyze' => []],
        ]);

        $this->assertContains('app', $recorded);
    }

    public function test_prefers_the_global_paths_when_only_the_phpstan_list_is_empty(): void
    {
        $recorded = $this->analyzeWithRecordedPhpstanArguments([
            'analyzers' => ['reliability' => ['enabled' => true, 'phpstan' => ['paths' => []]]],
            'paths' => ['analyze' => ['app', 'routes']],
        ]);

        $this->assertContains('app', $recorded);
        $this->assertContains('routes', $recorded);
    }

    public function test_provides_eloquent_scope_recommendation_for_builder_method_calls(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Deal extends Model
{
    public function scopeSent($query)
    {
        return $query->where('sent', true);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Models/Deal.php' => $code]);
        $filePath = $tempDir.'/app/Models/Deal.php';

        $this->writePHPStanStub($tempDir, $this->createMockPHPStanScript([
            [
                'file' => $filePath,
                'line' => 10,
                'message' => 'Call to an undefined method Illuminate\Database\Eloquent\Builder<Illuminate\Database\Eloquent\Model>::sent().',
            ],
        ]));

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('Invalid Method Calls', $result);

        $issues = $result->getIssues();
        $scopeRecommendationFound = false;
        foreach ($issues as $issue) {
            if (str_contains($issue->recommendation, 'local scope')) {
                $scopeRecommendationFound = true;
                $this->assertStringContainsString('@var', $issue->recommendation);
                $this->assertStringContainsString('@method', $issue->recommendation);
                $this->assertStringContainsString('Builder<static>', $issue->recommendation);
                break;
            }
        }
        $this->assertTrue($scopeRecommendationFound, 'Expected Eloquent scope recommendation with @var and @method annotation guidance');
    }

    public function test_metadata_contains_correct_information(): void
    {
        $analyzer = $this->createAnalyzer();
        $metadata = $analyzer->getMetadata();

        $this->assertSame('phpstan', $metadata->id);
        $this->assertSame('PHPStan Static Analyzer', $metadata->name);
        $this->assertStringContainsString('PHPStan', $metadata->description);
        $this->assertStringContainsString('static analysis', $metadata->description);
    }

    public function test_honours_string_timeout_from_config(): void
    {
        $tempDir = $this->createTempDirectory(['app/Services/ValidService.php' => "<?php\nclass ValidService {}"]);

        // Sleeps 2s — exceeds the 1s timeout so the process is killed on time.
        // If string '1' fell back to the hardcoded 300 (the bug), the mock would
        // complete before the timeout and the result would be passed, not error.
        $this->writePHPStanStub($tempDir, "sleep(2);\necho '{}';\n");

        // env() returns strings, so SHIELDCI_TIMEOUT=600 arrives as '1' here.
        // is_int('1') = false → without the is_numeric fix it falls back to 300.
        $configRepo = new Repository([
            'shieldci' => [
                'timeout' => '1',
                'analyzers' => ['reliability' => ['enabled' => true, 'phpstan' => [
                    'level' => 5, 'paths' => ['app'], 'categories' => ['undefined-variable'], 'disabled_categories' => [],
                ]]],
            ],
        ]);

        $analyzer = new PHPStanAnalyzer($configRepo);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertError($result);
        $this->assertStringContainsString('exceeded the timeout of 1', $result->getMessage());

        // The catch used to repeat the same text into an error_message metadata key. Nothing
        // read it, and it was the one copy that skipped the message sanitizer.
        $this->assertArrayNotHasKey('error_message', $result->getMetadata());
        $this->assertSame(ProcessTimedOutException::class, $result->getMetadata()['exception'] ?? null);
    }

    public function test_passes_configured_memory_limit_to_phpstan(): void
    {
        $tempDir = $this->createTempDirectory(['app/Services/ValidService.php' => "<?php\nclass ValidService {}"]);
        $argsFile = $tempDir.'/captured_args.txt';

        // Records the arguments PHPStan was invoked with, then returns empty JSON.
        // array_slice($argv, 1) drops the stub's own path, exactly as "$@" dropped $0.
        $this->writePHPStanStub($tempDir, sprintf(
            <<<'PHP'
            file_put_contents(%s, implode("\n", array_slice($argv, 1))."\n");

            echo '{"totals":{"errors":0,"file_errors":0},"files":{},"errors":[]}';

            PHP,
            var_export($argsFile, true)
        ));

        $configRepo = new Repository([
            'shieldci' => [
                'memory_limit' => '2048M',
                'analyzers' => ['reliability' => ['enabled' => true, 'phpstan' => [
                    'level' => 5, 'paths' => ['app'], 'categories' => ['undefined-variable'], 'disabled_categories' => [],
                ]]],
            ],
        ]);

        $analyzer = new PHPStanAnalyzer($configRepo);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $analyzer->analyze();

        $this->assertFileExists($argsFile);
        $captured = file_get_contents($argsFile);
        $this->assertIsString($captured);
        $this->assertStringContainsString('--memory-limit=2048M', $captured);
    }

    public function test_does_not_report_a_cross_category_duplicate_twice(): void
    {
        $result = $this->analyzeIssues([
            ['message' => 'Parameter #1 $id of method App\Services\ExampleService::find() expects int, string given.'],
        ]);

        $this->assertIssueCount(1, $result);
        $this->assertStringContainsString('Found 1 PHPStan issue(s)', $result->getMessage());
    }

    public function test_reports_unmatched_errors_in_the_other_category(): void
    {
        $result = $this->analyzeIssues([
            ['message' => 'If condition is always true.'],
        ]);

        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('Other PHPStan Issues', $result);
    }

    public function test_routes_function_argument_errors_to_invalid_function_calls(): void
    {
        $result = $this->analyzeIssues([
            [
                'identifier' => 'argument.type',
                'message' => 'Parameter #1 $callback of function array_map expects callable, string given.',
            ],
        ]);

        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('Invalid Function Calls', $result);
    }

    public function test_routes_static_method_and_constructor_arguments_to_invalid_method_calls(): void
    {
        $result = $this->analyzeIssues([
            [
                'identifier' => 'argument.type',
                'message' => 'Parameter #1 $id of static method App\Services\ExampleService::locate() expects int, string given.',
            ],
            [
                'identifier' => 'argument.type',
                'message' => 'Parameter #1 $id of class App\Services\ExampleService constructor expects int, string given.',
            ],
        ]);

        $this->assertIssueCount(2, $result);
        $this->assertHasIssueContaining('Invalid Method Calls', $result);

        foreach ($result->getIssues() as $issue) {
            $this->assertStringNotContainsString('Invalid Function Calls', $issue->message);
        }
    }

    public function test_recovers_always_false_comparison_as_dead_code(): void
    {
        $result = $this->analyzeIssues([
            [
                'identifier' => 'equal.alwaysFalse',
                'message' => "Loose comparison using == between int<min, -1>|int<1, max> and '' will always evaluate to false.",
            ],
        ]);

        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('Dead Code', $result);
    }

    public function test_recovers_null_coalesce_errors_into_distinct_categories(): void
    {
        $result = $this->analyzeIssues([
            [
                'identifier' => 'nullCoalesce.variable',
                'message' => 'Variable $selected on left side of ?? always exists and is not nullable.',
            ],
            [
                'identifier' => 'nullCoalesce.expr',
                'message' => 'Expression on left side of ?? is not nullable.',
            ],
            [
                'identifier' => 'nullCoalesce.offset',
                'message' => "Offset 'name' on array{name: string} on left side of ?? always exists and is not nullable.",
            ],
        ]);

        $this->assertIssueCount(3, $result);
        $this->assertHasIssueContaining('Undefined Variables', $result);
        $this->assertHasIssueContaining('Dead Code', $result);
        $this->assertHasIssueContaining('Invalid Offset Access', $result);
    }

    public function test_deprecation_identifier_beats_the_namespace_prefix(): void
    {
        $result = $this->analyzeIssues([
            [
                'identifier' => 'method.deprecated',
                'message' => 'Call to deprecated method find() of class App\Services\ExampleService.',
            ],
            [
                'identifier' => 'class.deprecated',
                'message' => 'Usage of deprecated class App\Services\ExampleService.',
            ],
            [
                'identifier' => 'property.deprecated',
                'message' => 'Access to deprecated property $name of class App\Services\ExampleService.',
            ],
        ]);

        $this->assertIssueCount(3, $result);

        foreach ($result->getIssues() as $issue) {
            $this->assertStringContainsString('Deprecated Code', $issue->message);
        }
    }

    public function test_does_not_treat_a_symbol_named_deprecated_as_deprecated_code(): void
    {
        $result = $this->analyzeIssues([
            ['message' => 'Call to an undefined method App\Deprecated\Legacy::run().'],
        ]);

        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('Invalid Method Calls', $result);
    }

    public function test_missing_model_relation_matches_only_the_larastan_identifier(): void
    {
        $result = $this->analyzeIssues([
            [
                'identifier' => 'larastan.relationExistence',
                'message' => "Relation 'widgets' is not found in App\Models\Team model.",
            ],
            [
                'identifier' => 'method.notFound',
                'message' => 'Call to an undefined method App\Models\Team::widgets().',
            ],
            [
                'identifier' => 'property.notFound',
                'message' => 'Access to an undefined property Illuminate\Database\Eloquent\Model::$owner_id.',
            ],
        ]);

        $this->assertIssueCount(3, $result);

        $relationIssues = array_filter(
            $result->getIssues(),
            static fn ($issue): bool => str_contains($issue->message, 'Missing Model Relations')
        );

        $this->assertCount(1, $relationIssues);
        $this->assertHasIssueContaining('Invalid Method Calls', $result);
        $this->assertHasIssueContaining('Invalid Property Access', $result);
    }

    public function test_other_category_is_active_even_when_categories_are_pinned(): void
    {
        $result = $this->analyzeIssues(
            [['message' => 'If condition is always true.']],
            ['categories' => ['undefined-variable']]
        );

        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('Other PHPStan Issues', $result);
    }

    public function test_other_category_can_be_disabled(): void
    {
        $result = $this->analyzeIssues(
            [['message' => 'If condition is always true.']],
            ['disabled_categories' => ['other']]
        );

        $this->assertPassed($result);
    }

    public function test_disabled_category_issues_do_not_leak_into_other(): void
    {
        $result = $this->analyzeIssues(
            [['identifier' => 'variable.undefined', 'message' => 'Undefined variable: $missing']],
            ['disabled_categories' => ['undefined-variable']]
        );

        $this->assertPassed($result);
        $this->assertStringNotContainsString('Other PHPStan Issues', $result->getMessage());
    }

    public function test_skips_identifiers_owned_by_a_dedicated_analyzer(): void
    {
        $rows = [
            ['larastan.noUnnecessaryCollectionCall', self::COLLECTION_MESSAGE],
            ['larastan.noEnvCallsOutsideOfConfig', self::ENV_MESSAGE],
            // Larastan 2.9.0 published its rule identifiers under a "rules." namespace
            // and renamed them to "larastan." in 2.9.1. composer.json still admits 2.9.0,
            // so both spellings reach us and both belong to env-call-outside-config.
            ['rules.noEnvCallsOutsideOfConfig', self::ENV_MESSAGE],
        ];

        foreach ($rows as [$identifier, $message]) {
            $result = $this->analyzeIssues([
                ['identifier' => $identifier, 'message' => $message],
            ]);

            $this->assertPassed($result);
            $this->assertCount(
                0,
                $result->getIssues(),
                sprintf('%s is owned by another analyzer and must not be reported here', $identifier)
            );
        }
    }

    public function test_skips_a_collection_call_finding_that_carries_no_identifier(): void
    {
        // Larastan's collection rule sets no identifier before 2.9.1, so the message is
        // the only thing distinguishing a finding collection-call-optimization owns.
        $result = $this->analyzeIssues([
            ['message' => self::COLLECTION_MESSAGE],
        ]);

        $this->assertPassed($result);
        $this->assertCount(0, $result->getIssues());
    }

    public function test_reports_an_env_message_whose_identifier_belongs_to_another_rule(): void
    {
        // Ownership is decided by the whole identifier, never by its last segment: a
        // third-party rule that happens to end in the same word is not ours to suppress.
        $result = $this->analyzeIssues([
            ['identifier' => 'acme.noEnvCallsOutsideOfConfig', 'message' => self::ENV_MESSAGE],
        ]);

        $this->assertHasIssueContaining('Other PHPStan Issues', $result);
    }

    public function test_the_legacy_relation_existence_identifier_still_reaches_its_category(): void
    {
        // Unlike the env rule, this one has a message pattern, so the 2.9.0 spelling
        // lands in the right category without an entry of its own. Pinned because the
        // pattern is what carries it: dropping the pattern would silently regress 2.9.0.
        $result = $this->analyzeIssues([
            ['identifier' => 'rules.relationExistence', 'message' => self::RELATION_MESSAGE],
        ]);

        $this->assertHasIssueContaining('Missing Model Relations', $result);
    }

    public function test_owned_identifiers_are_not_also_categorised(): void
    {
        $reflection = new \ReflectionClass(PHPStanAnalyzer::class);

        /** @var array<string> $owned */
        $owned = $reflection->getConstant('IDENTIFIERS_HANDLED_ELSEWHERE');

        /** @var array<string, string> $map */
        $map = $reflection->getConstant('IDENTIFIER_MAP');

        $this->assertNotSame([], $owned);

        foreach ($owned as $identifier) {
            // Categorising an identifier we suppress is a contradiction: whichever
            // check runs first wins and the other declaration becomes dead.
            $this->assertArrayNotHasKey(
                $identifier,
                $map,
                sprintf('"%s" is both owned elsewhere and mapped to a category', $identifier)
            );
        }
    }

    public function test_total_issue_count_matches_the_emitted_issue_count(): void
    {
        $result = $this->analyzeIssues([
            ['identifier' => 'variable.undefined', 'message' => 'Undefined variable: $a'],
            ['identifier' => 'method.notFound', 'message' => 'Call to an undefined method App\Services\ExampleService::b().'],
            ['identifier' => 'class.notFound', 'message' => 'Instantiated class App\Nope not found.'],
            ['identifier' => 'equal.alwaysFalse', 'message' => 'Loose comparison using == between int and string will always evaluate to false.'],
            ['identifier' => 'argument.type', 'message' => 'Parameter #1 $x of function strlen expects string, int given.'],
        ]);

        $metadata = $result->getMetadata();

        $this->assertSame(5, $metadata['total_issues']);
        $this->assertCount(5, $result->getIssues());
        $this->assertFalse($metadata['truncated']);
    }

    public function test_result_metadata_reports_category_breakdown_and_truncation(): void
    {
        $issues = [];

        for ($i = 0; $i < 60; $i++) {
            $issues[] = ['identifier' => 'variable.undefined', 'message' => 'Undefined variable: $v'.$i];
        }

        $result = $this->analyzeIssues($issues);
        $metadata = $result->getMetadata();

        $this->assertSame(60, $metadata['total_issues']);
        $this->assertSame(50, $metadata['displayed_issues']);
        $this->assertTrue($metadata['truncated']);
        $this->assertSame(60, $metadata['issues_by_category']['undefined-variable']);
        $this->assertStringContainsString('Found 60 PHPStan issue(s) (showing first 50)', $result->getMessage());
    }

    public function test_other_category_alone_produces_a_warning_not_a_failure(): void
    {
        $result = $this->analyzeIssues([
            ['message' => 'If condition is always true.'],
        ]);

        $this->assertWarning($result);
    }

    public function test_reports_an_error_when_phpstan_only_returns_analysis_errors(): void
    {
        $result = $this->analyzeIssues([], [], [
            'Ignored error pattern #Never matched# was not matched in reported errors.',
        ]);

        $this->assertError($result);
        $this->assertStringContainsString('PHPStan reported 1 analysis error(s)', $result->getMessage());
        $this->assertStringContainsString('was not matched in reported errors', $result->getMessage());
        $this->assertSame(
            ['Ignored error pattern #Never matched# was not matched in reported errors.'],
            $result->getMetadata()['analysis_errors']
        );
    }

    public function test_analysis_error_message_names_each_error(): void
    {
        $result = $this->analyzeIssues([], [], [
            'Ignored error pattern #First# was not matched in reported errors.',
            'Ignored error pattern #Second# was not matched in reported errors.',
        ]);

        $this->assertError($result);
        $this->assertStringContainsString('PHPStan reported 2 analysis error(s)', $result->getMessage());
        $this->assertStringContainsString('#First#', $result->getMessage());
        $this->assertStringContainsString('#Second#', $result->getMessage());
    }

    public function test_summarizes_analysis_errors_beyond_the_message_cap(): void
    {
        $errors = [];

        for ($i = 1; $i <= 5; $i++) {
            $errors[] = 'Ignored error pattern #Pattern'.$i.'# was not matched in reported errors.';
        }

        $result = $this->analyzeIssues([], [], $errors);

        $this->assertError($result);
        $this->assertStringContainsString('#Pattern3#', $result->getMessage());
        $this->assertStringNotContainsString('#Pattern4#', $result->getMessage());
        $this->assertStringContainsString('(and 2 more)', $result->getMessage());

        // The message is capped, the metadata is not.
        $this->assertCount(5, $result->getMetadata()['analysis_errors']);
    }

    public function test_bounds_an_oversized_analysis_error_in_the_message(): void
    {
        // A child process that floods stderr comes back as one top-level error the size of
        // the flood, which would otherwise go whole into the message and the report.
        $error = 'Child process error (exit code 255): '.str_repeat("Deprecated: noise\n", 20000);
        $tempDir = $this->createTempDirectory(['app/A.php' => "<?php\n"]);
        $this->writePHPStanStub($tempDir, sprintf(
            "echo %s;\nexit(1);\n",
            var_export((string) json_encode([
                'totals' => ['errors' => 1, 'file_errors' => 0],
                'files' => [],
                'errors' => [$error],
            ]), true)
        ));

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertError($result);
        $this->assertLessThan(2000, strlen($result->getMessage()));
        $this->assertStringContainsString(
            'PHPStan reported 1 analysis error(s): Child process error (exit code 255): Deprecated: noise Deprecated: noise',
            $result->getMessage()
        );
        $this->assertStringNotContainsString("\n", $result->getMessage());

        // The error is bounded once, where the runner reads it, so the message, the
        // metadata and the uploaded report all quote the same excerpt.
        $excerpt = rtrim(substr('Child process error (exit code 255): '.str_repeat('Deprecated: noise ', 40), 0, 500)).'...';
        $this->assertSame('PHPStan reported 1 analysis error(s): '.$excerpt, $result->getMessage());
        $this->assertSame([$excerpt], $result->getMetadata()['analysis_errors']);
        $this->assertLessThan(10000, strlen((string) json_encode($result->toArray())));
    }

    public function test_aborted_run_excerpt_is_not_truncated_twice(): void
    {
        // The runner's own description of an aborted run is already bounded and longer
        // than the bound, since it leads with the exit code.
        $tempDir = $this->createTempDirectory(['app/A.php' => "<?php\n"]);
        $this->writePHPStanStub($tempDir, "fwrite(STDERR, str_repeat('E', 2000).'TAIL');\nexit(255);\n");

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $this->assertSame(
            'PHPStan reported 1 analysis error(s): PHPStan produced no analysable output (exit code 255): '.str_repeat('E', 500).'...',
            $analyzer->analyze()->getMessage()
        );
    }

    public function test_bounds_an_oversized_analysis_error_noted_next_to_findings(): void
    {
        $error = 'Internal error: '.str_repeat('Deprecated: noise ', 20000);

        $result = $this->analyzeIssues(
            [['identifier' => 'variable.undefined', 'message' => 'Undefined variable: $missing']],
            [],
            [$error, 'Internal error: child process ran out of memory.']
        );

        $this->assertFailed($result);
        $this->assertLessThan(2000, strlen($result->getMessage()));
        $this->assertStringContainsString('these findings may be incomplete: Internal error: Deprecated: noise', $result->getMessage());
        $this->assertStringEndsWith(' | Internal error: child process ran out of memory.', $result->getMessage());
        $this->assertSame('Internal error: child process ran out of memory.', $result->getMetadata()['analysis_errors'][1]);
        $this->assertLessThan(10000, strlen((string) json_encode($result->toArray())));
    }

    /**
     * An error within the bound is quoted byte for byte as PHPStan gave it, line breaks
     * included, so the output stays stable for every run that was not flooded.
     *
     * @dataProvider analysisErrorsWithinTheBoundProvider
     *
     * @param  list<string>  $errors
     */
    #[DataProvider('analysisErrorsWithinTheBoundProvider')]
    public function test_quotes_an_analysis_error_within_the_bound_unchanged(array $errors, string $expected): void
    {
        $result = $this->analyzeIssues([], [], $errors);

        $this->assertError($result);
        $this->assertSame($expected, $result->getMessage());
    }

    /**
     * @return array<string, array{list<string>, string}>
     */
    public static function analysisErrorsWithinTheBoundProvider(): array
    {
        $atTheBound = 'Internal error: '.str_repeat('x', 500 - strlen('Internal error: '));
        $multiLine = "Internal error: child process died.\nRun PHPStan with -v option and post the stack trace.";

        return [
            'short' => [
                ['Internal error: child process ran out of memory.'],
                'PHPStan reported 1 analysis error(s): Internal error: child process ran out of memory.',
            ],
            'multi-line' => [
                [$multiLine],
                'PHPStan reported 1 analysis error(s): '.$multiLine,
            ],
            'exactly at the bound' => [
                [$atTheBound],
                'PHPStan reported 1 analysis error(s): '.$atTheBound,
            ],
        ];
    }

    public function test_keeps_the_severity_result_when_analysis_errors_accompany_file_issues(): void
    {
        $result = $this->analyzeIssues(
            [['identifier' => 'variable.undefined', 'message' => 'Undefined variable: $missing']],
            [],
            ['Internal error: child process ran out of memory.']
        );

        // The file issue still drives the status, so a partial run is not downgraded from
        // failed to error and its findings are not thrown away.
        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertStringContainsString('Found 1 PHPStan issue(s)', $result->getMessage());
        $this->assertStringContainsString('1 analysis error(s)', $result->getMessage());
        $this->assertStringContainsString('child process ran out of memory', $result->getMessage());
        $this->assertSame(
            ['Internal error: child process ran out of memory.'],
            $result->getMetadata()['analysis_errors']
        );
    }

    public function test_analysis_errors_do_not_upgrade_a_warning_to_a_failure(): void
    {
        $result = $this->analyzeIssues(
            [['message' => 'If condition is always true.']],
            [],
            ['Ignored error pattern #Never matched# was not matched in reported errors.']
        );

        $this->assertWarning($result);
        $this->assertStringContainsString('1 analysis error(s)', $result->getMessage());
    }

    public function test_passes_and_omits_analysis_error_metadata_when_phpstan_is_clean(): void
    {
        $result = $this->analyzeIssues([]);

        $this->assertPassed($result);
        $this->assertSame('No PHPStan issues detected', $result->getMessage());
        $this->assertArrayNotHasKey('analysis_errors', $result->getMetadata());
    }

    public function test_omits_analysis_error_metadata_when_only_file_issues_are_found(): void
    {
        $result = $this->analyzeIssues([
            ['identifier' => 'variable.undefined', 'message' => 'Undefined variable: $missing'],
        ]);

        $this->assertFailed($result);
        $this->assertSame('Found 1 PHPStan issue(s)', $result->getMessage());
        $this->assertArrayNotHasKey('analysis_errors', $result->getMetadata());
    }

    public function test_reports_an_error_when_phpstan_crashes_without_emitting_json(): void
    {
        $result = $this->analyzeUnparseableOutput(
            '',
            'PHP Fatal error:  Allowed memory size of 134217728 bytes exhausted',
            1
        );

        $this->assertError($result);
        $this->assertStringContainsString('PHPStan produced no analysable output', $result->getMessage());
        $this->assertStringContainsString('exit code 1', $result->getMessage());
        $this->assertStringContainsString('Allowed memory size', $result->getMessage());
    }

    public function test_reports_an_error_when_phpstan_prints_something_other_than_json(): void
    {
        $result = $this->analyzeUnparseableOutput('Xdebug: [Step Debug] Could not connect', '', 0);

        $this->assertError($result);
        $this->assertStringContainsString('PHPStan produced no analysable output', $result->getMessage());
        $this->assertStringContainsString('exit code 0', $result->getMessage());
    }

    public function test_reports_an_error_when_phpstan_prints_json_that_is_not_its_report(): void
    {
        // Decodes cleanly but has no files to read, which used to pass as a clean run.
        $result = $this->analyzeUnparseableOutput('{"tool":"analyser","result":"passed","errors":0}', '', 0);

        $this->assertError($result);
        $this->assertStringContainsString('not a PHPStan report', $result->getMessage());
        $this->assertStringContainsString('"result":"passed"', $result->getMessage());
    }

    public function test_appends_the_phpstan_tip_to_the_recommendation(): void
    {
        $result = $this->analyzeIssues([
            [
                'identifier' => 'class.notFound',
                'message' => 'Instantiated class App\Nope not found.',
                'tip' => 'Learn more at https://phpstan.org/user-guide/discovering-symbols',
            ],
        ]);

        $issues = $result->getIssues();

        $this->assertCount(1, $issues);
        $this->assertStringContainsString('PHPStan tip: Learn more at', $issues[0]->recommendation);
        $this->assertSame('class.notFound', $issues[0]->metadata['phpstan_identifier']);
    }

    public function test_a_parse_error_is_a_critical_compile_error_that_marks_the_run_incomplete(): void
    {
        // PHPStan reports a file it cannot parse and drops every other file's findings,
        // so this one row stands in for a whole project that was never analysed.
        $result = $this->analyzeIssues([
            [
                'identifier' => 'phpstan.parse',
                'message' => 'Cannot use Vendor\Second\Widget as Widget because the name is already in use on line 4',
                'line' => 4,
            ],
        ]);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('Compile Errors detected', $result);
        $this->assertSame(Severity::Critical, $result->getIssues()[0]->severity);
        $this->assertStringContainsString(
            'PHPStan stopped at file(s) it could not process, so the rest of the project was not analysed: app/Services/ExampleService.php:4',
            $result->getMessage()
        );
        $this->assertSame(['app/Services/ExampleService.php:4'], $result->getMetadata()['stopped_at']);
        $this->assertSame(1, $result->getMetadata()['issues_by_category']['compile-errors']);
        $this->assertStringContainsString('PHPStan stopped analysing', $result->getIssues()[0]->recommendation);
    }

    public function test_routes_compile_time_fatals_to_compile_errors(): void
    {
        $rows = [
            ['class.nameInUse', 'Cannot declare class App\Services\Widget because the name is already in use.'],
            ['interface.nameInUse', 'Cannot declare interface App\Services\Widget because the name is already in use.'],
            ['use.nameInUse', 'Cannot use Vendor\Widget as Widget because the name is already in use.'],
            ['class.duplicateMethod', 'Cannot redeclare method App\Services\ExampleService::run().'],
            ['trait.duplicateProperty', 'Cannot redeclare property App\Services\Helpers::$name.'],
            ['class.duplicateConstant', 'Cannot redeclare constant App\Services\ExampleService::LIMIT.'],
            ['enum.duplicateEnumCase', 'Cannot redeclare enum case App\Enums\Status::Open.'],
            ['parameter.duplicate', 'Redefinition of parameter $name.'],
            ['closure.useDuplicate', 'Cannot use lexical variable $name since a parameter with the same name already exists.'],
        ];

        foreach ($rows as [$identifier, $message]) {
            $result = $this->analyzeIssues([
                ['identifier' => $identifier, 'message' => $message],
            ]);

            $this->assertHasIssueContaining('Compile Errors detected', $result);
            $this->assertSame(Severity::Critical, $result->getIssues()[0]->severity, $identifier);
            $this->assertStringContainsString('PHP will refuse to load this file', $result->getIssues()[0]->recommendation);
        }
    }

    public function test_the_identifier_alone_routes_compile_errors(): void
    {
        // Messages chosen to match no category pattern, so each identifier entry is the
        // only thing that can place its error. A parse error's wording is open-ended:
        // php-parser reports invalid names and modifiers under the same identifier.
        $rows = [
            'phpstan.parse' => "'\\self' is an invalid class name on line 3",
            'class.nameInUse' => 'Declaration rejected.',
            'use.nameInUse' => 'Declaration rejected.',
            'class.duplicateMethod' => 'Declaration rejected.',
            'trait.duplicateProperty' => 'Declaration rejected.',
            'class.duplicateConstant' => 'Declaration rejected.',
            'enum.duplicateEnumCase' => 'Declaration rejected.',
            'parameter.duplicate' => 'Declaration rejected.',
            'closure.useDuplicate' => 'Declaration rejected.',
        ];

        foreach ($rows as $identifier => $message) {
            $result = $this->analyzeIssues([
                ['identifier' => $identifier, 'message' => $message],
            ]);

            $this->assertSame('Compile Errors detected', $result->getIssues()[0]->message ?? null, $identifier);
        }
    }

    public function test_a_compile_rule_error_does_not_mark_the_run_incomplete(): void
    {
        // Rule errors do not stop PHPStan, so the rest of the project was analysed.
        $result = $this->analyzeIssues([
            ['identifier' => 'class.duplicateMethod', 'message' => 'Cannot redeclare method App\Services\ExampleService::run().'],
        ]);

        $this->assertFailed($result);
        $this->assertStringNotContainsString('could not process', $result->getMessage());
        $this->assertArrayNotHasKey('stopped_at', $result->getMetadata());
        $this->assertStringNotContainsString('PHPStan stopped analysing', $result->getIssues()[0]->recommendation);
    }

    public function test_compile_errors_lead_the_report(): void
    {
        $result = $this->analyzeIssues([
            ['identifier' => 'variable.undefined', 'message' => 'Undefined variable: $missing'],
            ['identifier' => 'class.duplicateMethod', 'message' => 'Cannot redeclare method App\Services\ExampleService::run().'],
        ]);

        $this->assertSame('Compile Errors detected', $result->getIssues()[0]->message);
    }

    public function test_a_disabled_compile_category_does_not_pass_a_truncated_run(): void
    {
        $result = $this->analyzeIssues(
            [['identifier' => 'phpstan.parse', 'message' => 'Syntax error, unexpected EOF on line 7']],
            ['disabled_categories' => ['compile-errors']]
        );

        $this->assertError($result);
        $this->assertStringContainsString('could not process', $result->getMessage());
        $this->assertSame(['app/Services/ExampleService.php:7'], $result->getMetadata()['stopped_at']);
        $this->assertArrayNotHasKey('analysis_errors', $result->getMetadata());
    }

    public function test_describes_both_a_stopping_file_and_analysis_errors_when_nothing_is_reported(): void
    {
        $result = $this->analyzeIssues(
            [['identifier' => 'phpstan.parse', 'message' => 'Syntax error, unexpected EOF on line 7']],
            ['disabled_categories' => ['compile-errors']],
            ['Internal error: child process died.']
        );

        $this->assertError($result);
        $this->assertStringContainsString('could not process', $result->getMessage());
        $this->assertStringContainsString('child process died', $result->getMessage());
        $this->assertSame(['Internal error: child process died.'], $result->getMetadata()['analysis_errors']);
        $this->assertSame(['app/Services/ExampleService.php:7'], $result->getMetadata()['stopped_at']);
    }

    public function test_notes_a_stopping_file_and_analysis_errors_next_to_findings(): void
    {
        $result = $this->analyzeIssues(
            [['identifier' => 'phpstan.parse', 'message' => 'Syntax error, unexpected EOF on line 7']],
            [],
            ['Internal error: child process died.']
        );

        $this->assertFailed($result);
        $this->assertStringContainsString('so the rest of the project was not analysed', $result->getMessage());
        $this->assertStringContainsString('so these findings may be incomplete', $result->getMessage());

        $caveat = $this->assertErrorCaveat($result);
        $this->assertStringStartsWith('PHPStan stopped at file(s) it could not process', $caveat);
        $this->assertStringContainsString('. PHPStan also reported 1 analysis error(s)', $caveat);
    }

    public function test_marks_findings_next_to_an_analysis_error_with_an_error_caveat(): void
    {
        // Without findings this run is an error, so suppressing every finding must leave
        // one rather than a pass: the caveat carries the notice and that status.
        $result = $this->analyzeIssues(
            [['identifier' => 'variable.undefined', 'message' => 'Undefined variable: $example']],
            [],
            ['Internal error: synthetic worker crash.']
        );

        $caveat = $this->assertErrorCaveat($result);
        $this->assertStringStartsWith('PHPStan also reported 1 analysis error(s), so these findings may be incomplete: ', $caveat);
        $this->assertStringContainsString('synthetic worker crash', $caveat);
        $this->assertSame(['Internal error: synthetic worker crash.'], $result->getMetadata()['analysis_errors']);
    }

    public function test_marks_findings_next_to_a_stopping_file_with_an_error_caveat(): void
    {
        $result = $this->analyzeIssues([
            ['identifier' => 'variable.undefined', 'message' => 'Undefined variable: $example', 'line' => 5],
            ['identifier' => 'phpstan.parse', 'message' => 'Syntax error, unexpected EOF on line 7'],
        ]);

        $caveat = $this->assertErrorCaveat($result);
        $this->assertSame(
            'PHPStan stopped at file(s) it could not process, so the rest of the project was not analysed: app/Services/ExampleService.php:7',
            $caveat
        );
        $this->assertSame(['app/Services/ExampleService.php:7'], $result->getMetadata()['stopped_at']);
    }

    public function test_a_complete_run_with_findings_carries_no_caveat(): void
    {
        $result = $this->analyzeIssues([
            ['identifier' => 'variable.undefined', 'message' => 'Undefined variable: $example'],
        ]);

        $this->assertArrayNotHasKey(ResultCaveat::METADATA_KEY, $result->getMetadata());
    }

    public function test_suppressing_every_finding_next_to_an_analysis_error_leaves_an_error(): void
    {
        $result = $this->analyzeIssues(
            [['identifier' => 'variable.undefined', 'message' => 'Undefined variable: $example']],
            [],
            ['Internal error: synthetic worker crash.']
        );
        $this->assertInstanceOf(AnalysisResult::class, $result);
        $caveat = $result->getMetadata()[ResultCaveat::METADATA_KEY] ?? null;
        $this->assertIsString($caveat);

        config(['shieldci.ignore_errors' => ['phpstan' => [['message_pattern' => '*']]]]);

        $filter = new \ReflectionMethod(AnalyzeCommand::class, 'filterSingleResultAgainstIgnoreErrors');
        $filter->setAccessible(true);
        $filtered = $filter->invoke($this->app?->make(AnalyzeCommand::class), $result);
        $this->assertInstanceOf(FilterResult::class, $filtered);

        $this->assertSame(Status::Error, $filtered->result->getStatus());
        $this->assertSame('All issues are ignored via config ('.$caveat.')', $filtered->result->getMessage());
        $this->assertSame([], $filtered->result->getIssues());
    }

    /**
     * Assert the result records its incomplete-run notice as an Error caveat, and that the
     * notice is the tail of the summary. Returns the caveat text.
     */
    private function assertErrorCaveat(ResultInterface $result): string
    {
        $metadata = $result->getMetadata();
        $caveat = $metadata[ResultCaveat::METADATA_KEY] ?? null;

        $this->assertIsString($caveat);
        $this->assertStringEndsWith('. '.$caveat, $result->getMessage());
        $this->assertSame(Status::Error, ResultCaveat::from($metadata)?->status);

        return $caveat;
    }

    public function test_names_a_file_with_several_parse_errors_once(): void
    {
        // php-parser recovers and keeps reporting, so one broken file can carry several
        // parse errors. They are still one file PHPStan stopped at.
        $issues = [];

        foreach ([2, 3, 5] as $line) {
            $issues[] = ['identifier' => 'phpstan.parse', 'message' => "Syntax error, unexpected ';' on line {$line}", 'line' => $line];
        }

        $result = $this->analyzeIssues($issues);

        $this->assertIssueCount(3, $result);
        $this->assertStringContainsString('PHPStan stopped at file(s) it could not process', $result->getMessage());
        $this->assertSame(['app/Services/ExampleService.php:2'], $result->getMetadata()['stopped_at']);
    }

    public function test_a_reflection_error_marks_the_run_incomplete(): void
    {
        // A circular class hierarchy or an undiscoverable symbol stops PHPStan the same
        // way a parse error does, but says nothing about whether PHP can compile the file,
        // so it keeps its Other category. PHPStan gives it no line. The row is graded
        // Critical rather than Other's Medium: it stands in for every finding PHPStan
        // dropped, and disabling Other turns the same run into an error.
        $result = $this->analyzeIssues([
            ['identifier' => 'phpstan.reflection', 'message' => 'Reflection error: Circular reference to class "App\Services\ExampleService"', 'line' => 0],
        ]);

        $this->assertFailed($result);
        $this->assertSame('Other PHPStan Issues detected', $result->getIssues()[0]->message);
        $this->assertSame(Severity::Critical, $result->getIssues()[0]->severity);
        $this->assertStringContainsString(
            'PHPStan stopped analysing at this file, so the rest of the project was not checked; run ShieldCI again once PHPStan can load it.',
            $result->getIssues()[0]->recommendation
        );
        $this->assertStringNotContainsString('once it parses', $result->getIssues()[0]->recommendation);
        $this->assertStringContainsString(
            'PHPStan stopped at file(s) it could not process, so the rest of the project was not analysed: app/Services/ExampleService.php',
            $result->getMessage()
        );
        $this->assertStringNotContainsString('ExampleService.php:', $result->getMessage());
        $this->assertSame(['app/Services/ExampleService.php'], $result->getMetadata()['stopped_at']);
    }

    public function test_a_reflection_error_routed_by_its_message_still_explains_its_grade(): void
    {
        // A reflection row has no identifier mapping, so its message decides the category.
        // When the message matches another category's patterns, the row is still graded
        // Critical, and both the keyword and the generic recommendation have to say why.
        $result = $this->analyzeIssues([
            ['identifier' => 'phpstan.reflection', 'message' => 'Reflection error: class App\Legacy\Widget is deprecated.', 'line' => 0],
            ['identifier' => 'phpstan.reflection', 'message' => 'Reflection error: App\Legacy\Gadget is deprecated.', 'line' => 0],
        ]);

        $this->assertIssueCount(2, $result);

        foreach ($result->getIssues() as $issue) {
            $this->assertSame('Deprecated Code detected', $issue->message);
            $this->assertSame(Severity::Critical, $issue->severity);
            $this->assertStringContainsString(
                'PHPStan stopped analysing at this file, so the rest of the project was not checked; run ShieldCI again once PHPStan can load it. PHPStan message: ',
                $issue->recommendation
            );
        }

        $this->assertStringStartsWith('Replace deprecated class/interface', $result->getIssues()[0]->recommendation);
        $this->assertStringStartsWith('Fix the Deprecated Code detected by PHPStan.', $result->getIssues()[1]->recommendation);
    }

    public function test_an_ordinary_keyword_row_gets_no_run_stopped_notice(): void
    {
        $result = $this->analyzeIssues([
            ['identifier' => 'method.deprecated', 'message' => 'Call to deprecated method run() of class App\Legacy\Widget.'],
        ]);

        $this->assertStringNotContainsString('PHPStan stopped analysing', $result->getIssues()[0]->recommendation);
    }

    public function test_an_ordinary_other_row_keeps_its_medium_grade(): void
    {
        // The floor follows the identifier, not the category: an error ShieldCI cannot
        // classify did not stop the run.
        $result = $this->analyzeIssues([
            ['identifier' => 'custom.rule', 'message' => 'Something only a custom rule reports.'],
        ]);

        $this->assertWarning($result);
        $this->assertSame('Other PHPStan Issues detected', $result->getIssues()[0]->message);
        $this->assertSame(Severity::Medium, $result->getIssues()[0]->severity);
        $this->assertStringNotContainsString('PHPStan stopped analysing', $result->getIssues()[0]->recommendation);
    }

    public function test_a_run_stopped_by_a_reflection_error_fails_the_build_at_the_default_fail_on(): void
    {
        $this->assertSame(1, $this->exitCodeFor(
            [['identifier' => 'phpstan.reflection', 'message' => 'Reflection error: App\Missing not found.', 'line' => 0]],
            [],
            ['shieldci.fail_on' => 'high']
        ));
    }

    public function test_a_run_stopped_by_a_reflection_error_fails_the_build_at_fail_on_critical(): void
    {
        // Disabling Other makes the same run an error, which fails at every threshold.
        // Enabling it must not grade the run more leniently than that.
        $this->assertSame(1, $this->exitCodeFor(
            [['identifier' => 'phpstan.reflection', 'message' => 'Reflection error: App\Missing not found.', 'line' => 0]],
            [],
            ['shieldci.fail_on' => 'critical']
        ));

        $this->assertSame(1, $this->exitCodeFor(
            [['identifier' => 'phpstan.reflection', 'message' => 'Reflection error: App\Missing not found.', 'line' => 0]],
            ['disabled_categories' => ['other']],
            ['shieldci.fail_on' => 'critical']
        ));
    }

    public function test_ignoring_one_reflection_row_still_fails_the_build(): void
    {
        // Suppression downgrades a failed result to a warning once no High or Critical
        // row remains, so the row left behind has to carry the grade itself.
        $this->assertSame(1, $this->exitCodeFor(
            [
                ['identifier' => 'phpstan.reflection', 'message' => 'Reflection error: App\Missing not found.', 'line' => 0],
                ['identifier' => 'phpstan.reflection', 'message' => 'Reflection error: App\Absent not found.', 'line' => 0],
            ],
            [],
            [
                'shieldci.fail_on' => 'high',
                'shieldci.ignore_errors' => ['phpstan' => [['message_pattern' => '*App\Missing not found*']]],
            ]
        ));
    }

    public function test_a_disabled_other_category_does_not_pass_a_run_stopped_by_a_reflection_error(): void
    {
        $result = $this->analyzeIssues(
            [['identifier' => 'phpstan.reflection', 'message' => 'Reflection error: App\Missing not found.', 'line' => 0]],
            ['disabled_categories' => ['other']]
        );

        $this->assertError($result);
        $this->assertStringContainsString('could not process', $result->getMessage());
        $this->assertSame(['app/Services/ExampleService.php'], $result->getMetadata()['stopped_at']);
    }

    public function test_routes_every_used_void_result_to_one_high_category(): void
    {
        // One condition, however it is written: the value read is always null. Worth
        // fixing, but never fatal at runtime, so none of these may grade Critical.
        $rows = [
            'function.void' => 'Result of function App\Services\reset_state (void) is used.',
            'method.void' => 'Result of method App\Services\ExampleService::run() (void) is used.',
            'staticMethod.void' => 'Result of static method App\Services\ExampleService::boot() (void) is used.',
            'callable.void' => 'Result of closure (void) is used.',
            'match.void' => 'Result of match expression (void) is used.',
            'generator.void' => 'Result of yield from (void) is used.',
        ];

        foreach ($rows as $identifier => $message) {
            $result = $this->analyzeIssues([
                ['identifier' => $identifier, 'message' => $message],
            ]);

            $issue = $result->getIssues()[0];

            $this->assertSame('Used Void Results detected', $issue->message, $identifier);
            $this->assertSame(Severity::High, $issue->severity, $identifier);
            $this->assertStringContainsString('is always null', $issue->recommendation, $identifier);
            $this->assertFailed($result);
        }
    }

    public function test_a_used_void_result_grades_the_same_for_a_function_and_a_method(): void
    {
        $result = $this->analyzeIssues([
            ['identifier' => 'function.void', 'message' => 'Result of function App\Services\reset_state (void) is used.'],
            ['identifier' => 'method.void', 'message' => 'Result of method App\Services\ExampleService::run() (void) is used.'],
        ]);

        $severities = array_map(fn ($issue) => $issue->severity, $result->getIssues());

        $this->assertSame([Severity::High, Severity::High], $severities);
    }

    public function test_the_identifier_alone_routes_used_void_results(): void
    {
        // A message no category pattern matches, so each identifier entry is the only
        // thing that can place its error.
        foreach (['function.void', 'method.void', 'staticMethod.void', 'callable.void', 'match.void', 'generator.void'] as $identifier) {
            $result = $this->analyzeIssues([
                ['identifier' => $identifier, 'message' => 'Value discarded.'],
            ]);

            $this->assertSame('Used Void Results detected', $result->getIssues()[0]->message ?? null, $identifier);
        }
    }

    public function test_other_void_identifiers_are_not_used_void_results(): void
    {
        // Same ".void" suffix, different conditions: returning a value from a void
        // method, a (void) cast inside an expression, and a contradicted @throws void.
        $rows = [
            'return.void' => 'Method App\Services\ExampleService::run() with return type void returns int but should not return anything.',
            'cast.void' => 'The (void) cast cannot be used within an expression.',
            'throws.void' => 'Method App\Services\ExampleService::run() throws exception RuntimeException but the PHPDoc contains @throws void.',
        ];

        foreach ($rows as $identifier => $message) {
            $result = $this->analyzeIssues([
                ['identifier' => $identifier, 'message' => $message],
            ]);

            $this->assertNotSame('Used Void Results detected', $result->getIssues()[0]->message ?? null, $identifier);
        }
    }

    public function test_used_void_results_stay_active_when_categories_are_pinned(): void
    {
        // A list pinned before the category existed held these rows under Invalid
        // Method Calls; pinning must not make them disappear.
        $result = $this->analyzeIssues(
            [['identifier' => 'method.void', 'message' => 'Result of method App\Services\ExampleService::run() (void) is used.']],
            ['categories' => ['invalid-method-calls']]
        );

        $this->assertSame('Used Void Results detected', $result->getIssues()[0]->message ?? null);
    }

    public function test_used_void_results_can_be_disabled(): void
    {
        $result = $this->analyzeIssues(
            [['identifier' => 'method.void', 'message' => 'Result of method App\Services\ExampleService::run() (void) is used.']],
            ['disabled_categories' => ['used-void-result']]
        );

        $this->assertPassed($result);
    }

    public function test_identifier_and_pattern_paths_agree(): void
    {
        $rows = [
            ['method.notFound', 'Call to an undefined method App\Services\ExampleService::missing().', 'Invalid Method Calls'],
            ['variable.undefined', 'Undefined variable: $missing', 'Undefined Variables'],
            ['return.missing', 'Method App\Services\ExampleService::run() should return string but return statement is missing.', 'Missing Return Statements'],
            ['class.notFound', 'Instantiated class App\Nope not found.', 'Invalid Imports'],
            ['property.notFound', 'Access to an undefined property App\Services\ExampleService::$name.', 'Invalid Property Access'],
            ['larastan.relationExistence', "Relation 'widgets' is not found in App\Models\Team model.", 'Missing Model Relations'],
            ['phpstan.parse', "Syntax error, unexpected '}', expecting T_VARIABLE on line 7", 'Compile Errors'],
            ['phpstan.parse', 'Cannot use Vendor\Second\Widget as Widget because the name is already in use on line 4', 'Compile Errors'],
            ['class.nameInUse', 'Cannot declare class App\Services\Widget because the name is already in use.', 'Compile Errors'],
            ['class.duplicateMethod', 'Cannot redeclare method App\Services\ExampleService::run().', 'Compile Errors'],
            ['parameter.duplicate', 'Redefinition of parameter $name.', 'Compile Errors'],
            ['closure.useDuplicate', 'Cannot use lexical variable $name since a parameter with the same name already exists.', 'Compile Errors'],
            ['function.void', 'Result of function App\Services\reset_state (void) is used.', 'Used Void Results'],
            ['method.void', 'Result of method App\Services\ExampleService::run() (void) is used.', 'Used Void Results'],
            ['staticMethod.void', 'Result of static method App\Services\ExampleService::boot() (void) is used.', 'Used Void Results'],
            ['callable.void', 'Result of closure (void) is used.', 'Used Void Results'],
            ['match.void', 'Result of match expression (void) is used.', 'Used Void Results'],
            ['generator.void', 'Result of yield (void) is used.', 'Used Void Results'],
        ];

        foreach ($rows as [$identifier, $message, $expectedCategory]) {
            $withIdentifier = $this->analyzeIssues([
                ['identifier' => $identifier, 'message' => $message],
            ]);

            $withoutIdentifier = $this->analyzeIssues([
                ['message' => $message],
            ]);

            $this->assertHasIssueContaining($expectedCategory, $withIdentifier);
            $this->assertHasIssueContaining($expectedCategory, $withoutIdentifier);
        }
    }

    /**
     * @dataProvider excludePatternProvider
     */
    #[DataProvider('excludePatternProvider')]
    public function test_leaves_out_findings_in_excluded_files(string $pattern): void
    {
        // The regression test for #657: PHPStan analyses the configured paths whole, so
        // excluded_paths has to be applied to what it reports, as every file analyzer does.
        $result = $this->analyzeWithExcludePatterns([$pattern], [
            ['file' => 'app/Legacy/Report.php', 'identifier' => 'variable.undefined', 'message' => 'Undefined variable: $total'],
            ['file' => 'app/Legacy/Report.php', 'identifier' => 'method.notFound', 'message' => 'Call to an undefined method App\Legacy\Report::render().'],
            ['file' => 'app/Services/ExampleService.php', 'identifier' => 'variable.undefined', 'message' => 'Undefined variable: $count'],
        ]);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame(1, $result->getMetadata()['total_issues']);
        $this->assertSame(1, $result->getMetadata()['issues_by_category']['undefined-variable']);
        $this->assertArrayNotHasKey('invalid-method-calls', $result->getMetadata()['issues_by_category']);
        $this->assertSame('Undefined variable: $count', $result->getIssues()[0]->metadata['phpstan_message']);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function excludePatternProvider(): array
    {
        return [
            'relative wildcard' => ['app/Legacy/*'],
            'exact relative file' => ['app/Legacy/Report.php'],
            'absolute-path wildcard' => ['*/Legacy/*'],
        ];
    }

    public function test_passes_when_every_finding_is_in_an_excluded_file(): void
    {
        $result = $this->analyzeWithExcludePatterns(['app/Legacy/*'], [
            ['file' => 'app/Legacy/Report.php', 'identifier' => 'variable.undefined', 'message' => 'Undefined variable: $total'],
            ['file' => 'app/Legacy/FormatsTotals.php (in context of class App\Services\ExampleService)', 'identifier' => 'method.notFound', 'message' => 'Call to an undefined method App\Services\ExampleService::format().'],
        ]);

        $this->assertPassed($result);
    }

    public function test_a_stopping_error_in_an_excluded_file_still_marks_the_run_incomplete(): void
    {
        // The exclusion hides the file's findings, not the fact that PHPStan stopped there
        // and dropped every other file's.
        $result = $this->analyzeWithExcludePatterns(['app/Legacy/*'], [
            ['file' => 'app/Legacy/Report.php', 'identifier' => 'phpstan.parse', 'message' => 'Syntax error, unexpected \'}\' on line 4', 'line' => 4],
        ]);

        $this->assertError($result);
        $this->assertSame(['app/Legacy/Report.php:4'], $result->getMetadata()['stopped_at']);
    }

    /**
     * @dataProvider coveringExcludePatternProvider
     */
    #[DataProvider('coveringExcludePatternProvider')]
    public function test_an_explicit_phpstan_path_outranks_an_exclude_pattern_covering_it(string $pattern): void
    {
        // Pointing PHPStan at tests/ on purpose must not be emptied by the shipped 'tests/*'.
        $result = $this->analyzeWithExcludePatterns(
            ['vendor/*', 'node_modules/*', 'storage/*', 'bootstrap/cache/*', $pattern],
            [['file' => 'tests/Feature/ExampleTest.php', 'identifier' => 'variable.undefined', 'message' => 'Undefined variable: $response']],
            ['paths' => ['tests']]
        );

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function coveringExcludePatternProvider(): array
    {
        return [
            'directory wildcard' => ['tests/*'],
            'the path itself' => ['tests'],
            'absolute-path wildcard' => ['*/tests/*'],
        ];
    }

    public function test_an_exclude_pattern_inside_an_explicit_phpstan_path_still_applies(): void
    {
        $result = $this->analyzeWithExcludePatterns(['app/Legacy/*'], [
            ['file' => 'app/Legacy/Report.php', 'identifier' => 'variable.undefined', 'message' => 'Undefined variable: $total'],
            ['file' => 'app/Services/ExampleService.php', 'identifier' => 'variable.undefined', 'message' => 'Undefined variable: $count'],
        ], ['paths' => ['app']]);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame('Undefined variable: $count', $result->getIssues()[0]->metadata['phpstan_message']);
    }

    public function test_an_explicit_path_waives_a_covering_pattern_only_beneath_itself(): void
    {
        $result = $this->analyzeWithExcludePatterns(['tests/*', 'app/Legacy/*'], [
            ['file' => 'tests/Feature/ExampleTest.php', 'identifier' => 'variable.undefined', 'message' => 'Undefined variable: $response'],
            ['file' => 'app/Legacy/Report.php', 'identifier' => 'variable.undefined', 'message' => 'Undefined variable: $total'],
        ], ['paths' => ['./tests/', 'app']]);

        $this->assertIssueCount(1, $result);
        $this->assertSame('Undefined variable: $response', $result->getIssues()[0]->metadata['phpstan_message']);
    }

    public function test_an_exclude_pattern_covering_a_shared_path_still_applies(): void
    {
        // Without a phpstan-only path list, excluded_paths applies as it does everywhere.
        $result = $this->analyzeWithExcludePatterns(['tests/*'], [
            ['file' => 'tests/Feature/ExampleTest.php', 'identifier' => 'variable.undefined', 'message' => 'Undefined variable: $response'],
        ], ['paths' => []]);

        $this->assertPassed($result);
    }

    public function test_the_project_root_as_an_explicit_path_waives_no_exclude_pattern(): void
    {
        // '.' names the whole project; a pattern that covers it is not waived for every file,
        // so nothing is left for PHPStan to analyse.
        $result = $this->analyzeWithExcludePatterns(['*'], [
            ['file' => 'tests/Feature/ExampleTest.php', 'identifier' => 'variable.undefined', 'message' => 'Undefined variable: $response'],
        ], ['paths' => ['.']]);

        $this->assertSkipped($result);
    }

    public function test_an_unparseable_file_in_an_excluded_directory_does_not_stop_the_run(): void
    {
        // #659: PHPStan stops at a file it cannot parse and drops every other file's
        // findings, so an excluded file has to be kept out of the run, not just the report.
        $result = $this->analyzeRealProjectWithArchive(
            ['app/Archive/Damaged.php' => "<?php\n\nclass Damaged {\n"],
            ['app/Archive/*']
        );

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame(['undefined-variable' => 1], $result->getMetadata()['issues_by_category']);
        $this->assertArrayNotHasKey('stopped_at', $result->getMetadata());
    }

    public function test_an_unparseable_file_in_an_excluded_subdirectory_does_not_stop_the_run(): void
    {
        $result = $this->analyzeRealProjectWithArchive(
            [
                'app/Archive/Imports/Damaged.php' => "<?php\n\nclass Damaged {\n",
                'app/Archive/Kept.php' => "<?php\n\nnamespace App\\Archive;\n\nclass Kept\n{\n    public function total(): int\n    {\n        return \$sum;\n    }\n}\n",
            ],
            ['app/Archive/Imports/*']
        );

        $this->assertFailed($result);
        $this->assertIssueCount(2, $result);
        $this->assertArrayNotHasKey('stopped_at', $result->getMetadata());
    }

    public function test_reports_the_finding_from_a_real_run_with_an_exclude_pattern_and_nothing_to_exclude(): void
    {
        // Control for the two above: the true positive they assert, without the damaged file.
        $result = $this->analyzeRealProjectWithArchive([], ['app/Archive/*']);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame(['undefined-variable' => 1], $result->getMetadata()['issues_by_category']);
    }

    public function test_an_unparseable_file_that_is_not_excluded_still_stops_the_run(): void
    {
        // Control: narrowing must not hide a damaged file the project still analyses.
        $result = $this->analyzeRealProjectWithArchive(
            ['app/Archive/Damaged.php' => "<?php\n\nclass Damaged {\n"],
            ['app/Elsewhere/*']
        );

        $this->assertFailed($result);
        // PHPStan names the file by its real path, and the temp directory sits behind a symlink on macOS.
        $stoppedAt = $result->getMetadata()['stopped_at'][0];
        $this->assertIsString($stoppedAt);
        $this->assertStringEndsWith('app/Archive/Damaged.php:4', $stoppedAt);
    }

    public function test_an_explicit_phpstan_path_is_analysed_under_an_exclude_pattern_covering_it(): void
    {
        $result = $this->analyzeRealProjectWithArchive(
            ['tests/Feature/LedgerTest.php' => "<?php\n\nnamespace Tests\\Feature;\n\nclass LedgerTest\n{\n    public function total(): int\n    {\n        return \$balance;\n    }\n}\n"],
            ['tests/*'],
            ['tests']
        );

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame('Undefined variable: $balance', $result->getIssues()[0]->metadata['phpstan_message']);
    }

    public function test_skips_without_running_phpstan_when_every_analysed_path_is_excluded(): void
    {
        $tempDir = $this->createTempDirectory([
            'app/Services/ExampleService.php' => "<?php\n\nnamespace App\\Services;\n\nclass ExampleService {}\n",
        ]);
        $ranMarker = $tempDir.'/phpstan-ran.txt';
        $this->writePHPStanStub($tempDir, sprintf(
            "file_put_contents(%s, 'ran');\necho '{\"totals\":{\"errors\":0,\"file_errors\":0},\"files\":{},\"errors\":[]}';\n",
            var_export($ranMarker, true)
        ));

        $analyzer = $this->createAnalyzer(['paths' => []]);
        $this->assertInstanceOf(PHPStanAnalyzer::class, $analyzer);
        $analyzer->setBasePath($tempDir);
        $analyzer->setExcludePatterns(['app/*']);

        $result = $analyzer->analyze();

        $this->assertSkipped($result);
        $this->assertStringContainsString('excluded_paths', $result->getMessage());
        $this->assertFileDoesNotExist($ranMarker);
    }

    public function test_hands_phpstan_the_configured_paths_and_excludes_beneath_them_in_its_config(): void
    {
        // R3: argv carries the configured paths as master did, however many files are
        // excluded, so a large directory cannot overflow the command line.
        $files = ['app/Archive/Damaged.php' => "<?php\n"];

        for ($i = 0; $i < 300; $i++) {
            $files[sprintf('app/Ledgers/Ledger%03d.php', $i)] = "<?php\n";
        }

        $files['app/Ledgers/Draft.php'] = "<?php\n";

        $arguments = $this->analyzeWithRecordedPhpstanArguments(
            ['analyzers' => ['reliability' => ['phpstan' => ['paths' => ['app']]]]],
            $files,
            ['app/Archive/*', 'app/Ledgers/Draft.php']
        );

        $paths = array_values(array_filter($arguments, static fn (string $argument): bool => ! str_starts_with($argument, '-') && $argument !== 'analyse'));
        $realBase = (string) realpath($this->recordedBasePath);

        $this->assertSame(['app'], $paths);
        $this->assertStringContainsString(
            "    excludePaths:\n        analyse:\n            - '{$realBase}/app/Archive/*'\n            - '{$realBase}/app/Ledgers/Draft.php'",
            $this->recordedConfig
        );
    }

    public function test_excludes_only_blade_templates_when_nothing_else_is_excluded(): void
    {
        $this->analyzeWithRecordedPhpstanArguments(
            ['analyzers' => ['reliability' => ['phpstan' => ['paths' => ['app']]]]],
            [],
            ['app/Archive/*']
        );

        $this->assertStringEndsWith("    excludePaths:\n        analyse:\n            - '*.blade.php'", $this->recordedConfig);
    }

    public function test_analyses_a_projects_extra_file_extensions_beside_an_excluded_directory(): void
    {
        // Only the project's fileExtensions say what PHPStan will find, so a directory holding
        // no .php file outside its excludes is still analysed.
        $result = $this->analyzeRealProjectWithArchive([
            'phpstan.neon' => "parameters:\n    fileExtensions:\n        - php\n        - inc\n",
            'lib/report.inc' => "<?php\n\nfunction ledger_report(): int\n{\n    return \$missing;\n}\n",
            'lib/Archive/Dormant.php' => "<?php\n\nnamespace Lib\\Archive;\n\nclass Dormant {}\n",
        ], ['lib/Archive/*'], ['lib']);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame('Undefined variable: $missing', $result->getIssues()[0]->metadata['phpstan_message']);
    }

    public function test_skips_when_the_projects_own_excludes_leave_phpstan_nothing(): void
    {
        // Ours and the project's excludePaths together can leave no file, and PHPStan then
        // aborts with "No files found to analyse" rather than reporting a clean run.
        $result = $this->analyzeRealProjectWithArchive([
            'phpstan.neon' => "parameters:\n    excludePaths:\n        - app/Services\n",
            'app/Archive/Dormant.php' => "<?php\n\nnamespace App\\Archive;\n\nclass Dormant {}\n",
        ], ['app/Archive/*'], ['app'], true);

        $this->assertSkipped($result);
        $this->assertStringContainsString('excluded_paths', $result->getMessage());
    }

    public function test_excludes_a_directory_whose_name_phpstan_would_read_as_a_pattern(): void
    {
        $result = $this->analyzeRealProjectWithArchive(
            ['app/Legacy[1]/Damaged.php' => "<?php\n\nclass Damaged {\n"],
            ['app/Legacy[1]/*']
        );

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertArrayNotHasKey('stopped_at', $result->getMetadata());
    }

    public function test_keeps_the_findings_of_files_sharing_an_excluded_directorys_name(): void
    {
        // PHPStan 1.x matches a literal entry as a string prefix, so a directory entry without
        // a trailing separator also left out app/Models/User.php and app/Models/UserProfile/.
        $result = $this->analyzeRealProjectWithArchive([
            'app/Models/User/Legacy.php' => "<?php\n\nclass Damaged {\n",
            'app/Models/User.php' => "<?php\n\nfunction user_total(): int\n{\n    return \$gone;\n}\n",
            'app/Models/UserProfile/Profile.php' => "<?php\n\nfunction profile_total(): int\n{\n    return \$profile;\n}\n",
        ], ['app/Models/User/*']);

        $this->assertFailed($result);
        $this->assertIssueCount(3, $result);
        $this->assertArrayNotHasKey('stopped_at', $result->getMetadata());
    }

    public function test_excludes_a_directory_whose_name_ends_with_a_closing_bracket(): void
    {
        $result = $this->analyzeRealProjectWithArchive(
            ['app/v2]/Damaged.php' => "<?php\n\nclass Damaged {\n"],
            ['app/v2]/*']
        );

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertArrayNotHasKey('stopped_at', $result->getMetadata());
    }

    public function test_reports_an_error_when_phpstan_finds_no_file_and_nothing_was_excluded(): void
    {
        // Only an exclusion taken from shieldci.excluded_paths, or a Blade template left out,
        // turns PHPStan's "No files found to analyse" into a skip.
        $result = $this->inRealPHPStanProject(['app/notes.txt' => "notes\n"], function (string $tempDir): ResultInterface {
            $analyzer = $this->createAnalyzer(['paths' => ['app']]);
            $analyzer->setBasePath($tempDir);

            return $analyzer->analyze();
        });

        // PHPStan's own wording is not asserted: on 1.12 an "old version" banner fills the
        // quoted excerpt before it.
        $this->assertError($result);
        $this->assertStringContainsString('PHPStan produced no analysable output', $result->getMessage());
    }

    public function test_skips_when_every_analysed_file_is_a_blade_template(): void
    {
        $result = $this->inRealPHPStanProject(['resources/views/ledger.blade.php' => "<?php if ( ?>\n"], function (string $tempDir): ResultInterface {
            $analyzer = $this->createAnalyzer(['paths' => ['resources']]);
            $analyzer->setBasePath($tempDir);

            return $analyzer->analyze();
        });

        $this->assertSkipped($result);
        $this->assertStringContainsString('Blade templates', $result->getMessage());
        $this->assertStringNotContainsString('excluded_paths', $result->getMessage());
    }

    public function test_excludes_a_path_whose_name_neon_would_read_as_a_parameter(): void
    {
        $result = $this->analyzeRealProjectWithArchive(
            ['app/%legacy%/Damaged.php' => "<?php\n\nclass Damaged {\n"],
            ['app/%legacy%/*']
        );

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertArrayNotHasKey('stopped_at', $result->getMetadata());
    }

    public function test_excludes_a_shared_path_that_is_itself_an_excluded_file(): void
    {
        $result = $this->inRealPHPStanProject([
            'app/Services/LedgerService.php' => "<?php\n\nnamespace App\\Services;\n\nclass LedgerService\n{\n    public function total(): int\n    {\n        return \$sum;\n    }\n}\n",
            'app/legacy.php' => "<?php\n\nclass Damaged {\n",
        ], function (string $tempDir): ResultInterface {
            $analyzer = new PHPStanAnalyzer(new Repository(['shieldci' => [
                'paths' => ['analyze' => ['app/Services', 'app/legacy.php']],
            ]]));
            $analyzer->setBasePath($tempDir);
            $analyzer->setExcludePatterns(['app/legacy.php']);

            return $analyzer->analyze();
        });

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertArrayNotHasKey('stopped_at', $result->getMetadata());
    }

    public function test_keeps_a_projects_extra_file_extensions_under_an_exclude_pattern(): void
    {
        // R1: PHPStan walks the configured paths itself, so the project's fileExtensions apply.
        $result = $this->analyzeRealProjectWithArchive([
            'phpstan.neon' => "parameters:\n    fileExtensions:\n        - php\n        - inc\n",
            'app/report.inc' => "<?php\n\nfunction ledger_report(): int\n{\n    return \$missing;\n}\n",
            'app/Archive/Dormant.php' => "<?php\n\nnamespace App\\Archive;\n\nclass Dormant {}\n",
        ], ['app/Archive/*']);

        $this->assertFailed($result);
        $this->assertIssueCount(2, $result);
    }

    public function test_still_discovers_a_class_declared_in_an_excluded_file(): void
    {
        // R2: an excluded file is left out of the analysis, not out of discovery, so a class
        // declared there is still found without an autoloader.
        $result = $this->analyzeRealProjectWithArchive([
            'app/Archive/ArchivedRates.php' => "<?php\n\nnamespace App\\Archive;\n\nclass ArchivedRates\n{\n    public static function rate(): int\n    {\n        return 3;\n    }\n}\n",
            'app/Services/Billing.php' => "<?php\n\nnamespace App\\Services;\n\nuse App\\Archive\\ArchivedRates;\n\nclass Billing\n{\n    public function rate(): int\n    {\n        return ArchivedRates::rate();\n    }\n}\n",
        ], ['app/Archive/*']);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame(['undefined-variable' => 1], $result->getMetadata()['issues_by_category']);
    }

    public function test_an_unparseable_blade_template_does_not_stop_the_run_on_the_stock_paths(): void
    {
        // R4: shieldci.paths.analyze ships with resources/views, which holds Blade templates
        // rather than PHP classes; one whose PHP does not parse used to stop the whole run.
        $result = $this->inRealPHPStanProject([
            'app/Services/LedgerService.php' => "<?php\n\nnamespace App\\Services;\n\nclass LedgerService\n{\n    public function total(): int\n    {\n        return \$sum;\n    }\n}\n",
            'resources/views/ledger.blade.php' => "<?php if ( ?>\n",
            'config/ledger.php' => "<?php\n\nreturn [];\n",
            'database/seeders/LedgerSeeder.php' => "<?php\n\nnamespace Database\\Seeders;\n\nclass LedgerSeeder {}\n",
            'routes/web.php' => "<?php\n",
        ], function (string $tempDir): ResultInterface {
            $analyzer = new PHPStanAnalyzer(new Repository(['shieldci' => [
                'paths' => ['analyze' => AnalyzerManager::DEFAULT_ANALYZE_PATHS],
            ]]));
            $analyzer->setBasePath($tempDir);
            $analyzer->setExcludePatterns(['vendor/*', 'node_modules/*', 'storage/*', 'bootstrap/cache/*', 'tests/*']);

            return $analyzer->analyze();
        });

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertArrayNotHasKey('stopped_at', $result->getMetadata());
    }

    /**
     * @dataProvider projectExcludePathsProvider
     */
    #[DataProvider('projectExcludePathsProvider')]
    public function test_merges_with_the_projects_own_exclude_paths(string $neon): void
    {
        // The project's excludePaths still apply alongside ours, in either of PHPStan's forms.
        //
        // Run from the resolved path: the project's config is included by the base path as
        // given, so PHPStan anchors its relative entries there, while it finds files from the
        // resolved working directory. Behind a symlink (macOS's temp directory) the project's
        // own entries then match nothing, on master too, which is a separate defect from the
        // merge this test is about.
        $result = $this->analyzeRealProjectWithArchive([
            'phpstan.neon' => $neon,
            'app/Archive/Damaged.php' => "<?php\n\nclass Damaged {\n",
            'app/Scratch/Sketch.php' => "<?php\n\nnamespace App\\Scratch;\n\nclass Sketch\n{\n    public function total(): int\n    {\n        return \$draft;\n    }\n}\n",
        ], ['app/Archive/*'], ['app'], true);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame('Undefined variable: $sum', $result->getIssues()[0]->metadata['phpstan_message']);
        $this->assertArrayNotHasKey('stopped_at', $result->getMetadata());
    }

    /**
     * @return array<string, array{string}>
     */
    public static function projectExcludePathsProvider(): array
    {
        return [
            'list form' => ["parameters:\n    excludePaths:\n        - app/Scratch\n"],
            'structure form' => ["parameters:\n    excludePaths:\n        analyseAndScan:\n            - app/Scratch\n"],
        ];
    }

    public function test_excludes_a_path_whose_name_needs_quoting_in_neon(): void
    {
        // A space, a # (a NEON comment) and a quote all have to survive the generated config.
        $result = $this->analyzeRealProjectWithArchive([
            "app/Old #2's files/Damaged.php" => "<?php\n\nclass Damaged {\n",
        ], ["app/Old #2's files/*"]);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertArrayNotHasKey('stopped_at', $result->getMetadata());
    }

    public function test_issue_categories_declaration_is_internally_consistent(): void
    {
        $reflection = new \ReflectionClass(PHPStanAnalyzer::class);

        /** @var array<string, array<string, mixed>> $categories */
        $categories = $reflection->getConstant('ISSUE_CATEGORIES');

        $this->assertSame('other', array_key_last($categories));
        $this->assertSame([], $categories['other']['patterns']);

        foreach (['IDENTIFIER_MAP', 'IDENTIFIER_SUFFIX_MAP', 'IDENTIFIER_PREFIX_MAP'] as $mapName) {
            /** @var array<string, string> $map */
            $map = $reflection->getConstant($mapName);

            foreach ($map as $key => $category) {
                $this->assertArrayHasKey(
                    $category,
                    $categories,
                    sprintf('%s maps "%s" to unknown category "%s"', $mapName, $key, $category)
                );
            }
        }
    }

    /**
     * Run the analyzer through the real PHPStan over a project holding one undefined variable.
     *
     * @param  array<string, string>  $files  extra project files, path => contents
     * @param  array<int, string>  $excludePatterns
     * @param  array<int, string>  $paths  shieldci.analyzers.reliability.phpstan.paths
     * @param  bool  $resolvedBasePath  run from the project's resolved path rather than the one
     *                                  the system temp directory gives, which is a symlink on macOS
     */
    private function analyzeRealProjectWithArchive(array $files, array $excludePatterns, array $paths = ['app'], bool $resolvedBasePath = false): ResultInterface
    {
        return $this->inRealPHPStanProject(array_merge([
            'app/Services/LedgerService.php' => <<<'PHP'
            <?php

            namespace App\Services;

            class LedgerService
            {
                public function total(): int
                {
                    return $sum;
                }
            }
            PHP,
        ], $files), function (string $tempDir) use ($excludePatterns, $paths, $resolvedBasePath): ResultInterface {
            $analyzer = $this->createAnalyzer(['paths' => $paths]);
            $this->assertInstanceOf(PHPStanAnalyzer::class, $analyzer);
            $analyzer->setBasePath($resolvedBasePath ? (string) realpath($tempDir) : $tempDir);
            $analyzer->setExcludePatterns($excludePatterns);

            return $analyzer->analyze();
        });
    }

    /**
     * The analyzer, pointed at a project whose PHPStan reports the given errors.
     *
     * @param  array<array{message: string, line?: int, identifier?: string, tip?: string}>  $issues
     * @param  array<string, mixed>  $config
     * @param  array<string>  $analysisErrors  Errors PHPStan could not attach to a file
     */
    private function stubbedAnalyzer(array $issues, array $config = [], array $analysisErrors = []): AnalyzerInterface
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class ExampleService
{
    public function run(): void {}
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Services/ExampleService.php' => $code]);
        $filePath = $tempDir.'/app/Services/ExampleService.php';

        $prepared = [];

        foreach ($issues as $issue) {
            $issue['file'] = $filePath;
            $issue['line'] = $issue['line'] ?? 7;
            $prepared[] = $issue;
        }

        $this->writePHPStanStub($tempDir, $this->createMockPHPStanScript($prepared, $analysisErrors));

        $analyzer = $this->createAnalyzer($config);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        return $analyzer;
    }

    /**
     * Run the analyzer with exclude patterns against a report naming files by relative path.
     *
     * @param  array<int, string>  $patterns
     * @param  array<int, array{file: string, message: string, line?: int, identifier?: string}>  $issues
     * @param  array<string, mixed>  $config
     */
    private function analyzeWithExcludePatterns(array $patterns, array $issues, array $config = []): ResultInterface
    {
        $tempDir = $this->createTempDirectory([
            'app/Services/ExampleService.php' => "<?php\n\nnamespace App\\Services;\n\nclass ExampleService {}\n",
        ]);

        $prepared = [];

        foreach ($issues as $issue) {
            $issue['file'] = $tempDir.'/'.$issue['file'];
            $issue['line'] = $issue['line'] ?? 7;
            $prepared[] = $issue;
        }

        $this->writePHPStanStub($tempDir, $this->createMockPHPStanScript($prepared));

        $analyzer = $this->createAnalyzer($config);
        $this->assertInstanceOf(PHPStanAnalyzer::class, $analyzer);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);
        $analyzer->setExcludePatterns($patterns);

        return $analyzer->analyze();
    }

    /**
     * Run the analyzer over a set of mock PHPStan errors.
     *
     * @param  array<array{message: string, line?: int, identifier?: string, tip?: string}>  $issues
     * @param  array<string, mixed>  $config
     * @param  array<string>  $analysisErrors  Errors PHPStan could not attach to a file
     */
    private function analyzeIssues(array $issues, array $config = [], array $analysisErrors = []): ResultInterface
    {
        return $this->stubbedAnalyzer($issues, $config, $analysisErrors)->analyze();
    }

    /**
     * Exit code of shield:analyze when the analyzer is the only one registered.
     *
     * The exit code grades issue severity rather than result status, so a failed result
     * can still exit 0. Only a run through the command can see that (#476).
     *
     * @param  array<array{message: string, line?: int, identifier?: string, tip?: string}>  $issues
     * @param  array<string, mixed>  $analyzerConfig
     * @param  array<string, mixed>  $appConfig
     */
    private function exitCodeFor(array $issues, array $analyzerConfig, array $appConfig): int
    {
        config($appConfig);

        $analyzer = $this->stubbedAnalyzer($issues, $analyzerConfig);
        $result = $analyzer->analyze();

        /** @var MockInterface&AnalyzerManager $manager */
        $manager = Mockery::mock(AnalyzerManager::class);
        $manager->shouldReceive('getAnalyzers')->andReturn(collect([$analyzer]));
        $manager->shouldReceive('getRegisteredAnalyzerIds')->andReturn(['phpstan']);
        $manager->shouldReceive('getByCategory')->andReturn(collect());
        $manager->shouldReceive('getSkippedAnalyzers')->andReturn(collect());
        $manager->shouldReceive('run')->with('phpstan')->andReturn($result);
        $manager->shouldReceive('run')->andReturn(null);
        $manager->shouldReceive('runAll')->andReturn(collect([$result]));
        $manager->shouldReceive('clearParserCache')->andReturn(null);
        $manager->shouldReceive('resetParseFailures')->andReturn(null);

        $app = $this->app;
        $this->assertNotNull($app);
        $app->instance(AnalyzerManager::class, $manager);

        $exitCode = Artisan::call('shield:analyze', ['--format' => 'json']);

        // An exception inside the command also exits 1, which would pass for a graded failure.
        $this->assertStringNotContainsString('Analysis failed with error', Artisan::output());

        return $exitCode;
    }

    /**
     * Write the stub PHPStan the runner will launch.
     *
     * PHPStanRunner names the PHP interpreter and hands it this path as the script to run,
     * so the stub is a PHP file: a shell script would be parsed as PHP and leave a syntax
     * error where the report belongs. Nothing execs the file, so no mode is set.
     */
    private function writePHPStanStub(string $tempDir, string $php): void
    {
        @mkdir($tempDir.'/vendor/bin', 0755, true);

        file_put_contents($tempDir.'/vendor/bin/phpstan', "<?php\n\n".$php);
    }

    /**
     * Run the analyzer at a configured level and return the result with the config PHPStan got.
     *
     * The runner deletes its generated config once PHPStan exits, so the stub copies it
     * aside. A null config means PHPStan was never started. A null version leaves out
     * Composer's metadata, as a vendor directory without it would.
     *
     * @return array{ResultInterface, ?string}
     */
    private function analyzeAtLevel(mixed $level, ?string $installedVersion): array
    {
        $tempDir = $this->createTempDirectory([
            'app/Services/AppService.php' => "<?php\n\nnamespace App\\Services;\n\nclass AppService {}\n",
        ]);

        if ($installedVersion !== null) {
            @mkdir($tempDir.'/vendor/composer', 0755, true);
            file_put_contents($tempDir.'/vendor/composer/installed.json', (string) json_encode([
                'packages' => [['name' => 'phpstan/phpstan', 'version' => $installedVersion]],
                'dev' => true,
                'dev-package-names' => [],
            ]));
        }

        $captured = $tempDir.'/captured_config.neon';

        $this->writePHPStanStub($tempDir, sprintf(
            <<<'PHP'
            foreach (array_slice($argv, 1) as $arg) {
                if (str_starts_with($arg, '--configuration=') && is_file(substr($arg, 16))) {
                    copy(substr($arg, 16), %s);
                }
            }

            echo '{"totals":{"errors":0,"file_errors":0},"files":{},"errors":[]}';

            PHP,
            var_export($captured, true)
        ));

        $analyzer = $this->createAnalyzer(['level' => $level]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        return [$result, is_file($captured) ? (string) file_get_contents($captured) : null];
    }

    /**
     * Create a mock PHPStan script that returns predefined issues.
     *
     * Mirrors PHPStan's JSON error format, which omits 'identifier' and 'tip'
     * entirely rather than emitting them as null, and which reports errors it cannot
     * attach to a file in a top-level 'errors' list counted by totals.errors.
     *
     * @param  array<array{file: string, line: int, message: string, identifier?: string, tip?: string}>  $issues
     * @param  array<string>  $analysisErrors
     */
    private function createMockPHPStanScript(array $issues, array $analysisErrors = []): string
    {
        $files = [];

        foreach ($issues as $issue) {
            $file = $issue['file'];
            if (! isset($files[$file])) {
                $files[$file] = ['messages' => []];
            }

            $entry = [
                'message' => $issue['message'],
                'line' => $issue['line'],
                'ignorable' => true,
            ];

            if (isset($issue['tip'])) {
                $entry['tip'] = $issue['tip'];
            }

            if (isset($issue['identifier'])) {
                $entry['identifier'] = $issue['identifier'];
            }

            $files[$file]['messages'][] = $entry;
        }

        $output = [
            'totals' => [
                'errors' => count($analysisErrors),
                'file_errors' => count($issues),
            ],
            'files' => $files,
            'errors' => array_values($analysisErrors),
        ];

        return sprintf(
            "echo %s;\n",
            var_export((string) json_encode($output, JSON_PRETTY_PRINT), true)
        );
    }

    /**
     * Run the analyzer against a PHPStan binary that records the arguments it was handed.
     *
     * @param  array<string, mixed>  $shieldci
     * @param  array<string, string>  $files  extra project files, path => contents
     * @param  array<int, string>  $excludePatterns
     * @return list<string>
     */
    private function analyzeWithRecordedPhpstanArguments(array $shieldci, array $files = [], array $excludePatterns = []): array
    {
        $tempDir = $this->createTempDirectory(array_merge([
            'app/Services/AppService.php' => "<?php\n\nnamespace App\\Services;\n\nclass AppService {}\n",
        ], $files));

        $argumentLog = $tempDir.'/phpstan-arguments.txt';

        $this->writePHPStanStub($tempDir, sprintf(
            <<<'PHP'
            file_put_contents(%s, implode("\n", array_slice($argv, 1))."\n");

            foreach ($argv as $argument) {
                if (str_starts_with($argument, '--configuration=')) {
                    copy(substr($argument, strlen('--configuration=')), %s);
                }
            }

            echo '{"totals":{"errors":0,"file_errors":0},"files":{},"errors":[]}';

            PHP,
            var_export($argumentLog, true),
            var_export($tempDir.'/phpstan-config.neon', true)
        ));

        $this->recordedBasePath = $tempDir;

        $analyzer = new PHPStanAnalyzer(new Repository(['shieldci' => $shieldci]));
        $analyzer->setBasePath($tempDir);
        $analyzer->setExcludePatterns($excludePatterns);
        $analyzer->analyze();

        $this->assertFileExists($argumentLog, 'PHPStan was never invoked');

        $this->recordedConfig = (string) file_get_contents($tempDir.'/phpstan-config.neon');

        return array_values(array_filter(explode("\n", (string) file_get_contents($argumentLog))));
    }

    /**
     * Run the analyzer against a PHPStan binary whose output cannot be decoded.
     *
     * Covers both shapes of the same failure: a crash that writes only to standard
     * error, and a run that exits cleanly but prints something other than JSON.
     */
    private function analyzeUnparseableOutput(string $stdout, string $stderr, int $exitCode): ResultInterface
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class ExampleService
{
    public function run(): void {}
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Services/ExampleService.php' => $code]);

        // The appended newlines stand in for the ones the heredocs used to add.
        $this->writePHPStanStub($tempDir, sprintf(
            "fwrite(STDOUT, %s);\nfwrite(STDERR, %s);\nexit(%d);\n",
            var_export($stdout."\n", true),
            var_export($stderr."\n", true),
            $exitCode
        ));

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        return $analyzer->analyze();
    }

    public function test_analysis_errors_name_project_files_relative_to_the_base_path(): void
    {
        $tempDir = $this->createTempDirectory([
            'app/Services/ExampleService.php' => "<?php\n\nnamespace App\\Services;\n\nclass ExampleService {}\n",
        ]);
        $this->writePHPStanStub($tempDir, $this->createMockPHPStanScript([], [
            "Error in {$tempDir}/app/Services/ExampleService.php: Syntax error",
            "Ignored error pattern for {$tempDir}2/x.php was not matched in /etc/php.ini.",
        ]));

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);
        $result = $analyzer->analyze();

        $this->assertError($result);
        $this->assertSame([
            'Error in app/Services/ExampleService.php: Syntax error',
            "Ignored error pattern for {$tempDir}2/x.php was not matched in /etc/php.ini.",
        ], $result->getMetadata()['analysis_errors']);
        $this->assertStringContainsString('Error in app/Services/ExampleService.php: Syntax error', $result->getMessage());
        $this->assertStringNotContainsString($tempDir.'/', $result->getMessage());
    }

    public function test_an_aborted_run_names_a_long_project_path_relative_to_the_base_path(): void
    {
        // Symfony Console wraps the error it prints to the terminal width, 80 without a TTY,
        // which split the base path mid-way and left it unrecognisable. The stub wraps as
        // Console does, so only a wide COLUMNS keeps the path whole.
        $root = $this->createTempDirectory(['workspace/acme-billing-platform_feature-invoice-export-PR-1234/app/A.php' => "<?php\n"]);
        $base = $root.'/workspace/acme-billing-platform_feature-invoice-export-PR-1234';
        $line = 'Error while loading '.$base."/phpstan.neon: Unexpected ':' on line 3, column 8.";
        $this->writePHPStanStub($base, '$line = '.var_export($line, true).";\n"
            .'$columns = getenv(\'COLUMNS\');'."\n"
            .'$width = $columns === false ? 80 : (int) $columns;'."\n"
            .'$body = $width === 0 ? $line : implode("\n  ", str_split($line, max(1, $width - 5)));'."\n"
            .'fwrite(STDERR, "\n  In NeonCachedFileReader.php line 46:\n\n  ".$body."\n");'."\n"
            ."exit(1);\n");

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($base);
        $analyzer->setPaths(['app']);
        $errors = $analyzer->analyze()->getMetadata()['analysis_errors'];

        $this->assertIsArray($errors);
        $this->assertStringNotContainsString('acme-billing-platform', (string) json_encode($errors));
        $this->assertIsString($errors[0]);
        $this->assertStringContainsString("Error while loading phpstan.neon: Unexpected ':' on line 3, column 8.", $errors[0]);
    }

    public function test_phpstan_runs_with_a_terminal_wide_enough_not_to_wrap_its_errors(): void
    {
        $tempDir = $this->createTempDirectory(['app/A.php' => "<?php\n"]);
        $this->writePHPStanStub($tempDir, 'file_put_contents(__DIR__.\'/../../columns.txt\', var_export(getenv(\'COLUMNS\'), true));'."\n"
            .'echo json_encode([\'totals\' => [\'errors\' => 0, \'file_errors\' => 0], \'files\' => [], \'errors\' => []]);'."\n");

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);
        $analyzer->analyze();

        $columns = (string) file_get_contents($tempDir.'/columns.txt');
        // Wide enough for any realistic path, narrow enough that Symfony padding every line
        // of a long message to the widest one cannot balloon stderr
        $this->assertSame("'4096'", $columns);
    }

    public function test_a_real_phpstan_abort_names_a_long_project_config_relative_to_the_base_path(): void
    {
        // PHPStan 1.x (the Laravel 9 and 10 legs) prints an old-version banner on stderr ahead
        // of the error, which fills the excerpt, so the path this test is about never reaches
        // the analysis error. The stub-based tests above cover the stripping on every version.
        $version = InstalledVersions::getVersion('phpstan/phpstan');

        if ($version !== null && version_compare($version, '2.0.0', '<')) {
            $this->markTestSkipped('PHPStan '.$version.' fills the excerpt with its old-version banner');
        }

        $long = 'workspace/acme-billing-platform_feature-invoice-export-PR-1234-with-a-much-longer-branch-name';

        $result = $this->inRealPHPStanProject([
            $long.'/app/A.php' => "<?php\n\nnamespace App;\n\nclass A {}\n",
            $long.'/phpstan.neon' => "parameters:\n  level: 1\n  paths: : :\n",
        ], function (string $tempDir) use ($long): ResultInterface {
            $base = $tempDir.'/'.$long;
            $this->assertTrue(symlink($tempDir.'/vendor', $base.'/vendor'));

            $analyzer = $this->createAnalyzer();
            $analyzer->setBasePath($base);
            $analyzer->setPaths(['app']);

            return $analyzer->analyze();
        });

        $errors = $result->getMetadata()['analysis_errors'] ?? null;
        $this->assertIsArray($errors);
        $this->assertStringContainsString('Error while loading', (string) json_encode($errors));
        $this->assertStringNotContainsString('acme-billing-platform', (string) json_encode($errors));
        $this->assertStringNotContainsString('acme-billing-platform', $result->getMessage());
    }

    public function test_an_aborted_run_cut_inside_the_base_path_leaks_no_part_of_it(): void
    {
        $tempDir = $this->createTempDirectory(['app/A.php' => "<?php\n"]);
        $stderr = str_repeat('z', 440).' Fatal error in '.$tempDir.'/vendor/acme/lib/src/Foo.php on line 12 and more text after it to exceed the bound comfortably';
        $this->writePHPStanStub($tempDir, 'fwrite(STDERR, '.var_export($stderr, true).");\nexit(255);\n");

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);
        $result = $analyzer->analyze();
        $errors = $result->getMetadata()['analysis_errors'];

        $this->assertStringNotContainsString(substr($tempDir, 0, 15), (string) json_encode($errors, JSON_UNESCAPED_SLASHES));
        $this->assertStringNotContainsString(substr($tempDir, 0, 15), $result->getMessage());
        $this->assertStringContainsString('Fatal error in vendor/acme/lib/src/Foo.php on line 12', (string) json_encode($errors, JSON_UNESCAPED_SLASHES));
    }

    public function test_a_reported_error_cut_inside_the_base_path_leaks_no_part_of_it(): void
    {
        $tempDir = $this->createTempDirectory(['app/A.php' => "<?php\n"]);
        $error = str_repeat('z', 440).' Error in '.$tempDir.'/vendor/acme/lib/src/Foo.php on line 12 and more text after it to exceed the bound comfortably';
        $this->writePHPStanStub($tempDir, $this->createMockPHPStanScript([], [$error]));

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);
        $result = $analyzer->analyze();
        $errors = $result->getMetadata()['analysis_errors'];

        $this->assertStringNotContainsString(substr($tempDir, 0, 15), (string) json_encode($errors, JSON_UNESCAPED_SLASHES));
        $this->assertStringNotContainsString(substr($tempDir, 0, 15), $result->getMessage());
        $this->assertStringContainsString('Error in vendor/acme/lib/src/Foo.php on line 12', (string) json_encode($errors, JSON_UNESCAPED_SLASHES));
    }
}
