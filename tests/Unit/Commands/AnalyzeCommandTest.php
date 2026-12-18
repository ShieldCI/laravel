<?php

declare(strict_types=1);

namespace ShieldCI\Tests\Unit\Commands;

use Illuminate\Console\OutputStyle;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Http;
use Mockery;
use Mockery\MockInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use RuntimeException;
use ShieldCI\AnalyzerManager;
use ShieldCI\AnalyzersCore\Abstracts\AbstractAnalyzer;
use ShieldCI\AnalyzersCore\Contracts\AnalyzerInterface;
use ShieldCI\AnalyzersCore\Contracts\ResultInterface;
use ShieldCI\AnalyzersCore\Enums\Category;
use ShieldCI\AnalyzersCore\Enums\Severity;
use ShieldCI\AnalyzersCore\Enums\Status;
use ShieldCI\AnalyzersCore\Results\AnalysisResult;
use ShieldCI\AnalyzersCore\Support\AstParser;
use ShieldCI\AnalyzersCore\Support\InlineSuppressionParser;
use ShieldCI\AnalyzersCore\ValueObjects\AnalyzerMetadata;
use ShieldCI\AnalyzersCore\ValueObjects\Issue;
use ShieldCI\AnalyzersCore\ValueObjects\Location;
use ShieldCI\Commands\AnalyzeCommand;
use ShieldCI\Contracts\ClientInterface;
use ShieldCI\Support\CiEnvironmentDetector;
use ShieldCI\Support\ResultCaveat;
use ShieldCI\Tests\TestCase;
use ShieldCI\ValueObjects\AnalysisReport;
use stdClass;
use Symfony\Component\Console\Input\ArrayInput;
use Symfony\Component\Console\Output\ConsoleOutputInterface;
use Symfony\Component\Console\Output\ConsoleSectionOutput;
use Symfony\Component\Console\Output\NullOutput;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Output\StreamOutput;

/**
 * @phpstan-type TestAnalyzerMock MockInterface&AnalyzerInterface
 */
class AnalyzeCommandTest extends TestCase
{
    protected function tearDown(): void
    {
        $this->cleanupTempPaths();
        Mockery::close();
        parent::tearDown();
    }

    /** @test */
    #[Test]
    public function it_runs_all_analyzers_by_default(): void
    {
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_runs_specific_analyzer_by_id(): void
    {
        $this->registerTestAnalyzers();

        $output = $this->artisan('shield:analyze', [
            '--analyzer' => 'test-security-analyzer',
            '--format' => 'json',
        ]);

        $output->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_runs_multiple_analyzers_by_comma_separated_ids(): void
    {
        $this->registerTestAnalyzers();

        $output = $this->artisan('shield:analyze', [
            '--analyzer' => 'test-security-analyzer,test-performance-analyzer',
            '--format' => 'json',
        ]);

        $output->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_rejects_invalid_analyzer_id(): void
    {
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', [
            '--analyzer' => 'non-existent-analyzer',
        ])->assertFailed();
    }

    /** @test */
    #[Test]
    public function it_runs_analyzers_by_category(): void
    {
        $this->registerTestAnalyzers();

        $output = $this->artisan('shield:analyze', [
            '--category' => 'security',
            '--format' => 'json',
        ]);

        $output->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_rejects_invalid_category(): void
    {
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', [
            '--category' => 'invalid-category',
        ])->assertFailed();
    }

    /** @test */
    #[Test]
    public function it_runs_multiple_categories_by_comma_separated_names(): void
    {
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', [
            '--category' => 'security,performance',
            '--format' => 'json',
        ])->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_warns_when_both_analyzer_and_category_are_provided(): void
    {
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', [
            '--analyzer' => 'test-security-analyzer',
            '--category' => 'performance',
            '--format' => 'json',
        ])->assertSuccessful()
            ->expectsOutputToContain('--category will be ignored');
    }

    /** @test */
    #[Test]
    public function it_outputs_json_format(): void
    {
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful()
            ->expectsOutputToContain('"summary"');
    }

    /** @test */
    #[Test]
    public function advisory_lines_go_to_stderr_so_json_on_stdout_stays_parseable(): void
    {
        // Every one of these used to be written to stdout alongside the report, so
        // `shield:analyze --format=json | jq` failed whenever the run had anything to say.
        config([
            'app.env' => 'production-eu',
            'shieldci.ignore_errors' => ['no-such-analyzer' => [['path' => 'app/X.php']]],
            'shieldci.fail_on' => 'hgh',
            'shieldci.paths.analyze' => [],
        ]);
        $this->registerTestAnalyzers();

        $stdoutStream = fopen('php://memory', 'w+');
        $stderrStream = fopen('php://memory', 'w+');
        $this->assertIsResource($stdoutStream);
        $this->assertIsResource($stderrStream);

        Artisan::call(
            'shield:analyze',
            ['--format' => 'json'],
            new AnalyzeCommandTwoStreamOutput($stdoutStream, $stderrStream)
        );

        rewind($stdoutStream);
        rewind($stderrStream);
        $stdout = (string) stream_get_contents($stdoutStream);
        $stderr = (string) stream_get_contents($stderrStream);
        fclose($stdoutStream);
        fclose($stderrStream);

        // The whole point: stdout is the document and nothing else.
        $this->assertIsArray(json_decode($stdout, true), 'stdout was not parseable JSON');

        $this->assertStringContainsString('is not a recognized standard environment', $stderr);
        $this->assertStringContainsString('Configuration Warnings', $stderr);
        $this->assertStringContainsString("fail_on 'hgh' is not one of", $stderr);
        $this->assertStringContainsString('paths.analyze is empty', $stderr);
    }

    /** @test */
    #[Test]
    public function it_writes_no_escape_sequences_to_an_undecorated_destination(): void
    {
        // Everything this command and the Reporter emitted was written unconditionally, so a
        // redirected or piped run received raw escapes. --no-ansi changed only the few
        // messages that go through Laravel's own info/warn/error helpers.
        $this->registerFailedAnalyzers();

        Artisan::call('shield:analyze', ['--format' => 'console']);
        $output = Artisan::output();

        $this->assertStringNotContainsString("\033[", $output);
        $this->assertStringContainsString('Report Card', $output);
    }

    /** @test */
    #[Test]
    public function it_honours_the_configured_report_format(): void
    {
        // The --format option declared console as its own default, so it was never empty and
        // this config key, along with SHIELDCI_REPORT_FORMAT, could not be reached at all.
        config(['shieldci.report.format' => 'json']);
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze')
            ->assertSuccessful()
            ->expectsOutputToContain('"summary"');
    }

    /** @test */
    #[Test]
    public function the_format_option_overrides_the_configured_format(): void
    {
        config(['shieldci.report.format' => 'json']);
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'console'])
            ->assertSuccessful()
            ->expectsOutputToContain('Report Card');
    }

    /** @test */
    #[Test]
    public function it_outputs_console_format(): void
    {
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'console'])
            ->assertSuccessful()
            ->expectsOutputToContain('ShieldCI');
    }

    /** @test */
    #[Test]
    public function it_rejects_invalid_format(): void
    {
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', [
            '--format' => 'xml',
        ])->assertFailed();
    }

    /** @test */
    #[Test]
    public function it_requires_json_extension_for_output_file(): void
    {
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', [
            '--output' => 'report.txt',
        ])->assertFailed();
    }

    /** @test */
    #[Test]
    public function it_rejects_path_traversal_in_output(): void
    {
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', [
            '--output' => '../outside/report.json',
        ])->assertFailed();
    }

    /** @test */
    #[Test]
    public function it_rejects_absolute_paths_in_output(): void
    {
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', [
            '--output' => '/etc/report.json',
        ])->assertFailed();
    }

    /** @test */
    #[Test]
    public function it_rejects_protected_files_in_output(): void
    {
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', [
            '--output' => 'composer.json',
        ])->assertFailed();

        $this->artisan('shield:analyze', [
            '--output' => 'package.json',
        ])->assertFailed();
    }

    /** @test */
    #[Test]
    public function it_resolves_a_relative_config_output_file_against_the_base_path(): void
    {
        $this->registerTestAnalyzers();

        // The CLI option is validated against base_path(); the config key is not validated at
        // all, so this is the half of #368 no error message ever described.
        $outputPath = base_path('tests/shieldci-config-relative.json');
        @unlink($outputPath);

        config(['shieldci.report.output_file' => 'tests/shieldci-config-relative.json']);

        $this->artisan('shield:analyze')->assertSuccessful()->run();

        $this->assertFileExists($outputPath);
        @unlink($outputPath);
    }

    /** @test */
    #[Test]
    public function it_creates_an_output_directory_that_validation_left_alone(): void
    {
        $this->registerTestAnalyzers();

        // validateOptions() only calls mkdir when the target directory AND its parent are
        // both missing. One level down from the base path takes the other branch, so nothing
        // is created there and saveReport() is the only thing standing between the run and a
        // silently discarded report.
        $directory = base_path('shieldci-reports');
        $outputPath = $directory.'/report.json';
        @unlink($outputPath);
        @rmdir($directory);

        $this->artisan('shield:analyze', [
            '--output' => 'shieldci-reports/report.json',
        ])->assertSuccessful()->run();

        $this->assertFileExists($outputPath);

        @unlink($outputPath);
        @rmdir($directory);
    }

    /** @test */
    #[Test]
    public function it_writes_a_decodable_json_report_when_an_issue_holds_invalid_utf8(): void
    {
        config(['shieldci.fail_on' => 'never']);
        $this->registerManagerWithResults([
            AnalysisResult::failed('latin1-analyzer', 'Found 1 issue', [
                new Issue(
                    message: "Hardcoded label 'caf\xE9'",
                    location: new Location('/app/Legacy.php', 4),
                    severity: Severity::High,
                    recommendation: 'Store the file as UTF-8',
                ),
            ]),
            AnalysisResult::passed('clean-analyzer', 'No issues detected'),
        ]);

        $outputPath = base_path('tests/shieldci-invalid-utf8.json');
        @unlink($outputPath);

        $this->artisan('shield:analyze', [
            '--format' => 'json',
            '--output' => 'tests/shieldci-invalid-utf8.json',
        ])->assertSuccessful()->run();

        $decoded = json_decode((string) file_get_contents($outputPath), true);
        @unlink($outputPath);

        $this->assertIsArray($decoded);
        $this->assertIsArray($decoded['results']);
        $byId = array_column($decoded['results'], null, 'analyzer_id');
        $this->assertSame("Hardcoded label 'caf\u{FFFD}'", $byId['latin1-analyzer']['issues'][0]['message']);
        $this->assertSame('No issues detected', $byId['clean-analyzer']['message']);
    }

    /** @test */
    #[Test]
    public function a_baselined_invalid_utf8_issue_does_not_suppress_a_different_one(): void
    {
        $baselined = new Issue(
            message: "Hardcoded label 'r\xE9sum\xE9'",
            location: new Location('/app/First.php', 3),
            severity: Severity::High,
            recommendation: 'Store the file as UTF-8',
        );
        $introduced = new Issue(
            message: "Hardcoded label 'caf\xE9'",
            location: new Location('/app/Second.php', 7),
            severity: Severity::High,
            recommendation: 'Store the file as UTF-8',
        );

        $baselinePath = base_path('tests/shieldci-invalid-utf8-baseline.json');
        $outputPath = base_path('tests/shieldci-invalid-utf8-report.json');
        @unlink($baselinePath);
        @unlink($outputPath);
        config(['shieldci.baseline_file' => $baselinePath, 'shieldci.fail_on' => 'never']);

        $this->registerManagerWithResults([
            AnalysisResult::failed('latin1-analyzer', 'Found 1 issue', [$baselined]),
        ]);
        $this->artisan('shield:baseline')->assertSuccessful()->run();

        $this->registerManagerWithResults([
            AnalysisResult::failed('latin1-analyzer', 'Found 2 issues', [$baselined, $introduced]),
        ]);
        $this->artisan('shield:analyze', [
            '--baseline' => true,
            '--format' => 'json',
            '--output' => 'tests/shieldci-invalid-utf8-report.json',
        ])->assertSuccessful()->run();

        $decoded = json_decode((string) file_get_contents($outputPath), true);
        @unlink($baselinePath);
        @unlink($outputPath);

        $this->assertIsArray($decoded);
        $this->assertIsArray($decoded['results'][0]['issues']);
        $issues = array_values($decoded['results'][0]['issues']);
        $this->assertCount(1, $issues);
        $this->assertSame('/app/Second.php', $issues[0]['location']['file']);
    }

    /** @test */
    #[Test]
    public function it_fails_the_run_when_the_report_cannot_be_written(): void
    {
        $this->registerTestAnalyzers();

        // Reached through the config key, which bypasses validateOptions() entirely. The
        // directory exists and is readable, so only the write itself fails.
        $directory = $this->uniqueTempPath('shieldci-readonly-');
        mkdir($directory, 0555, true);

        config(['shieldci.report.output_file' => $directory.'/report.json']);

        $exitCode = Artisan::call('shield:analyze');
        $output = Artisan::output();

        chmod($directory, 0755);
        @unlink($directory.'/report.json');
        @rmdir($directory);

        $this->assertSame(1, $exitCode);
        $this->assertStringContainsString('Could not write the report to', $output);
        $this->assertStringNotContainsString('Report saved to', $output);
    }

    /** @test */
    #[Test]
    public function it_fails_the_run_when_the_report_directory_cannot_be_created(): void
    {
        $this->registerTestAnalyzers();

        // A regular file where the directory should be: mkdir cannot create it and cannot
        // report that it already exists either.
        $file = $this->uniqueTempPath('shieldci-not-a-dir-');
        touch($file);

        config(['shieldci.report.output_file' => $file.'/report.json']);

        $exitCode = Artisan::call('shield:analyze');
        $output = Artisan::output();

        @unlink($file);

        $this->assertSame(1, $exitCode);
        $this->assertStringContainsString('Could not create the report directory', $output);
        $this->assertStringNotContainsString('Report saved to', $output);
    }

    /** @test */
    #[Test]
    public function it_notes_that_the_report_file_is_json_when_console_format_is_explicit(): void
    {
        $this->registerTestAnalyzers();

        $outputPath = base_path('tests/shieldci-console-advisory.json');
        @unlink($outputPath);

        $exitCode = Artisan::call('shield:analyze', [
            '--format' => 'console',
            '--output' => 'tests/shieldci-console-advisory.json',
        ]);
        $output = Artisan::output();

        @unlink($outputPath);

        $this->assertSame(0, $exitCode);
        $this->assertStringContainsString('The report file is always JSON', $output);
    }

    /** @test */
    #[Test]
    public function it_does_not_note_the_json_file_format_when_console_was_never_asked_for(): void
    {
        $this->registerTestAnalyzers();

        $outputPath = base_path('tests/shieldci-no-advisory.json');
        @unlink($outputPath);

        Artisan::call('shield:analyze', ['--output' => 'tests/shieldci-no-advisory.json']);
        $output = Artisan::output();

        @unlink($outputPath);

        $this->assertStringNotContainsString('The report file is always JSON', $output);
    }

    /** @test */
    #[Test]
    public function it_saves_report_to_file(): void
    {
        $this->registerTestAnalyzers();

        // Use a path that exists (tests directory)
        $outputPath = base_path('tests/shieldci-test-report.json');

        // Clean up before test
        if (file_exists($outputPath)) {
            unlink($outputPath);
        }

        $this->artisan('shield:analyze', [
            '--format' => 'json',
            '--output' => 'tests/shieldci-test-report.json',
        ])->assertSuccessful();

        $this->assertFileExists($outputPath);

        // Clean up after test
        if (file_exists($outputPath)) {
            unlink($outputPath);
        }
    }

    /** @test */
    #[Test]
    public function it_suppresses_stdout_when_output_file_is_specified(): void
    {
        $this->registerTestAnalyzers();

        $outputPath = base_path('tests/shieldci-suppress-stdout-test.json');
        if (file_exists($outputPath)) {
            unlink($outputPath);
        }

        $result = $this->artisan('shield:analyze', [
            '--format' => 'json',
            '--output' => 'tests/shieldci-suppress-stdout-test.json',
        ])->assertSuccessful();

        // JSON must not appear on STDOUT when saved to a file
        $result->doesntExpectOutput('"summary"');
        // Confirmation message should still appear
        $result->expectsOutputToContain('Report saved to');

        $result->run();

        $this->assertFileExists($outputPath);

        if (file_exists($outputPath)) {
            unlink($outputPath);
        }
    }

    /** @test */
    #[Test]
    public function it_respects_enabled_config(): void
    {
        config(['shieldci.enabled' => false]);

        $this->artisan('shield:analyze')
            ->assertSuccessful()
            ->expectsOutputToContain('disabled');
    }

    /** @test */
    #[Test]
    public function it_warns_about_baseline_without_file(): void
    {
        $this->registerTestAnalyzers();
        config(['shieldci.baseline_file' => '/non/existent/baseline.json']);

        $this->artisan('shield:analyze', ['--baseline' => true, '--format' => 'json'])
            ->assertSuccessful()
            ->expectsOutputToContain('baseline');
    }

    /** @test */
    #[Test]
    public function it_validates_ignore_errors_config(): void
    {
        $this->registerTestAnalyzers();

        // Set invalid ignore_errors config
        config(['shieldci.ignore_errors' => [
            'invalid-analyzer-id' => [
                ['path' => 'test.php'],
            ],
        ]]);

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_exits_with_failure_on_disabled_categories(): void
    {
        config(['shieldci.analyzers' => [
            'security' => ['enabled' => false],
            'performance' => ['enabled' => false],
            'reliability' => ['enabled' => false],
            'code_quality' => ['enabled' => false],
            'best_practices' => ['enabled' => false],
        ]]);

        $this->artisan('shield:analyze')
            ->assertFailed()
            ->expectsOutputToContain('disabled');
    }

    /** @test */
    #[Test]
    public function it_fails_when_disabled_category_is_requested(): void
    {
        $this->registerTestAnalyzers();

        config(['shieldci.analyzers' => [
            'security' => ['enabled' => false],
        ]]);

        $this->artisan('shield:analyze', [
            '--category' => 'security',
        ])->assertFailed();
    }

    /** @test */
    #[Test]
    public function it_runs_in_console_streaming_mode_by_default(): void
    {
        $this->registerTestAnalyzers();

        // Default format is 'console', which triggers streaming mode
        $this->artisan('shield:analyze')
            ->assertSuccessful()
            ->expectsOutputToContain('ShieldCI');
    }

    /** @test */
    #[Test]
    public function it_shows_failed_analyzer_details_in_console(): void
    {
        config(['shieldci.fail_on' => 'never']);
        $this->registerFailedAnalyzers();

        $this->artisan('shield:analyze')
            ->assertSuccessful()
            ->expectsOutputToContain('Report Card');
    }

    /** @test */
    #[Test]
    public function it_shows_report_card_in_streaming_mode(): void
    {
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'console'])
            ->assertSuccessful()
            ->expectsOutputToContain('Report Card');
    }

    /** @test */
    #[Test]
    public function it_fails_when_critical_issues_found_and_fail_on_high(): void
    {
        config(['shieldci.fail_on' => 'high']);
        $this->registerFailedAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertFailed();
    }

    /** @test */
    #[Test]
    public function it_succeeds_when_fail_on_is_never(): void
    {
        config(['shieldci.fail_on' => 'never']);
        $this->registerFailedAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_fails_when_score_below_threshold(): void
    {
        config(['shieldci.fail_threshold' => 100]);
        $this->registerFailedAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertFailed();
    }

    // Errored analyzer exit code (#343)

    /** @test */
    #[Test]
    public function it_fails_when_an_analyzer_errors(): void
    {
        $this->registerManagerWithResults([
            AnalysisResult::error('broken-analyzer', 'PHPStan reported 2 analysis error(s)'),
        ]);

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertFailed();
    }

    /** @test */
    #[Test]
    public function it_fails_when_an_analyzer_errors_and_fail_on_is_critical(): void
    {
        config(['shieldci.fail_on' => 'critical']);
        $this->registerManagerWithResults([
            AnalysisResult::error('broken-analyzer', 'PHPStan reported 2 analysis error(s)'),
        ]);

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertFailed();
    }

    /** @test */
    #[Test]
    public function it_fails_when_an_analyzer_errors_alongside_passing_analyzers(): void
    {
        $this->registerManagerWithResults([
            AnalysisResult::passed('clean-analyzer', 'No issues detected'),
            AnalysisResult::passed('other-clean-analyzer', 'No issues detected'),
            AnalysisResult::error('broken-analyzer', 'PHPStan reported 2 analysis error(s)'),
        ]);

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertFailed();
    }

    /** @test */
    #[Test]
    public function it_succeeds_when_an_analyzer_errors_and_fail_on_is_never(): void
    {
        config(['shieldci.fail_on' => 'never']);
        $this->registerManagerWithResults([
            AnalysisResult::error('broken-analyzer', 'PHPStan reported 2 analysis error(s)'),
        ]);

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_succeeds_when_an_errored_analyzer_is_in_dont_report(): void
    {
        config(['shieldci.dont_report' => ['broken-analyzer']]);
        $this->registerManagerWithResults([
            AnalysisResult::error('broken-analyzer', 'PHPStan reported 2 analysis error(s)'),
        ]);

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_fails_when_only_one_of_two_errored_analyzers_is_in_dont_report(): void
    {
        config(['shieldci.dont_report' => ['broken-analyzer']]);
        $this->registerManagerWithResults([
            AnalysisResult::error('broken-analyzer', 'PHPStan reported 2 analysis error(s)'),
            AnalysisResult::error('other-broken-analyzer', 'Unable to read composer.lock'),
        ]);

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertFailed();
    }

    /** @test */
    #[Test]
    public function it_fails_when_an_errored_analyzer_is_only_waived_by_the_baseline_dont_report(): void
    {
        $this->registerManagerWithResults([
            AnalysisResult::error('broken-analyzer', 'PHPStan reported 2 analysis error(s)'),
        ]);

        $baselinePath = base_path('tests/test-baseline-errored-dont-report.json');
        file_put_contents($baselinePath, json_encode([
            'generated_at' => '2024-01-01T00:00:00Z',
            'version' => '1.0.0',
            'errors' => [],
            'dont_report' => ['broken-analyzer'],
        ]));
        config(['shieldci.baseline_file' => $baselinePath]);

        $this->artisan('shield:analyze', ['--baseline' => true, '--format' => 'json'])
            ->assertFailed();

        @unlink($baselinePath);
    }

    /** @test */
    #[Test]
    public function a_baseline_taken_during_an_issueless_warning_does_not_waive_a_later_critical_finding(): void
    {
        $baselinePath = base_path('tests/test-baseline-issueless-warning.json');
        @unlink($baselinePath);
        config(['shieldci.baseline_file' => $baselinePath]);

        $this->registerManagerWithResults([
            AnalysisResult::warning('partial-analyzer', 'Nothing found in code, but the remote check timed out'),
        ]);
        $baselineExit = Artisan::call('shield:baseline');

        $this->registerManagerWithResults([
            AnalysisResult::failed('partial-analyzer', 'Found 1 issue', [
                new Issue(
                    message: 'Synthetic critical finding',
                    location: new Location('/app/Sample.php', 12),
                    severity: Severity::Critical,
                    recommendation: 'Address the sample',
                ),
            ]),
        ]);
        $exitCode = Artisan::call('shield:analyze', ['--baseline' => true, '--format' => 'json']);
        $output = Artisan::output();

        @unlink($baselinePath);

        $this->assertSame(0, $baselineExit);
        $this->assertSame(1, $exitCode);
        $this->assertStringContainsString('Synthetic critical finding', $output);
    }

    /** @test */
    #[Test]
    public function a_baseline_taken_during_an_issueless_warning_does_not_waive_that_warning_at_fail_on_medium(): void
    {
        $baselinePath = base_path('tests/test-baseline-issueless-warning-medium.json');
        @unlink($baselinePath);
        config(['shieldci.baseline_file' => $baselinePath, 'shieldci.fail_on' => 'medium']);

        $this->registerManagerWithResults([
            AnalysisResult::warning('partial-analyzer', 'Nothing found in code, but the remote check timed out'),
        ]);
        $baselineExit = Artisan::call('shield:baseline');
        $baselineOutput = Artisan::output();

        $exitCode = Artisan::call('shield:analyze', ['--baseline' => true, '--format' => 'json']);

        @unlink($baselinePath);

        $this->assertSame(0, $baselineExit);
        $this->assertStringContainsString('a recurring warning fails the build at fail_on medium or low', $baselineOutput);
        $this->assertSame(1, $exitCode);
    }

    /** @test */
    #[Test]
    public function it_returns_exit_code_one_when_an_analyzer_errors(): void
    {
        $this->registerManagerWithResults([
            AnalysisResult::error('broken-analyzer', 'PHPStan reported 2 analysis error(s)'),
        ]);

        $exitCode = Artisan::call('shield:analyze', ['--format' => 'json']);

        $this->assertSame(1, $exitCode);
    }

    /** @test */
    #[Test]
    public function it_names_the_errored_analyzer_as_the_reason_for_failing(): void
    {
        $this->registerManagerWithResults([
            AnalysisResult::passed('clean-analyzer', 'No issues detected'),
            AnalysisResult::error('broken-analyzer', 'PHPStan reported 2 analysis error(s)'),
        ]);

        // Artisan::call rather than a chain of expectsOutputToContain: each of those
        // registers a separate doWrite matcher, and a single written line is consumed by
        // only the first one that matches, so two substrings on the same line never both
        // resolve. The verdict names the count and the analyzer ids on one line.
        $exitCode = Artisan::call('shield:analyze');
        $output = Artisan::output();

        $this->assertSame(1, $exitCode);
        $this->assertStringContainsString('Analysis incomplete', $output);
        $this->assertStringContainsString('broken-analyzer', $output);
    }

    /** @test */
    #[Test]
    public function it_keeps_json_output_machine_readable_when_an_analyzer_errors(): void
    {
        $this->registerManagerWithResults([
            AnalysisResult::error('broken-analyzer', 'PHPStan reported 2 analysis error(s)'),
        ]);

        $exitCode = Artisan::call('shield:analyze', ['--format' => 'json']);
        $output = Artisan::output();

        $this->assertSame(1, $exitCode);
        $this->assertIsArray(json_decode($output, true));
        $this->assertStringNotContainsString('Analysis incomplete', $output);
        $this->assertStringContainsString('"errors": 1', $output);
    }

    /** @test */
    #[Test]
    public function it_prints_the_incomplete_verdict_when_the_json_report_goes_to_a_file(): void
    {
        $this->registerManagerWithResults([
            AnalysisResult::error('broken-analyzer', 'PHPStan reported 2 analysis error(s)'),
        ]);

        $reportPath = 'tests/test-report-errored.json';

        $exitCode = Artisan::call('shield:analyze', ['--format' => 'json', '--output' => $reportPath]);
        $output = Artisan::output();

        @unlink(base_path($reportPath));

        $this->assertSame(1, $exitCode);
        $this->assertStringContainsString('Analysis incomplete', $output);
        $this->assertStringContainsString('broken-analyzer', $output);
    }

    /** @test */
    #[Test]
    public function it_does_not_print_the_incomplete_verdict_when_the_analyzer_is_in_dont_report(): void
    {
        config(['shieldci.dont_report' => ['broken-analyzer']]);
        $this->registerManagerWithResults([
            AnalysisResult::error('broken-analyzer', 'PHPStan reported 2 analysis error(s)'),
        ]);

        $exitCode = Artisan::call('shield:analyze');
        $output = Artisan::output();

        $this->assertSame(0, $exitCode);
        $this->assertStringNotContainsString('Analysis incomplete', $output);
    }

    /** @test */
    #[Test]
    public function it_does_not_print_the_incomplete_verdict_when_fail_on_is_never(): void
    {
        config(['shieldci.fail_on' => 'never']);
        $this->registerManagerWithResults([
            AnalysisResult::error('broken-analyzer', 'PHPStan reported 2 analysis error(s)'),
        ]);

        $exitCode = Artisan::call('shield:analyze');
        $output = Artisan::output();

        $this->assertSame(0, $exitCode);
        $this->assertStringNotContainsString('Analysis incomplete', $output);
    }

    /** @test */
    #[Test]
    public function an_errored_analyzer_is_not_turned_into_a_pass_by_ignore_errors(): void
    {
        config(['shieldci.ignore_errors' => [
            'broken-analyzer' => [
                ['path' => 'app/Legacy/OldController.php'],
            ],
        ]]);
        $this->registerManagerWithResults([
            AnalysisResult::error('broken-analyzer', 'PHPStan reported 2 analysis error(s)'),
        ]);

        $exitCode = Artisan::call('shield:analyze', ['--format' => 'json']);
        $output = Artisan::output();

        $this->assertSame(1, $exitCode);
        $this->assertStringContainsString('"status": "error"', $output);
        $this->assertStringContainsString('PHPStan reported 2 analysis error(s)', $output);
        $this->assertStringNotContainsString('All issues are ignored via config', $output);
    }

    /** @test */
    #[Test]
    public function an_errored_analyzer_is_not_turned_into_a_pass_by_the_baseline(): void
    {
        $this->registerManagerWithResults([
            AnalysisResult::error('broken-analyzer', 'PHPStan reported 2 analysis error(s)'),
        ]);

        $baselinePath = base_path('tests/test-baseline-errored-result.json');
        file_put_contents($baselinePath, json_encode([
            'generated_at' => '2024-01-01T00:00:00Z',
            'version' => '1.0.0',
            'errors' => [
                'broken-analyzer' => [
                    ['type' => 'hash', 'path' => 'app/Legacy/OldController.php', 'hash' => 'abc123'],
                ],
            ],
            'dont_report' => [],
        ]));
        config(['shieldci.baseline_file' => $baselinePath]);

        $exitCode = Artisan::call('shield:analyze', ['--baseline' => true, '--format' => 'json']);
        $output = Artisan::output();

        @unlink($baselinePath);

        $this->assertSame(1, $exitCode);
        $this->assertStringContainsString('"status": "error"', $output);
        $this->assertStringNotContainsString('All issues are in baseline', $output);
    }

    /** @test */
    #[Test]
    public function a_baseline_entry_that_is_not_a_list_leaves_that_analyzers_issues_unsuppressed(): void
    {
        $this->registerManagerWithResults([
            AnalysisResult::failed('sample-analyzer', 'Found 1 issue', [
                new Issue(
                    message: 'Sample finding',
                    location: new Location('app/Sample.php', 4),
                    severity: Severity::High,
                    recommendation: 'Fix the sample',
                ),
            ]),
        ]);

        $baselinePath = base_path('tests/test-baseline-non-list-entry.json');
        file_put_contents($baselinePath, json_encode([
            'generated_at' => '2024-01-01T00:00:00Z',
            'version' => '1.0.0',
            'errors' => ['sample-analyzer' => 'not-a-list'],
        ]));
        config(['shieldci.baseline_file' => $baselinePath]);

        try {
            $exitCode = Artisan::call('shield:analyze', ['--baseline' => true, '--format' => 'json']);
            $output = Artisan::output();
        } finally {
            @unlink($baselinePath);
        }

        $this->assertSame(1, $exitCode);
        $this->assertStringContainsString('Sample finding', $output);
        $this->assertStringNotContainsString('All issues are in baseline', $output);
    }

    private const SYNTHETIC_CAVEAT = 'Example probe not verified: synthetic timeout';

    /**
     * @return array<string, array{0: string, 1: string}>
     */
    public static function suppressionMechanisms(): array
    {
        return [
            'ignore_errors' => ['ignore_errors', 'All issues are ignored via config'],
            'baseline' => ['baseline', 'All issues are in baseline'],
            'inline' => ['inline', 'All issues are suppressed via @shieldci-ignore'],
        ];
    }

    /**
     * @dataProvider suppressionMechanisms
     */
    #[Test]
    #[DataProvider('suppressionMechanisms')]
    public function a_fully_suppressed_result_with_a_caveat_stays_a_warning_that_names_it(string $mechanism, string $literal): void
    {
        [, $result] = $this->runWithSuppressedIssues($mechanism, self::SYNTHETIC_CAVEAT, partial: false);

        $this->assertSame('warning', $result['status']);
        $this->assertSame($literal.' ('.self::SYNTHETIC_CAVEAT.')', $result['message']);
        $this->assertSame([], $result['issues']);
        $this->assertIsArray($result['metadata']);
        $this->assertSame(self::SYNTHETIC_CAVEAT, $result['metadata'][ResultCaveat::METADATA_KEY] ?? null);
    }

    /**
     * @dataProvider suppressionMechanisms
     */
    #[Test]
    #[DataProvider('suppressionMechanisms')]
    public function a_fully_suppressed_result_without_a_caveat_still_passes(string $mechanism, string $literal): void
    {
        [$exitCode, $result] = $this->runWithSuppressedIssues($mechanism, null, partial: false, options: [], failOn: 'medium');

        $this->assertSame(0, $exitCode);
        $this->assertSame('passed', $result['status']);
        $this->assertSame($literal, $result['message']);
    }

    /**
     * @dataProvider suppressionMechanisms
     */
    #[Test]
    #[DataProvider('suppressionMechanisms')]
    public function a_partially_suppressed_result_with_a_caveat_keeps_its_status_and_summary(string $mechanism, string $literal): void
    {
        [, $result] = $this->runWithSuppressedIssues($mechanism, self::SYNTHETIC_CAVEAT, partial: true);

        $this->assertSame('failed', $result['status']);
        $this->assertSame('Found 1 issue(s) ('.self::SYNTHETIC_CAVEAT.')', $result['message']);
        $this->assertStringNotContainsString($literal, (string) $result['message']);
        $this->assertIsArray($result['issues']);
        $this->assertCount(1, $result['issues']);
    }

    /**
     * @return array<string, array{0: string, 1: int}>
     */
    public static function failOnThresholdsForSuppressedCaveat(): array
    {
        return [
            'medium grades issue-less warnings' => ['medium', 1],
            'high does not' => ['high', 0],
        ];
    }

    /**
     * @dataProvider failOnThresholdsForSuppressedCaveat
     */
    #[Test]
    #[DataProvider('failOnThresholdsForSuppressedCaveat')]
    public function a_fully_suppressed_result_with_a_caveat_blocks_only_where_warnings_are_graded(string $failOn, int $expectedExitCode): void
    {
        [$exitCode, $result] = $this->runWithSuppressedIssues('ignore_errors', self::SYNTHETIC_CAVEAT, partial: false, options: [], failOn: $failOn);

        $this->assertSame($expectedExitCode, $exitCode);
        $this->assertSame('warning', $result['status']);
    }

    /**
     * @dataProvider suppressionMechanisms
     */
    #[Test]
    #[DataProvider('suppressionMechanisms')]
    public function an_errored_result_with_a_caveat_is_not_rewritten_by_suppression(string $mechanism, string $literal): void
    {
        $file = $this->createTempPhpFile("<?php\n// @shieldci-ignore\n\$a = 1;\n");
        $this->registerManagerWithResults([
            AnalysisResult::error('caveat-analyzer', 'Example analyzer could not run', 0.1, ResultCaveat::metadata(self::SYNTHETIC_CAVEAT)),
        ]);
        $options = $this->configureSuppression($mechanism, $file, ['Example finding']);

        $exitCode = Artisan::call('shield:analyze', array_merge(['--format' => 'json'], $options));
        $result = $this->decodeSingleResult(Artisan::output(), 'caveat-analyzer');

        $this->assertSame(1, $exitCode);
        $this->assertSame('error', $result['status']);
        $this->assertSame('Example analyzer could not run', $result['message']);
        $this->assertStringNotContainsString($literal, (string) $result['message']);
    }

    /**
     * @dataProvider suppressionMechanisms
     */
    #[Test]
    #[DataProvider('suppressionMechanisms')]
    public function a_fully_suppressed_result_whose_caveat_carries_error_is_an_error(string $mechanism, string $literal): void
    {
        [$exitCode, $result] = $this->runWithSuppressedIssues($mechanism, self::SYNTHETIC_CAVEAT, partial: false, caveatStatus: Status::Error);

        $this->assertSame('error', $result['status']);
        $this->assertSame($literal.' ('.self::SYNTHETIC_CAVEAT.')', $result['message']);
        $this->assertSame([], $result['issues']);
        $this->assertSame(1, $exitCode);
    }

    /**
     * @return array<string, array{0: string, 1: array<string, mixed>, 2: list<string>, 3: int}>
     */
    public static function errorCaveatExitCodes(): array
    {
        return [
            'default fail_on high' => ['ignore_errors', [], [], 1],
            'fail_on never' => ['ignore_errors', ['shieldci.fail_on' => 'never'], [], 0],
            'config dont_report waives it' => ['ignore_errors', ['shieldci.dont_report' => ['caveat-analyzer']], [], 0],
            'baseline dont_report does not' => ['baseline', [], ['caveat-analyzer'], 1],
        ];
    }

    /**
     * A fully suppressed Error-marked result exits as the analyzer's issue-less error
     * would: only a human waives it, through fail_on or the config's dont_report.
     *
     * @dataProvider errorCaveatExitCodes
     *
     * @param  array<string, mixed>  $config
     * @param  list<string>  $baselineDontReport
     */
    #[Test]
    #[DataProvider('errorCaveatExitCodes')]
    public function a_fully_suppressed_error_caveat_exits_like_an_errored_analyzer(string $mechanism, array $config, array $baselineDontReport, int $expectedExitCode): void
    {
        $failOn = $config['shieldci.fail_on'] ?? 'high';
        unset($config['shieldci.fail_on']);
        config($config);

        [$exitCode, $result] = $this->runWithSuppressedIssues(
            $mechanism,
            self::SYNTHETIC_CAVEAT,
            partial: false,
            failOn: is_string($failOn) ? $failOn : 'high',
            caveatStatus: Status::Error,
            baselineDontReport: $baselineDontReport,
        );

        $this->assertSame('error', $result['status']);
        $this->assertSame($expectedExitCode, $exitCode);
    }

    /** @test */
    #[Test]
    public function a_fully_suppressed_error_caveat_is_reported_as_an_incomplete_analysis_on_the_console(): void
    {
        $file = $this->createTempPhpFile("<?php\n// example\n\$a = 1;\n");
        $this->registerManagerWithResults([
            AnalysisResult::failed('caveat-analyzer', 'Found 1 issue(s). '.self::SYNTHETIC_CAVEAT, [new Issue(
                message: 'Example finding',
                location: new Location($file, 3),
                severity: Severity::High,
                recommendation: 'Example recommendation',
            )], 0.1, ResultCaveat::metadata(self::SYNTHETIC_CAVEAT, Status::Error)),
        ]);
        $this->configureSuppression('ignore_errors', $file, ['Example finding']);

        $exitCode = Artisan::call('shield:analyze', ['--format' => 'console']);
        $output = Artisan::output();

        $this->assertSame(1, $exitCode);
        $this->assertStringContainsString('All issues are ignored via config ('.self::SYNTHETIC_CAVEAT.')', $output);
        $this->assertStringContainsString('Analysis incomplete: 1 analyzer could not run (caveat-analyzer)', $output);
    }

    /**
     * Run the command on one result whose first issue (or every issue) is suppressed.
     *
     * The result holds one issue, or two when $partial is set; only the issue named
     * 'Example finding' on line 3 is suppressed.
     *
     * @param  array<string, mixed>  $options
     * @param  list<string>  $baselineDontReport
     * @return array{0: int, 1: array<string, mixed>}
     */
    private function runWithSuppressedIssues(
        string $mechanism,
        ?string $caveat,
        bool $partial,
        array $options = [],
        string $failOn = 'high',
        Status $caveatStatus = Status::Warning,
        array $baselineDontReport = [],
    ): array {
        $comment = $mechanism === 'inline' ? '// @shieldci-ignore' : '// example';
        $file = $this->createTempPhpFile("<?php\n{$comment}\n\$a = 1;\n\n\$b = 2;\n");

        $issues = [new Issue(
            message: 'Example finding',
            location: new Location($file, 3),
            severity: Severity::High,
            recommendation: 'Example recommendation',
        )];

        if ($partial) {
            $issues[] = new Issue(
                message: 'Another example finding',
                location: new Location($file, 5),
                severity: Severity::High,
                recommendation: 'Example recommendation',
            );
        }

        $summary = sprintf('Found %d issue(s)', count($issues)).($caveat !== null ? ' ('.$caveat.')' : '');

        $this->registerManagerWithResults([
            AnalysisResult::failed('caveat-analyzer', $summary, $issues, 0.1, $caveat !== null ? ResultCaveat::metadata($caveat, $caveatStatus) : []),
        ]);
        config(['shieldci.fail_on' => $failOn]);

        $options = array_merge($options, $this->configureSuppression($mechanism, $file, ['Example finding'], $baselineDontReport));

        $exitCode = Artisan::call('shield:analyze', array_merge(['--format' => 'json'], $options));

        return [$exitCode, $this->decodeSingleResult(Artisan::output(), 'caveat-analyzer')];
    }

    /**
     * Configure ignore_errors or a baseline matching the line-3 issue of $file; inline
     * suppression needs no configuration, the comment is in the file.
     *
     * @param  list<string>  $messages
     * @param  list<string>  $baselineDontReport
     * @return array<string, mixed> extra command options
     */
    private function configureSuppression(string $mechanism, string $file, array $messages, array $baselineDontReport = []): array
    {
        if ($mechanism === 'ignore_errors') {
            config(['shieldci.ignore_errors' => [
                'caveat-analyzer' => array_map(fn (string $message) => ['path' => $file, 'message' => $message], $messages),
            ]]);

            return [];
        }

        if ($mechanism === 'baseline') {
            $baselinePath = dirname($file).'/baseline.json';
            file_put_contents($baselinePath, json_encode([
                'generated_at' => '2024-01-01T00:00:00Z',
                'version' => '1.0.0',
                'errors' => [
                    'caveat-analyzer' => array_map(fn (string $message) => [
                        'type' => 'hash',
                        'path' => $file,
                        'hash' => hash('sha256', json_encode(
                            ['file' => $file, 'line' => 3, 'message' => $message],
                            JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR
                        )),
                    ], $messages),
                ],
                'dont_report' => $baselineDontReport,
            ]));
            config(['shieldci.baseline_file' => $baselinePath]);

            return ['--baseline' => true];
        }

        return [];
    }

    /**
     * @return array<string, mixed>
     */
    private function decodeSingleResult(string $output, string $analyzerId): array
    {
        // Artisan::output() buffers stderr with stdout, so the baseline's progress lines
        // come before the report.
        $start = strpos($output, '{');
        $data = json_decode($start === false ? $output : substr($output, $start), true);
        $this->assertIsArray($data, 'JSON output was not parseable');
        $this->assertIsArray($data['results'] ?? null);

        $result = collect($data['results'])->firstWhere('analyzer_id', $analyzerId);
        $this->assertIsArray($result);

        /** @var array<string, mixed> $result */
        return $result;
    }

    /** @test */
    #[Test]
    public function it_fails_when_a_real_analyzer_throws_during_analysis(): void
    {
        $throwingAnalyzer = new AnalyzeCommandThrowingAnalyzer;

        /** @phpstan-ignore-next-line */
        $this->app->singleton(AnalyzerManager::class, function ($app) use ($throwingAnalyzer) {
            /** @var MockInterface&AnalyzerManager $manager */
            $manager = Mockery::mock(AnalyzerManager::class);

            $manager->shouldReceive('getAnalyzers')
                ->andReturn(collect([$throwingAnalyzer]));
            $this->stubRegisteredAnalyzerIds($manager, [$throwingAnalyzer]);

            $manager->shouldReceive('getSkippedAnalyzers')
                ->andReturn(collect());

            $manager->shouldReceive('clearParserCache')
                ->andReturn(null);
            $manager->shouldReceive('resetParseFailures')->andReturn(null);

            return $manager;
        });

        $exitCode = Artisan::call('shield:analyze', ['--format' => 'console']);
        $output = Artisan::output();

        $this->assertSame(1, $exitCode);
        $this->assertStringContainsString('Analysis incomplete', $output);
        $this->assertStringContainsString('throwing-analyzer', $output);
        $this->assertStringContainsString('parser exploded', $output);
    }

    /** @test */
    #[Test]
    public function a_real_throwing_analyzer_reports_its_exception_and_trace_in_json(): void
    {
        // AbstractAnalyzer::analyze() records the exception class and stack trace in the
        // result's metadata. Enrichment used to replace that array, so the only account of
        // why an analyzer could not run never reached the report.
        $outputPath = $this->uniqueTempPath('shieldci-errored-metadata-').'.json';
        config(['shieldci.report.output_file' => $outputPath]);

        $throwingAnalyzer = new AnalyzeCommandThrowingAnalyzer;

        /** @phpstan-ignore-next-line */
        $this->app->singleton(AnalyzerManager::class, function ($app) use ($throwingAnalyzer) {
            /** @var MockInterface&AnalyzerManager $manager */
            $manager = Mockery::mock(AnalyzerManager::class);
            $manager->shouldReceive('getAnalyzers')->andReturn(collect([$throwingAnalyzer]));
            $this->stubRegisteredAnalyzerIds($manager, [$throwingAnalyzer]);
            $manager->shouldReceive('getSkippedAnalyzers')->andReturn(collect());
            $manager->shouldReceive('clearParserCache')->andReturn(null);
            $manager->shouldReceive('resetParseFailures')->andReturn(null);

            return $manager;
        });

        Artisan::call('shield:analyze', ['--format' => 'json']);

        $this->assertFileExists($outputPath);
        /** @var array<string, mixed> $data */
        $data = json_decode((string) file_get_contents($outputPath), true);
        @unlink($outputPath);

        $result = collect((array) $data['results'])->firstWhere('analyzer_id', 'throwing-analyzer');
        $this->assertIsArray($result);

        $metadata = $result['metadata'] ?? null;
        $this->assertIsArray($metadata);
        $this->assertSame(RuntimeException::class, $metadata['exception'] ?? null);
        $this->assertArrayHasKey('trace', $metadata);

        // The analyzer's own fields still win, so nothing regressed for existing consumers.
        $this->assertSame('throwing-analyzer', $metadata['id'] ?? null);
        $this->assertSame('Throwing Analyzer', $metadata['name'] ?? null);
    }

    /** @test */
    #[Test]
    public function a_credential_on_the_stack_never_reaches_the_report(): void
    {
        // analyzers-core#64: a caught exception was recorded with getTraceAsString(), which
        // renders every frame's arguments, so a credential on the stack when an analyzer threw
        // was written to the report file and POSTed to /api/reports. Core strips it at the
        // source now; this asserts our half of the path keeps it stripped - enrichment merging
        // into that metadata, and saveReport() writing it out.
        //
        // Both directives are forced because php.ini-production, which setup-php installs by
        // default, has both the other way: no frame arguments, and stringified ones truncated
        // to nothing. With either at its production value this test passes against the very
        // core that leaked.
        $ignoreArgs = ini_get('zend.exception_ignore_args');
        $paramMaxLen = ini_get('zend.exception_string_param_max_len');
        $this->assertNotFalse($ignoreArgs);
        $this->assertNotFalse($paramMaxLen);

        try {
            ini_set('zend.exception_ignore_args', '0');
            ini_set('zend.exception_string_param_max_len', '15');

            // Proof the forcing took. Without it every assertion below passes for the wrong
            // reason: PHP never carried the credential into the trace in the first place.
            $this->assertStringContainsString(
                AnalyzeCommandThrowingAnalyzer::CREDENTIAL,
                AnalyzeCommandThrowingAnalyzer::credentialBearingTrace(),
            );

            $outputPath = $this->uniqueTempPath('shieldci-credential-').'.json';
            config(['shieldci.report.output_file' => $outputPath]);

            Http::fake([
                'api.test.shieldci.com/api/reports' => Http::response(['success' => true]),
            ]);

            $throwingAnalyzer = new AnalyzeCommandThrowingAnalyzer;

            /** @phpstan-ignore-next-line */
            $this->app->singleton(AnalyzerManager::class, function ($app) use ($throwingAnalyzer) {
                /** @var MockInterface&AnalyzerManager $manager */
                $manager = Mockery::mock(AnalyzerManager::class);
                $manager->shouldReceive('getAnalyzers')->andReturn(collect([$throwingAnalyzer]));
                $this->stubRegisteredAnalyzerIds($manager, [$throwingAnalyzer]);
                $manager->shouldReceive('getSkippedAnalyzers')->andReturn(collect());
                $manager->shouldReceive('clearParserCache')->andReturn(null);
                $manager->shouldReceive('resetParseFailures')->andReturn(null);

                return $manager;
            });

            Artisan::call('shield:analyze', ['--format' => 'json', '--report' => true]);

            $this->assertFileExists($outputPath);
            $contents = (string) file_get_contents($outputPath);
            @unlink($outputPath);

            $uploaded = Http::recorded()
                ->map(fn (array $pair): string => $pair[0]->body())
                ->implode("\n");

            // The raw document rather than the decoded array: a substring search finds the value
            // wherever it landed, including keys nothing here thinks to look at.
            $this->assertStringNotContainsString(AnalyzeCommandThrowingAnalyzer::CREDENTIAL, $contents);
            $this->assertStringNotContainsString(AnalyzeCommandThrowingAnalyzer::CREDENTIAL, $uploaded);

            // ...and the trace of that very frame did arrive, so the two assertions above are
            // about redaction and not about a trace that went missing. The frame's function name
            // survives both the old string rendering and the structured list, so this claims
            // nothing about which shape analyzers-core produces.
            $this->assertStringContainsString('parseWithConnection', $contents);
            $this->assertStringContainsString('parseWithConnection', $uploaded);
        } finally {
            ini_set('zend.exception_ignore_args', $ignoreArgs);
            ini_set('zend.exception_string_param_max_len', $paramMaxLen);
        }
    }

    /** @test */
    #[Test]
    public function a_full_non_streaming_run_reports_time_to_fix(): void
    {
        // The JSON path built a six-key metadata array while every other site built seven,
        // so timeToFix never reached a full --format=json run.
        $outputPath = $this->uniqueTempPath('shieldci-time-to-fix-').'.json';
        config(['shieldci.report.output_file' => $outputPath]);

        $this->registerFailedAnalyzers();

        Artisan::call('shield:analyze', ['--format' => 'json']);

        $this->assertFileExists($outputPath);
        /** @var array<string, mixed> $data */
        $data = json_decode((string) file_get_contents($outputPath), true);
        @unlink($outputPath);

        $result = collect((array) $data['results'])->firstWhere('analyzer_id', 'test-security-failed');
        $this->assertIsArray($result);

        $metadata = $result['metadata'] ?? null;
        $this->assertIsArray($metadata);
        $this->assertArrayHasKey('timeToFix', $metadata);
    }

    /** @test */
    #[Test]
    public function a_zero_issue_failed_result_is_not_turned_into_a_pass_by_ignore_errors(): void
    {
        config(['shieldci.ignore_errors' => [
            'issueless-analyzer' => [
                ['path' => 'app/Legacy/OldController.php'],
            ],
        ]]);
        $this->registerManagerWithResults([
            AnalysisResult::failed('issueless-analyzer', 'Configuration is invalid'),
        ]);

        $exitCode = Artisan::call('shield:analyze', ['--format' => 'json']);
        $output = Artisan::output();

        // The subject here is the status, not the exit code: the result keeps its own
        // message and stays failed rather than being rewritten to a pass. It also exits
        // non-zero, because a failure that names no issue cannot be graded by severity.
        $this->assertSame(1, $exitCode);
        $this->assertStringContainsString('"status": "failed"', $output);
        $this->assertStringNotContainsString('All issues are ignored via config', $output);
    }

    /** @test */
    #[Test]
    public function it_fails_when_a_failed_analyzer_names_no_issue(): void
    {
        // No severity exists for the gate to read, so without this the analyzer is
        // invisible to it at every fail_on level.
        $this->registerManagerWithResults([
            AnalysisResult::failed('issueless-analyzer', 'Configuration is invalid'),
        ]);

        $exitCode = Artisan::call('shield:analyze', ['--format' => 'console']);
        $output = Artisan::output();

        $this->assertSame(1, $exitCode);
        $this->assertStringContainsString('reported a problem without naming an issue', $output);
        $this->assertStringContainsString('issueless-analyzer', $output);
    }

    /** @test */
    #[Test]
    public function it_succeeds_when_a_failed_analyzer_names_no_issue_and_fail_on_is_never(): void
    {
        config(['shieldci.fail_on' => 'never']);
        $this->registerManagerWithResults([
            AnalysisResult::failed('issueless-analyzer', 'Configuration is invalid'),
        ]);

        $this->artisan('shield:analyze', ['--format' => 'json'])->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_succeeds_when_an_issueless_failure_is_in_dont_report(): void
    {
        config(['shieldci.dont_report' => ['issueless-analyzer']]);
        $this->registerManagerWithResults([
            AnalysisResult::failed('issueless-analyzer', 'Configuration is invalid'),
        ]);

        $this->artisan('shield:analyze', ['--format' => 'json'])->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function an_issueless_warning_does_not_fail_the_build_at_the_default_threshold(): void
    {
        // A warning only reaches the exit code at fail_on low and medium, so an ungradable
        // one must not block above them either.
        $this->registerManagerWithResults([
            AnalysisResult::warning('issueless-analyzer', 'Unable to read queue configuration'),
        ]);

        $this->artisan('shield:analyze', ['--format' => 'json'])->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function an_issueless_warning_fails_the_build_when_fail_on_is_low(): void
    {
        config(['shieldci.fail_on' => 'low']);
        $this->registerManagerWithResults([
            AnalysisResult::warning('issueless-analyzer', 'Unable to read queue configuration'),
        ]);

        $this->artisan('shield:analyze', ['--format' => 'json'])->assertFailed();
    }

    /** @test */
    #[Test]
    public function a_warning_carrying_a_high_issue_fails_when_fail_on_is_medium(): void
    {
        // The branch used to match only 'medium', so a warning carrying something more
        // severe passed a threshold that a Medium issue would have tripped.
        config(['shieldci.fail_on' => 'medium']);
        $this->registerWarningAnalyzersWithSeverity(Severity::High);

        $this->artisan('shield:analyze', ['--format' => 'json'])->assertFailed();
    }

    /** @test */
    #[Test]
    public function dont_report_also_waives_an_analyzer_under_fail_threshold(): void
    {
        // dont_report is documented as "does not affect the exit code", but score() knows
        // nothing about it, so a waived analyzer used to sink the score and fail the build
        // through the threshold instead.
        config([
            'shieldci.dont_report' => ['test-security-failed'],
            'shieldci.fail_threshold' => 100,
        ]);
        $this->registerFailedAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_names_the_score_that_failed_the_threshold(): void
    {
        config(['shieldci.fail_threshold' => 100]);
        $this->registerFailedAnalyzers();

        $exitCode = Artisan::call('shield:analyze', ['--format' => 'console']);
        $output = Artisan::output();

        $this->assertSame(1, $exitCode);
        $this->assertStringContainsString('below the configured fail_threshold', $output);
    }

    /** @test */
    #[Test]
    public function it_falls_back_to_high_and_warns_when_fail_on_is_unrecognized(): void
    {
        // An unrecognized value used to leave the gate half on: no finding of any severity
        // could fail the build, while errors and fail_threshold still could.
        config(['shieldci.fail_on' => 'hgh']);
        $this->registerFailedAnalyzers();

        $exitCode = Artisan::call('shield:analyze', ['--format' => 'console']);
        $output = Artisan::output();

        $this->assertSame(1, $exitCode);
        $this->assertStringContainsString("fail_on 'hgh' is not one of", $output);
    }

    /** @test */
    #[Test]
    public function a_non_numeric_fail_threshold_does_not_fail_the_build(): void
    {
        // PHP 8 compares an int against a non-numeric string as strings, so '95' < 'high'
        // held and a typo failed every build regardless of the score.
        config(['shieldci.fail_threshold' => 'high']);
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_applies_memory_limit_from_config(): void
    {
        config(['shieldci.memory_limit' => '512M']);
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_does_not_lower_memory_limit_when_current_is_higher(): void
    {
        $original = ini_get('memory_limit');
        $this->assertNotFalse($original);

        $higher = $this->memoryLimitAboveCurrentUsage(2048);

        try {
            $this->assertNotFalse(ini_set('memory_limit', $higher));
            config(['shieldci.memory_limit' => $this->memoryLimitAboveCurrentUsage(1024)]);
            $this->registerTestAnalyzers();

            $this->artisan('shield:analyze', ['--format' => 'json'])
                ->assertSuccessful();

            $this->assertSame($higher, ini_get('memory_limit'));
        } finally {
            ini_set('memory_limit', $original);
        }
    }

    /** @test */
    #[Test]
    public function it_raises_memory_limit_when_current_is_lower(): void
    {
        $original = ini_get('memory_limit');
        $this->assertNotFalse($original);

        $raised = $this->memoryLimitAboveCurrentUsage(2048);

        try {
            $this->assertNotFalse(ini_set('memory_limit', $this->memoryLimitAboveCurrentUsage(1024)));
            config(['shieldci.memory_limit' => $raised]);
            $this->registerTestAnalyzers();

            $this->artisan('shield:analyze', ['--format' => 'json'])
                ->assertSuccessful();

            $this->assertSame($raised, ini_get('memory_limit'));
        } finally {
            ini_set('memory_limit', $original);
        }
    }

    /**
     * A memory limit the given number of megabytes above what the process holds now.
     * A fixed size fails once the suite itself grows past it: ini_set() refuses a
     * limit below the current usage.
     */
    private function memoryLimitAboveCurrentUsage(int $headroomMegabytes): string
    {
        return ((int) ceil(memory_get_usage(true) / 1048576) + $headroomMegabytes).'M';
    }

    /** @test */
    #[Test]
    public function it_applies_timeout_from_config(): void
    {
        config(['shieldci.timeout' => 300]);
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_applies_string_timeout_from_config(): void
    {
        // env() always returns strings, so SHIELDCI_TIMEOUT=600 arrives as '600'.
        // is_int('600') = false — without the is_numeric fix set_time_limit() is skipped.
        config(['shieldci.timeout' => '300']);
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();
    }

    /**
     * The limit is for the analysis, not for whatever runs the command. Called in-process
     * (Artisan::call() from a queue worker, or a test suite), a limit left behind would end
     * the caller once it had used the configured seconds.
     *
     * @test
     */
    #[Test]
    public function it_restores_the_previous_time_limit_after_the_run(): void
    {
        // Pinned, so an earlier test that left a limit behind cannot make this one vacuous.
        set_time_limit(0);
        config(['shieldci.timeout' => 300]);
        $limitDuringRun = $this->registerManagerRecordingTimeLimit();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();

        $this->assertSame('300', $limitDuringRun->value);
        $this->assertSame('0', ini_get('max_execution_time'));
    }

    /** @test */
    #[Test]
    public function it_restores_the_previous_time_limit_when_the_run_throws(): void
    {
        // Pinned, so an earlier test that left a limit behind cannot make this one vacuous.
        set_time_limit(0);
        config(['shieldci.timeout' => 300]);
        $limitDuringRun = $this->registerManagerRecordingTimeLimit(throw: true);

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertFailed();

        $this->assertSame('300', $limitDuringRun->value);
        $this->assertSame('0', ini_get('max_execution_time'));
    }

    /** @test */
    #[Test]
    public function it_saves_report_using_config_output_file(): void
    {
        $this->registerTestAnalyzers();
        $outputPath = base_path('tests/shieldci-config-output.json');

        config(['shieldci.report.output_file' => $outputPath]);

        if (file_exists($outputPath)) {
            unlink($outputPath);
        }

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();

        if (file_exists($outputPath)) {
            unlink($outputPath);
        }
    }

    /** @test */
    #[Test]
    public function it_fails_on_low_severity_when_fail_on_is_low(): void
    {
        config(['shieldci.fail_on' => 'low']);
        $this->registerFailedAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertFailed();
    }

    /** @test */
    #[Test]
    public function it_handles_dont_report_config(): void
    {
        config(['shieldci.dont_report' => ['test-security-failed']]);
        $this->registerFailedAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_filters_issues_with_ignore_errors_config(): void
    {
        config(['shieldci.ignore_errors' => [
            'test-security-failed' => [
                ['path' => '/app/Vulnerable.php'],
            ],
        ]]);
        $this->registerFailedAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_warns_about_invalid_ignore_errors_config(): void
    {
        config(['shieldci.ignore_errors' => [
            'non-existent-analyzer' => [
                ['path' => 'test.php'],
            ],
        ]]);
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful()
            ->expectsOutputToContain('Configuration Warnings');
    }

    /**
     * @return array<string, array{0: string, 1: array<string, mixed>, 2: array<string, mixed>}>
     */
    public static function filteredOutRegisteredAnalyzerProvider(): array
    {
        return [
            'disabled_analyzers' => [
                'synthetic-beta',
                ['shieldci.disabled_analyzers' => ['synthetic-beta']],
                [],
            ],
            'outside the CI mode whitelist' => [
                'synthetic-beta',
                ['shieldci.ci_mode_analyzers' => ['synthetic-alpha']],
                ['--ci' => true],
            ],
            'category disabled' => [
                'synthetic-beta',
                ['shieldci.analyzers' => [
                    'security' => ['enabled' => true],
                    'performance' => ['enabled' => false],
                ]],
                [],
            ],
            'shouldRun() false' => [
                'synthetic-not-applicable',
                [],
                [],
            ],
        ];
    }

    /**
     * @test
     *
     * @dataProvider filteredOutRegisteredAnalyzerProvider
     *
     * @param  array<string, mixed>  $config
     * @param  array<string, mixed>  $options
     */
    #[Test]
    #[DataProvider('filteredOutRegisteredAnalyzerProvider')]
    public function ignore_errors_does_not_call_a_filtered_out_registered_analyzer_unknown(string $analyzerId, array $config, array $options): void
    {
        // The known ids were the analyzers that run in this invocation, so a real id that a
        // filter left out was reported as unknown, telling the user to delete a correct rule.
        config($config + ['shieldci.ignore_errors' => [
            $analyzerId => [['path' => 'app/Synthetic.php']],
        ]]);

        [$exitCode, $stdout, $stderr] = $this->runWithRegisteredIdsManager($options);

        $this->assertSame(0, $exitCode, $stderr);
        $this->assertIsArray(json_decode($stdout, true), 'stdout was not parseable JSON');
        $this->assertStringNotContainsString('Configuration Warnings', $stderr);
        $this->assertStringNotContainsString('Unknown analyzer ID', $stderr);
    }

    /** @test */
    #[Test]
    public function ignore_errors_still_warns_about_an_id_no_analyzer_registers(): void
    {
        config([
            'shieldci.disabled_analyzers' => ['synthetic-beta'],
            'shieldci.ignore_errors' => [
                'synthetic-beta' => [['path' => 'app/Synthetic.php']],
                'synthetic-nonexistent' => [['path' => 'app/Synthetic.php']],
            ],
        ]);

        [$exitCode, $stdout, $stderr] = $this->runWithRegisteredIdsManager([]);

        $this->assertSame(0, $exitCode, $stderr);
        $this->assertIsArray(json_decode($stdout, true), 'stdout was not parseable JSON');
        $this->assertStringContainsString('Configuration Warnings', $stderr);
        $this->assertStringContainsString("Unknown analyzer ID in ignore_errors: 'synthetic-nonexistent'", $stderr);
        $this->assertStringNotContainsString("'synthetic-beta'", $stderr);
    }

    /** @test */
    #[Test]
    public function ignore_errors_does_not_call_an_id_unknown_when_every_category_is_disabled(): void
    {
        config([
            'shieldci.analyzers' => [
                'security' => ['enabled' => false],
                'performance' => ['enabled' => false],
            ],
            'shieldci.ignore_errors' => [
                'synthetic-alpha' => [['path' => 'app/Synthetic.php']],
            ],
        ]);

        [$exitCode, $stdout, $stderr] = $this->runWithRegisteredIdsManager([]);

        // The run still stops on its own error for this configuration, and reaches it: an
        // exception thrown during validation would also exit 1.
        $this->assertSame(1, $exitCode);
        $this->assertStringContainsString('All analyzer categories are disabled in configuration.', $stdout.$stderr);
        $this->assertStringNotContainsString('Analysis failed with error', $stdout.$stderr);
        $this->assertStringNotContainsString('Configuration Warnings', $stderr);
        $this->assertStringNotContainsString('Unknown analyzer ID', $stderr);
    }

    /** @test */
    #[Test]
    public function it_warns_about_a_ci_mode_list_entry_that_is_not_an_id_string(): void
    {
        // A whitelist keyed by id holds no id string, so under --ci it filtered out every
        // analyzer and the run checked nothing, without a word.
        config(['shieldci.ci_mode_analyzers' => ['synthetic-alpha' => true]]);

        [$exitCode, $stdout, $stderr] = $this->runWithRegisteredIdsManager(['--ci' => true]);

        $this->assertSame(0, $exitCode, $stderr);
        $this->assertIsArray(json_decode($stdout, true), 'stdout was not parseable JSON');
        $this->assertStringContainsString('Configuration Warnings', $stderr);
        $this->assertStringContainsString("Invalid entry 'synthetic-alpha' in ci_mode_analyzers: expected an analyzer ID string", $stderr);
    }

    /** @test */
    #[Test]
    public function it_warns_about_each_positional_ci_mode_list_entry_that_is_not_an_id_string(): void
    {
        config(['shieldci.ci_mode_exclude_analyzers' => [123, ['synthetic-alpha']]]);

        [$exitCode, $stdout, $stderr] = $this->runWithRegisteredIdsManager(['--ci' => true]);

        $this->assertSame(0, $exitCode, $stderr);
        $this->assertIsArray(json_decode($stdout, true), 'stdout was not parseable JSON');
        $this->assertStringContainsString('Invalid entry #0 in ci_mode_exclude_analyzers: expected an analyzer ID string', $stderr);
        $this->assertStringContainsString('Invalid entry #1 in ci_mode_exclude_analyzers: expected an analyzer ID string', $stderr);
    }

    /** @test */
    #[Test]
    public function it_does_not_call_the_exclude_list_ineffective_when_the_whitelist_is_not_an_array(): void
    {
        // A whitelist that is not an array is read as empty, so the exclude list does apply.
        config([
            'shieldci.ci_mode_analyzers' => 'synthetic-alpha',
            'shieldci.ci_mode_exclude_analyzers' => ['synthetic-beta'],
        ]);

        [$exitCode, $stdout, $stderr] = $this->runWithRegisteredIdsManager(['--ci' => true]);

        $this->assertSame(0, $exitCode, $stderr);
        $this->assertSame('skipped', $this->statusesFromJsonReport($stdout)['synthetic-beta'] ?? null);
        $this->assertStringContainsString('Invalid ci_mode_analyzers: expected an array of analyzer IDs', $stderr);
        $this->assertStringNotContainsString('has no effect', $stderr);
    }

    /** @test */
    #[Test]
    public function it_prints_a_ci_mode_list_string_key_that_looks_like_a_style_tag_literally(): void
    {
        config(['shieldci.ci_mode_exclude_analyzers' => ['<info>k</comment>' => true]]);

        [$exitCode, $stdout, $stderr] = $this->runWithRegisteredIdsManager(['--format' => 'console']);

        $this->assertSame(0, $exitCode, $stdout.$stderr);
        $this->assertStringNotContainsString('Analysis failed with error', $stdout.$stderr);
        $this->assertStringContainsString("Invalid entry '<info>k</comment>' in ci_mode_exclude_analyzers: expected an analyzer ID string", $stderr);
    }

    /** @test */
    #[Test]
    public function it_warns_about_a_ci_mode_list_that_is_not_an_array(): void
    {
        // A bare string excluded nothing: the manager ignores a list that is not an array.
        config(['shieldci.ci_mode_exclude_analyzers' => 'synthetic-alpha']);

        [$exitCode, $stdout, $stderr] = $this->runWithRegisteredIdsManager(['--ci' => true]);

        $this->assertSame(0, $exitCode, $stderr);
        $this->assertIsArray(json_decode($stdout, true), 'stdout was not parseable JSON');
        $this->assertStringContainsString('Invalid ci_mode_exclude_analyzers: expected an array of analyzer IDs', $stderr);
    }

    /** @test */
    #[Test]
    public function it_names_a_repeated_unknown_ci_mode_list_id_once(): void
    {
        config(['shieldci.ci_mode_exclude_analyzers' => ['synthetic-alphaa', 'synthetic-alphaa']]);

        [, , $stderr] = $this->runWithRegisteredIdsManager([]);

        $this->assertSame(1, substr_count($stderr, "Unknown analyzer ID in ci_mode_exclude_analyzers: 'synthetic-alphaa'"), $stderr);
    }

    /** @test */
    #[Test]
    public function it_warns_about_an_unknown_id_in_ci_mode_exclude_analyzers(): void
    {
        // A mistyped exclusion excluded nothing and said nothing.
        config(['shieldci.ci_mode_exclude_analyzers' => ['synthetic-alpha', 'synthetic-alphaa']]);

        [$exitCode, $stdout, $stderr] = $this->runWithRegisteredIdsManager(['--ci' => true]);

        $this->assertSame(0, $exitCode, $stderr);
        $this->assertIsArray(json_decode($stdout, true), 'stdout was not parseable JSON');
        $this->assertStringContainsString('Configuration Warnings', $stderr);
        $this->assertStringContainsString("Unknown analyzer ID in ci_mode_exclude_analyzers: 'synthetic-alphaa'", $stderr);
        $this->assertStringNotContainsString("'synthetic-alpha'", $stderr);
    }

    /** @test */
    #[Test]
    public function it_warns_about_an_unknown_id_in_ci_mode_analyzers(): void
    {
        // A whitelist holding only a mistyped id ran nothing, without naming the id that
        // matched no analyzer.
        config(['shieldci.ci_mode_analyzers' => ['synthetic-gamma']]);

        [$exitCode, $stdout, $stderr] = $this->runWithRegisteredIdsManager(['--ci' => true]);

        $this->assertSame(0, $exitCode, $stderr);
        $this->assertIsArray(json_decode($stdout, true), 'stdout was not parseable JSON');
        $this->assertStringContainsString('Configuration Warnings', $stderr);
        $this->assertStringContainsString("Unknown analyzer ID in ci_mode_analyzers: 'synthetic-gamma'", $stderr);
    }

    /** @test */
    #[Test]
    public function it_warns_that_the_exclude_list_is_ignored_while_the_ci_whitelist_is_set(): void
    {
        // The manager reads ci_mode_exclude_analyzers only when ci_mode_analyzers is empty,
        // so this exclusion did nothing: synthetic-beta still ran, and nothing said so.
        config([
            'shieldci.ci_mode_analyzers' => ['synthetic-alpha', 'synthetic-beta'],
            'shieldci.ci_mode_exclude_analyzers' => ['synthetic-beta'],
        ]);

        [$exitCode, $stdout, $stderr] = $this->runWithRegisteredIdsManager(['--ci' => true]);

        $this->assertSame(0, $exitCode, $stderr);
        $this->assertSame('passed', $this->statusesFromJsonReport($stdout)['synthetic-beta'] ?? null);
        $this->assertStringContainsString('Configuration Warnings', $stderr);
        $this->assertStringContainsString(
            'ci_mode_exclude_analyzers has no effect while ci_mode_analyzers is set; list only the analyzers to run in ci_mode_analyzers',
            $stderr
        );
    }

    /** @test */
    #[Test]
    public function it_warns_that_the_exclude_list_has_no_effect_when_it_names_an_analyzer_outside_the_whitelist(): void
    {
        // The advice cannot assume the excluded analyzer is in the whitelist.
        config([
            'shieldci.ci_mode_analyzers' => ['synthetic-alpha'],
            'shieldci.ci_mode_exclude_analyzers' => ['synthetic-beta'],
        ]);

        [$exitCode, $stdout, $stderr] = $this->runWithRegisteredIdsManager(['--ci' => true]);

        $this->assertSame(0, $exitCode, $stderr);
        $this->assertIsArray(json_decode($stdout, true), 'stdout was not parseable JSON');
        $this->assertStringContainsString(
            'ci_mode_exclude_analyzers has no effect while ci_mode_analyzers is set; list only the analyzers to run in ci_mode_analyzers',
            $stderr
        );
    }

    /** @test */
    #[Test]
    public function it_does_not_warn_about_ci_mode_lists_set_to_null(): void
    {
        config([
            'shieldci.ci_mode_analyzers' => null,
            'shieldci.ci_mode_exclude_analyzers' => null,
        ]);

        [$exitCode, $stdout, $stderr] = $this->runWithRegisteredIdsManager(['--ci' => true]);

        $this->assertSame(0, $exitCode, $stderr);
        $this->assertIsArray(json_decode($stdout, true), 'stdout was not parseable JSON');
        $this->assertStringNotContainsString('Configuration Warnings', $stderr);
    }

    /** @test */
    #[Test]
    public function it_warns_about_an_ignore_errors_value_that_is_not_an_array(): void
    {
        // Dropped without a word, so none of the rules the user meant to write applied.
        config(['shieldci.ignore_errors' => 'synthetic-alpha']);

        [$exitCode, $stdout, $stderr] = $this->runWithRegisteredIdsManager([]);

        $this->assertSame(0, $exitCode, $stderr);
        $this->assertIsArray(json_decode($stdout, true), 'stdout was not parseable JSON');
        $this->assertStringContainsString('Configuration Warnings', $stderr);
        $this->assertStringContainsString('Invalid ignore_errors: expected an array keyed by analyzer ID', $stderr);
    }

    /** @test */
    #[Test]
    public function it_does_not_warn_about_an_ignore_errors_value_of_null(): void
    {
        config(['shieldci.ignore_errors' => null]);

        [$exitCode, $stdout, $stderr] = $this->runWithRegisteredIdsManager([]);

        $this->assertSame(0, $exitCode, $stderr);
        $this->assertIsArray(json_decode($stdout, true), 'stdout was not parseable JSON');
        $this->assertStringNotContainsString('Configuration Warnings', $stderr);
    }

    /** @test */
    #[Test]
    public function it_prints_a_ci_mode_list_id_that_looks_like_a_style_tag_literally(): void
    {
        // A warning line goes through the console formatter, so an unescaped id with a
        // mis-nested tag threw and ended the run as "Analysis failed with error". Console
        // format, because the JSON report writes the configuration through the formatter too.
        config(['shieldci.ci_mode_exclude_analyzers' => ['<info>synthetic</comment>']]);

        [$exitCode, $stdout, $stderr] = $this->runWithRegisteredIdsManager(['--format' => 'console']);

        $this->assertSame(0, $exitCode, $stdout.$stderr);
        $this->assertStringNotContainsString('Analysis failed with error', $stdout.$stderr);
        $this->assertStringContainsString("Unknown analyzer ID in ci_mode_exclude_analyzers: '<info>synthetic</comment>'", $stderr);
    }

    /** @test */
    #[Test]
    public function it_prints_an_ignore_errors_rule_key_and_invalid_key_that_look_like_style_tags_literally(): void
    {
        config(['shieldci.ignore_errors' => [
            'synthetic-alpha' => [
                '<info>k</comment>' => ['path' => 'app/Synthetic.php', '<info>x</comment>' => 1],
            ],
        ]]);

        [$exitCode, $stdout, $stderr] = $this->runWithRegisteredIdsManager(['--format' => 'console']);

        $this->assertSame(0, $exitCode, $stdout.$stderr);
        $this->assertStringNotContainsString('Analysis failed with error', $stdout.$stderr);
        $this->assertStringContainsString("Invalid keys in rule #<info>k</comment> for analyzer 'synthetic-alpha': <info>x</comment>", $stderr);
    }

    /** @test */
    #[Test]
    public function it_prints_an_ignore_errors_key_that_looks_like_a_style_tag_literally(): void
    {
        config(['shieldci.ignore_errors' => [
            '<info>synthetic</comment>' => [['path' => 'app/Synthetic.php', 'note' => 'x']],
        ]]);

        [$exitCode, $stdout, $stderr] = $this->runWithRegisteredIdsManager(['--format' => 'console']);

        $this->assertSame(0, $exitCode, $stdout.$stderr);
        $this->assertStringNotContainsString('Analysis failed with error', $stdout.$stderr);
        $this->assertStringContainsString("Unknown analyzer ID in ignore_errors: '<info>synthetic</comment>'", $stderr);
        $this->assertStringContainsString("Invalid keys in rule #0 for analyzer '<info>synthetic</comment>': note", $stderr);
    }

    /** @test */
    #[Test]
    public function it_warns_about_an_unknown_ci_mode_list_id_outside_ci_mode_too(): void
    {
        // The lists are validated whenever they are set, as ignore_errors is, so a typo
        // shows up on a local run before CI quietly runs the wrong set of analyzers.
        config(['shieldci.ci_mode_exclude_analyzers' => ['synthetic-alphaa']]);

        [$exitCode, $stdout, $stderr] = $this->runWithRegisteredIdsManager([]);

        $this->assertSame(0, $exitCode, $stderr);
        $this->assertIsArray(json_decode($stdout, true), 'stdout was not parseable JSON');
        $this->assertStringContainsString("Unknown analyzer ID in ci_mode_exclude_analyzers: 'synthetic-alphaa'", $stderr);
    }

    /**
     * Each list on its own: set together, the exclude list is ignored and says so.
     *
     * @return array<string, array{0: string}>
     */
    public static function ciModeListKeyProvider(): array
    {
        return [
            'ci_mode_analyzers' => ['ci_mode_analyzers'],
            'ci_mode_exclude_analyzers' => ['ci_mode_exclude_analyzers'],
        ];
    }

    /**
     * @test
     *
     * @dataProvider ciModeListKeyProvider
     */
    #[Test]
    #[DataProvider('ciModeListKeyProvider')]
    public function it_accepts_registered_ids_in_the_ci_mode_lists_even_when_they_do_not_run(string $key): void
    {
        // synthetic-local-only declares $runInCI = false and synthetic-beta is disabled;
        // both are registered, so neither list entry is unknown.
        config([
            'shieldci.disabled_analyzers' => ['synthetic-beta'],
            "shieldci.{$key}" => ['synthetic-alpha', 'synthetic-local-only', 'synthetic-beta'],
        ]);

        [$exitCode, $stdout, $stderr] = $this->runWithRegisteredIdsManager(['--ci' => true]);

        $this->assertSame(0, $exitCode, $stderr);
        $this->assertIsArray(json_decode($stdout, true), 'stdout was not parseable JSON');
        $this->assertStringNotContainsString('Configuration Warnings', $stderr);
        $this->assertStringNotContainsString('Unknown analyzer ID', $stderr);
    }

    /** @test */
    #[Test]
    public function it_filters_issues_with_ignore_errors_path_pattern(): void
    {
        config([
            'shieldci.fail_on' => 'never',
            'shieldci.ignore_errors' => [
                'test-security-failed' => [
                    ['path_pattern' => '*/Vulnerable*'],
                ],
            ],
        ]);
        $this->registerFailedAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_filters_issues_with_ignore_errors_message_pattern(): void
    {
        config([
            'shieldci.fail_on' => 'never',
            'shieldci.ignore_errors' => [
                'test-security-failed' => [
                    ['message_pattern' => '*SQL Injection*'],
                ],
            ],
        ]);
        $this->registerFailedAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_filters_issues_with_ignore_errors_exact_message(): void
    {
        config([
            'shieldci.fail_on' => 'never',
            'shieldci.ignore_errors' => [
                'test-security-failed' => [
                    ['message' => 'SQL Injection vulnerability'],
                ],
            ],
        ]);
        $this->registerFailedAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_filters_issues_with_ignore_errors_path_and_message(): void
    {
        config([
            'shieldci.fail_on' => 'never',
            'shieldci.ignore_errors' => [
                'test-security-failed' => [
                    [
                        'path' => '/app/Vulnerable.php',
                        'message' => 'SQL Injection vulnerability',
                    ],
                ],
            ],
        ]);
        $this->registerFailedAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_does_not_filter_when_path_does_not_match(): void
    {
        config([
            'shieldci.fail_on' => 'high',
            'shieldci.ignore_errors' => [
                'test-security-failed' => [
                    ['path' => '/app/NotVulnerable.php'],
                ],
            ],
        ]);
        $this->registerFailedAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertFailed();
    }

    /** @test */
    #[Test]
    public function it_filters_against_baseline_with_hash_matching(): void
    {
        $this->registerFailedAnalyzers();

        // Create a baseline file with hash matching
        $baselinePath = base_path('tests/test-baseline.json');
        $issueHash = hash('sha256', json_encode([
            'file' => '/app/Vulnerable.php',
            'line' => 42,
            'message' => 'SQL Injection vulnerability',
        ]) ?: '');

        $baseline = [
            'generated_at' => '2024-01-01T00:00:00Z',
            'version' => '1.0.0',
            'errors' => [
                'test-security-failed' => [
                    ['hash' => $issueHash],
                ],
            ],
        ];

        file_put_contents($baselinePath, json_encode($baseline));
        config([
            'shieldci.baseline_file' => $baselinePath,
            'shieldci.fail_on' => 'high',
        ]);

        $this->artisan('shield:analyze', ['--baseline' => true, '--format' => 'json'])
            ->assertSuccessful();

        @unlink($baselinePath);
    }

    /** @test */
    #[Test]
    public function it_filters_against_baseline_with_pattern_matching(): void
    {
        $this->registerFailedAnalyzers();

        $baselinePath = base_path('tests/test-baseline-pattern.json');
        $baseline = [
            'generated_at' => '2024-01-01T00:00:00Z',
            'version' => '1.0.0',
            'errors' => [
                'test-security-failed' => [
                    [
                        'type' => 'pattern',
                        'path_pattern' => '*/Vulnerable*',
                        'message_pattern' => '*SQL*',
                    ],
                ],
            ],
        ];

        file_put_contents($baselinePath, json_encode($baseline));
        config([
            'shieldci.baseline_file' => $baselinePath,
            'shieldci.fail_on' => 'high',
        ]);

        $this->artisan('shield:analyze', ['--baseline' => true, '--format' => 'json'])
            ->assertSuccessful();

        @unlink($baselinePath);
    }

    /** @test */
    #[Test]
    public function it_filters_against_baseline_with_exact_path_and_message(): void
    {
        $this->registerFailedAnalyzers();

        $baselinePath = base_path('tests/test-baseline-exact.json');
        $baseline = [
            'generated_at' => '2024-01-01T00:00:00Z',
            'version' => '1.0.0',
            'errors' => [
                'test-security-failed' => [
                    [
                        'type' => 'pattern',
                        'path' => '/app/Vulnerable.php',
                        'message' => 'SQL Injection vulnerability',
                    ],
                ],
            ],
        ];

        file_put_contents($baselinePath, json_encode($baseline));
        config([
            'shieldci.baseline_file' => $baselinePath,
            'shieldci.fail_on' => 'high',
        ]);

        $this->artisan('shield:analyze', ['--baseline' => true, '--format' => 'json'])
            ->assertSuccessful();

        @unlink($baselinePath);
    }

    /** @test */
    #[Test]
    public function it_warns_about_invalid_baseline_structure(): void
    {
        $this->registerFailedAnalyzers();

        $baselinePath = base_path('tests/test-baseline-invalid.json');
        file_put_contents($baselinePath, json_encode(['invalid' => 'structure']));
        config([
            'shieldci.baseline_file' => $baselinePath,
            'shieldci.fail_on' => 'never',
        ]);

        $this->artisan('shield:analyze', ['--baseline' => true, '--format' => 'json'])
            ->assertSuccessful()
            ->expectsOutputToContain('baseline');

        @unlink($baselinePath);
    }

    /** @test */
    #[Test]
    public function it_handles_baseline_dont_report(): void
    {
        $this->registerFailedAnalyzers();

        $baselinePath = base_path('tests/test-baseline-dont-report.json');
        $baseline = [
            'generated_at' => '2024-01-01T00:00:00Z',
            'version' => '1.0.0',
            'errors' => [],
            'dont_report' => ['test-security-failed'],
        ];

        file_put_contents($baselinePath, json_encode($baseline));
        config([
            'shieldci.baseline_file' => $baselinePath,
            'shieldci.fail_on' => 'high',
        ]);

        $this->artisan('shield:analyze', ['--baseline' => true, '--format' => 'json'])
            ->assertSuccessful();

        @unlink($baselinePath);
    }

    /**
     * Baselines that validateBaseline() rejects. Each names the failing analyzer in
     * dont_report where the file can carry one, so a waiver read from it would be visible
     * in the exit code. The third element is a file mode to apply after writing, or null to
     * leave the file readable.
     *
     * @return array<string, array{string, string, ?int}>
     */
    public static function invalidBaselineProvider(): array
    {
        return [
            'not valid JSON' => [
                'not json',
                'Invalid baseline: file is not valid JSON or is empty',
                null,
            ],
            'missing generated_at' => [
                '{"version":"1.0.0","errors":{},"dont_report":["baseline-waived-analyzer"]}',
                "Invalid baseline: missing 'generated_at' field",
                null,
            ],
            'missing version' => [
                '{"generated_at":"2024-01-01T00:00:00Z","errors":{},"dont_report":["baseline-waived-analyzer"]}',
                "Invalid baseline: missing 'version' field",
                null,
            ],
            'missing errors' => [
                '{"generated_at":"2024-01-01T00:00:00Z","version":"1.0.0","dont_report":["baseline-waived-analyzer"]}',
                "Invalid baseline: missing 'errors' field",
                null,
            ],
            'errors not an array' => [
                '{"generated_at":"2024-01-01T00:00:00Z","version":"1.0.0","errors":"not-an-array","dont_report":["baseline-waived-analyzer"]}',
                "Invalid baseline: 'errors' must be an array",
                null,
            ],
            // A valid baseline carrying the waiver, which the run must not be able to read.
            'unreadable file' => [
                '{"generated_at":"2024-01-01T00:00:00Z","version":"1.0.0","errors":{},"dont_report":["baseline-waived-analyzer"]}',
                'Invalid baseline: file is not valid JSON or is empty',
                0000,
            ],
        ];
    }

    /**
     * @test
     *
     * @dataProvider invalidBaselineProvider
     */
    #[Test]
    #[DataProvider('invalidBaselineProvider')]
    public function an_invalid_baseline_does_not_waive_the_exit_code_through_its_dont_report(string $contents, string $expectedMessage, ?int $mode): void
    {
        // The filter step refuses an invalid baseline, so the exit code must not read the
        // same file's dont_report anyway: the run would print that the baseline is invalid
        // and then pass on the strength of it. Which stream the message lands on is pinned
        // by the stderr test below; here it only has to have been reported.
        [$exitCode, $stdout, $stderr] = $this->runAgainstBaselineContents($contents, $mode);

        $this->assertSame(1, $exitCode);
        $this->assertStringContainsString($expectedMessage, $stdout.$stderr);
    }

    /**
     * @test
     *
     * @dataProvider invalidBaselineProvider
     */
    #[Test]
    #[DataProvider('invalidBaselineProvider')]
    public function an_invalid_baseline_is_reported_on_stderr_so_json_on_stdout_stays_parseable(string $contents, string $expectedMessage, ?int $mode): void
    {
        [, $stdout, $stderr] = $this->runAgainstBaselineContents($contents, $mode);

        $this->assertIsArray(json_decode($stdout, true), 'stdout was not parseable JSON');
        $this->assertStringNotContainsString('Invalid baseline', $stdout);
        $this->assertStringContainsString($expectedMessage, $stderr);
    }

    /** @test */
    #[Test]
    public function a_valid_baseline_dont_report_still_waives_the_exit_code(): void
    {
        [$exitCode, $stdout, $stderr] = $this->runAgainstBaselineContents(
            '{"generated_at":"2024-01-01T00:00:00Z","version":"1.0.0","errors":{},"dont_report":["baseline-waived-analyzer"]}'
        );

        $this->assertSame(0, $exitCode);
        $this->assertIsArray(json_decode($stdout, true), 'stdout was not parseable JSON');
        $this->assertStringContainsString('Using 1 analyzer(s) from baseline dont_report', $stderr);
        $this->assertStringNotContainsString('Invalid baseline', $stderr);
    }

    /** @test */
    #[Test]
    public function a_baseline_dont_report_does_not_outlive_the_run_that_applied_it(): void
    {
        // Artisan reuses one command instance across calls in a process, such as a queue
        // worker or this suite, so the remembered waiver must be cleared per run. Otherwise a
        // later run without --baseline would still be waived by an earlier run's baseline.
        [$baselineExitCode] = $this->runAgainstBaselineContents(
            '{"generated_at":"2024-01-01T00:00:00Z","version":"1.0.0","errors":{},"dont_report":["baseline-waived-analyzer"]}'
        );

        $plainExitCode = Artisan::call('shield:analyze', ['--format' => 'json']);

        $this->assertSame(0, $baselineExitCode);
        $this->assertSame(1, $plainExitCode);
    }

    /** @test */
    #[Test]
    public function a_missing_baseline_file_neither_waives_the_exit_code_nor_reports_an_invalid_baseline(): void
    {
        [$exitCode, $stdout, $stderr] = $this->runAgainstBaselineContents(null);

        $this->assertSame(1, $exitCode);
        $this->assertIsArray(json_decode($stdout, true), 'stdout was not parseable JSON');
        $this->assertStringContainsString('No baseline file found', $stderr);
        $this->assertStringNotContainsString('Invalid baseline', $stderr);
    }

    /**
     * Run `shield:analyze --baseline --format=json` with one High finding from
     * baseline-waived-analyzer, against a baseline file holding $contents (no file at all
     * when null) with $mode applied when given, and stdout and stderr captured separately.
     *
     * @return array{int, string, string} exit code, stdout, stderr
     */
    private function runAgainstBaselineContents(?string $contents, ?int $mode = null): array
    {
        // Root reads a file whatever its mode, so an unreadable fixture cannot be built.
        if ($mode !== null && function_exists('posix_geteuid') && posix_geteuid() === 0) {
            $this->markTestSkipped('File modes do not restrict root');
        }

        $this->registerManagerWithResults([
            AnalysisResult::failed('baseline-waived-analyzer', 'Found 1 issue', [
                new Issue(
                    message: 'Synthetic high finding',
                    location: new Location('/app/Sample.php', 7),
                    severity: Severity::High,
                    recommendation: 'Address the sample',
                ),
            ]),
        ]);

        $baselinePath = $this->uniqueTempPath('shieldci-baseline-validity-').'.json';
        if ($contents !== null) {
            file_put_contents($baselinePath, $contents);
        }
        if ($mode !== null) {
            chmod($baselinePath, $mode);
        }
        config([
            'shieldci.baseline_file' => $baselinePath,
            'shieldci.fail_on' => 'high',
        ]);

        $stdoutStream = fopen('php://memory', 'w+');
        $stderrStream = fopen('php://memory', 'w+');
        $this->assertIsResource($stdoutStream);
        $this->assertIsResource($stderrStream);

        try {
            $exitCode = Artisan::call(
                'shield:analyze',
                ['--baseline' => true, '--format' => 'json'],
                new AnalyzeCommandTwoStreamOutput($stdoutStream, $stderrStream)
            );
        } finally {
            if ($mode !== null) {
                @chmod($baselinePath, 0644);
            }
            @unlink($baselinePath);
        }

        rewind($stdoutStream);
        rewind($stderrStream);
        $stdout = (string) stream_get_contents($stdoutStream);
        $stderr = (string) stream_get_contents($stderrStream);
        fclose($stdoutStream);
        fclose($stderrStream);

        return [$exitCode, $stdout, $stderr];
    }

    /** @test */
    #[Test]
    public function it_fails_on_medium_severity_when_fail_on_medium(): void
    {
        config(['shieldci.fail_on' => 'medium']);
        $this->registerFailedAnalyzersWithSeverity(Severity::Medium);

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertFailed();
    }

    /** @test */
    #[Test]
    public function it_fails_on_critical_severity_when_fail_on_critical(): void
    {
        config(['shieldci.fail_on' => 'critical']);
        $this->registerFailedAnalyzersWithSeverity(Severity::Critical);

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertFailed();
    }

    /** @test */
    #[Test]
    public function it_succeeds_on_medium_severity_when_fail_on_critical(): void
    {
        config(['shieldci.fail_on' => 'critical']);
        $this->registerFailedAnalyzersWithSeverity(Severity::Medium);

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_succeeds_on_low_severity_when_fail_on_high(): void
    {
        config(['shieldci.fail_on' => 'high']);
        $this->registerFailedAnalyzersWithSeverity(Severity::Low);

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_succeeds_on_low_severity_when_fail_on_medium(): void
    {
        // fail_on=medium does not trigger on low severity (hits the break at L985)
        config(['shieldci.fail_on' => 'medium']);
        $this->registerFailedAnalyzersWithSeverity(Severity::Low);

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_warns_about_valid_category_with_no_registered_analyzers(): void
    {
        $this->registerTestAnalyzers();

        // 'reliability' is a valid Category enum value but no analyzers are
        // registered for it in registerTestAnalyzers(), so getByCategory returns empty.
        $this->artisan('shield:analyze', ['--category' => 'reliability'])
            ->assertFailed()
            ->expectsOutputToContain('No analyzers found for category');
    }

    /** @test */
    #[Test]
    public function it_runs_specific_analyzer_in_streaming_mode(): void
    {
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', [
            '--analyzer' => 'test-security-analyzer',
            '--format' => 'console',
        ])->assertSuccessful()
            ->expectsOutputToContain('Running analyzer');
    }

    /** @test */
    #[Test]
    public function it_runs_multiple_analyzers_in_streaming_mode(): void
    {
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', [
            '--analyzer' => 'test-security-analyzer,test-performance-analyzer',
            '--format' => 'console',
        ])->assertSuccessful()
            ->expectsOutputToContain('Running analyzers');
    }

    /** @test */
    #[Test]
    public function it_runs_category_filter_in_json_mode(): void
    {
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', [
            '--category' => 'security',
            '--format' => 'json',
        ])->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_validates_ignore_errors_with_conflicting_path_keys(): void
    {
        config(['shieldci.ignore_errors' => [
            'test-security-analyzer' => [
                ['path' => 'test.php', 'path_pattern' => '*.php'],
            ],
        ]]);
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful()
            ->expectsOutputToContain('Conflicting');
    }

    /** @test */
    #[Test]
    public function it_validates_ignore_errors_with_conflicting_message_keys(): void
    {
        config(['shieldci.ignore_errors' => [
            'test-security-analyzer' => [
                ['message' => 'test', 'message_pattern' => '*test*'],
            ],
        ]]);
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful()
            ->expectsOutputToContain('Conflicting');
    }

    /** @test */
    #[Test]
    public function it_validates_ignore_errors_with_empty_rules(): void
    {
        config(['shieldci.ignore_errors' => [
            'test-security-analyzer' => [],
        ]]);
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful()
            ->expectsOutputToContain('Empty rules');
    }

    /** @test */
    #[Test]
    public function it_validates_ignore_errors_with_invalid_keys(): void
    {
        config(['shieldci.ignore_errors' => [
            'test-security-analyzer' => [
                ['invalid_key' => 'value', 'path' => 'test.php'],
            ],
        ]]);
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful()
            ->expectsOutputToContain('Invalid keys');
    }

    /** @test */
    #[Test]
    public function it_partially_filters_ignore_errors_in_json_mode(): void
    {
        // Register analyzer with 2 issues, only 1 is filtered
        config([
            'shieldci.fail_on' => 'never',
            'shieldci.ignore_errors' => [
                'test-multi-issues' => [
                    ['path' => '/app/Vulnerable.php'],
                ],
            ],
        ]);
        $this->registerMultiIssueAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_partially_filters_ignore_errors_in_streaming_mode(): void
    {
        // Streaming mode uses filterSingleResultAgainstIgnoreErrors
        config([
            'shieldci.fail_on' => 'never',
            'shieldci.ignore_errors' => [
                'test-multi-issues' => [
                    ['path' => '/app/Vulnerable.php'],
                ],
            ],
        ]);
        $this->registerMultiIssueAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'console'])
            ->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_partially_filters_baseline_issues(): void
    {
        // Register analyzer with 2 issues, baseline matches only 1
        $this->registerMultiIssueAnalyzers();

        $baselinePath = base_path('tests/test-baseline-partial.json');
        $issueHash = hash('sha256', json_encode([
            'file' => '/app/Vulnerable.php',
            'line' => 42,
            'message' => 'SQL Injection vulnerability',
        ]) ?: '');

        $baseline = [
            'generated_at' => '2024-01-01T00:00:00Z',
            'version' => '1.0.0',
            'errors' => [
                'test-multi-issues' => [
                    ['hash' => $issueHash],
                ],
            ],
        ];

        file_put_contents($baselinePath, json_encode($baseline));
        config([
            'shieldci.baseline_file' => $baselinePath,
            'shieldci.fail_on' => 'never',
        ]);

        $this->artisan('shield:analyze', ['--baseline' => true, '--format' => 'json'])
            ->assertSuccessful();

        @unlink($baselinePath);
    }

    /** @test */
    #[Test]
    public function it_handles_singular_grammar_fix_in_partial_filter(): void
    {
        // 2 issues in message "Found 2 security issues", one gets filtered to "Found 1 security issue"
        config([
            'shieldci.fail_on' => 'never',
            'shieldci.ignore_errors' => [
                'test-multi-issues' => [
                    ['path' => '/app/Vulnerable.php'],
                ],
            ],
        ]);
        $this->registerMultiIssueAnalyzers('Found 2 security issues');

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_filters_with_ignore_errors_recommendation_matching(): void
    {
        config([
            'shieldci.fail_on' => 'never',
            'shieldci.ignore_errors' => [
                'test-security-failed' => [
                    ['message_pattern' => '*prepared statements*'],
                ],
            ],
        ]);
        $this->registerFailedAnalyzers();

        // The recommendation "Use prepared statements" should match
        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_validates_ignore_errors_with_invalid_glob_pattern(): void
    {
        config(['shieldci.ignore_errors' => [
            'test-security-analyzer' => [
                ['path_pattern' => '**test'],
            ],
        ]]);
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful()
            ->expectsOutputToContain('Invalid glob pattern');
    }

    /** @test */
    #[Test]
    public function it_validates_ignore_errors_with_empty_rule(): void
    {
        config(['shieldci.ignore_errors' => [
            'test-security-analyzer' => [
                [],
            ],
        ]]);
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful()
            ->expectsOutputToContain('Empty rule');
    }

    /** @test */
    #[Test]
    public function it_validates_ignore_errors_with_non_array_rules(): void
    {
        config(['shieldci.ignore_errors' => [
            'test-security-analyzer' => 'invalid',
        ]]);
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful()
            ->expectsOutputToContain('expected array');
    }

    /** @test */
    #[Test]
    public function it_validates_ignore_errors_with_non_array_rule(): void
    {
        config(['shieldci.ignore_errors' => [
            'test-security-analyzer' => [
                'not-an-array',
            ],
        ]]);
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful()
            ->expectsOutputToContain('expected array');
    }

    /** @test */
    #[Test]
    public function it_warns_about_baseline_with_invalid_errors_field(): void
    {
        $this->registerFailedAnalyzers();

        $baselinePath = base_path('tests/test-baseline-bad-errors.json');
        $baseline = [
            'generated_at' => '2024-01-01T00:00:00Z',
            'version' => '1.0.0',
            'errors' => 'not-an-array',
        ];
        file_put_contents($baselinePath, json_encode($baseline));
        config([
            'shieldci.baseline_file' => $baselinePath,
            'shieldci.fail_on' => 'never',
        ]);

        $this->artisan('shield:analyze', ['--baseline' => true, '--format' => 'json'])
            ->assertSuccessful()
            ->expectsOutputToContain('errors');

        @unlink($baselinePath);
    }

    /** @test */
    #[Test]
    public function it_fails_on_warnings_with_low_fail_on(): void
    {
        config(['shieldci.fail_on' => 'low']);
        $this->registerWarningAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertFailed();
    }

    /** @test */
    #[Test]
    public function it_succeeds_on_warnings_with_high_fail_on(): void
    {
        config(['shieldci.fail_on' => 'high']);
        $this->registerWarningAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_fails_on_warnings_with_medium_severity_and_medium_fail_on(): void
    {
        config(['shieldci.fail_on' => 'medium']);
        $this->registerWarningAnalyzersWithSeverity(Severity::Medium);

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertFailed();
    }

    /** @test */
    #[Test]
    public function it_succeeds_on_low_warnings_with_medium_fail_on(): void
    {
        config(['shieldci.fail_on' => 'medium']);
        $this->registerWarningAnalyzers(); // Low severity

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_handles_baseline_dont_report_in_exit_code(): void
    {
        config(['shieldci.fail_on' => 'medium']);
        $this->registerFailedAnalyzersWithSeverity(Severity::Medium);

        $baselinePath = base_path('tests/test-baseline-dont-report-exit.json');
        $baseline = [
            'generated_at' => '2024-01-01T00:00:00Z',
            'version' => '1.0.0',
            'errors' => [],
            'dont_report' => ['test-severity-failed'],
        ];

        file_put_contents($baselinePath, json_encode($baseline));
        config(['shieldci.baseline_file' => $baselinePath]);

        $this->artisan('shield:analyze', ['--baseline' => true, '--format' => 'json'])
            ->assertSuccessful();

        @unlink($baselinePath);
    }

    /** @test */
    #[Test]
    public function it_validates_empty_string_analyzer_option(): void
    {
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', [
            '--analyzer' => ',',
        ])->assertFailed();
    }

    /** @test */
    #[Test]
    public function it_handles_skipped_analyzers_in_streaming_mode(): void
    {
        config(['shieldci.fail_on' => 'never']);
        $this->registerAnalyzersWithSkipped();

        $this->artisan('shield:analyze')
            ->assertSuccessful()
            ->expectsOutputToContain('skipped');
    }

    /** @test */
    #[Test]
    public function it_handles_skipped_analyzers_in_json_mode(): void
    {
        config(['shieldci.fail_on' => 'never']);
        $this->registerAnalyzersWithSkipped();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_handles_skipped_analyzers_with_category_filter_in_json(): void
    {
        config(['shieldci.fail_on' => 'never']);
        $this->registerAnalyzersWithSkipped();

        $this->artisan('shield:analyze', ['--category' => 'security', '--format' => 'json'])
            ->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_handles_skipped_analyzers_with_category_in_streaming(): void
    {
        config(['shieldci.fail_on' => 'never']);
        $this->registerAnalyzersWithSkipped();

        $this->artisan('shield:analyze', ['--category' => 'security'])
            ->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_does_not_error_when_analyzer_option_targets_a_skipped_analyzer(): void
    {
        config(['shieldci.fail_on' => 'never']);
        $this->registerAnalyzersWithSkipped();

        $this->artisan('shield:analyze', ['--analyzer' => 'test-skipped-analyzer'])
            ->assertSuccessful()
            ->expectsOutputToContain('skipped');
    }

    /** @test */
    #[Test]
    public function it_shows_warning_for_skipped_analyzer_in_validate_options(): void
    {
        config(['shieldci.fail_on' => 'never']);
        $this->registerAnalyzersWithSkipped();

        $this->artisan('shield:analyze', ['--analyzer' => 'test-skipped-analyzer'])
            ->assertSuccessful()
            ->expectsOutputToContain('⚠');
    }

    /** @test */
    #[Test]
    public function it_includes_skipped_result_when_analyzer_option_targets_skipped_in_json_mode(): void
    {
        config(['shieldci.fail_on' => 'never']);
        $this->registerAnalyzersWithSkipped();

        $this->artisan('shield:analyze', ['--analyzer' => 'test-skipped-analyzer', '--format' => 'json'])
            ->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_shows_analyzer_display_name_not_id_when_targeted_analyzer_is_skipped(): void
    {
        config(['shieldci.fail_on' => 'never']);
        $this->registerAnalyzersWithSkipped();

        $this->artisan('shield:analyze', ['--analyzer' => 'test-skipped-analyzer'])
            ->assertSuccessful()
            ->expectsOutputToContain('Test Skipped Analyzer');
    }

    /** @test */
    #[Test]
    public function it_saves_a_json_report_at_the_base_path_even_in_console_format(): void
    {
        $this->registerTestAnalyzers();

        // Both halves of the promise in one test: the relative path resolves against
        // base_path() rather than the process working directory, and the .json name the
        // validator insists on holds JSON rather than the console banner.
        $outputPath = base_path('tests/shieldci-console-report.json');
        @unlink($outputPath);

        $this->artisan('shield:analyze', [
            '--format' => 'console',
            '--output' => 'tests/shieldci-console-report.json',
        ])->assertSuccessful();

        $this->assertFileExists($outputPath);

        $contents = file_get_contents($outputPath);
        @unlink($outputPath);

        $this->assertIsString($contents);
        $this->assertStringNotContainsString("\033[", $contents);

        $decoded = json_decode($contents, true);
        $this->assertIsArray($decoded);
        $this->assertArrayHasKey('summary', $decoded);
    }

    /** @test */
    #[Test]
    public function it_validates_null_baseline(): void
    {
        $this->registerFailedAnalyzers();

        $baselinePath = base_path('tests/test-baseline-null.json');
        file_put_contents($baselinePath, 'null');
        config([
            'shieldci.baseline_file' => $baselinePath,
            'shieldci.fail_on' => 'never',
        ]);

        $this->artisan('shield:analyze', ['--baseline' => true, '--format' => 'json'])
            ->assertSuccessful()
            ->expectsOutputToContain('baseline');

        @unlink($baselinePath);
    }

    /** @test */
    #[Test]
    public function it_fully_filters_all_issues_via_ignore_errors_in_streaming_mode(): void
    {
        // When ALL issues match ignore_errors, status becomes Passed and message changes
        config([
            'shieldci.fail_on' => 'never',
            'shieldci.ignore_errors' => [
                'test-multi-issues' => [
                    ['path' => '/app/Vulnerable.php'],
                    ['path' => '/app/Other.php'],
                ],
            ],
        ]);
        $this->registerMultiIssueAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'console'])
            ->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_skips_ignore_errors_for_analyzer_not_in_config(): void
    {
        // ignore_errors config exists but for a different analyzer ID
        config([
            'shieldci.fail_on' => 'never',
            'shieldci.ignore_errors' => [
                'some-other-analyzer' => [
                    ['path' => '/app/Something.php'],
                ],
            ],
        ]);
        $this->registerFailedAnalyzers();

        // test-security-failed is NOT in ignore_errors, so line 953 is hit
        $this->artisan('shield:analyze', ['--format' => 'console'])
            ->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_fully_filters_all_issues_via_ignore_errors_in_json_mode(): void
    {
        config([
            'shieldci.fail_on' => 'never',
            'shieldci.ignore_errors' => [
                'test-multi-issues' => [
                    ['path' => '/app/Vulnerable.php'],
                    ['path' => '/app/Other.php'],
                ],
            ],
        ]);
        $this->registerMultiIssueAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_validates_invalid_category_option(): void
    {
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', ['--category' => 'nonexistent-category'])
            ->assertFailed();
    }

    /** @test */
    #[Test]
    public function it_counts_skipped_without_category_config_in_streaming(): void
    {
        config(['shieldci.analyzers' => []]);
        $this->registerAnalyzersWithSkipped();

        $this->artisan('shield:analyze')
            ->assertSuccessful()
            ->expectsOutputToContain('skipped');
    }

    /** @test */
    #[Test]
    public function it_counts_skipped_without_category_config_in_json(): void
    {
        config(['shieldci.analyzers' => []]);
        $this->registerAnalyzersWithSkipped();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_handles_string_category_in_report_card(): void
    {
        config(['shieldci.fail_on' => 'never']);
        $this->registerAnalyzersWithStringCategory();

        $this->artisan('shield:analyze')
            ->assertSuccessful()
            ->expectsOutputToContain('Report Card');
    }

    /** @test */
    #[Test]
    public function it_handles_invalid_category_value_in_report_card(): void
    {
        config(['shieldci.fail_on' => 'never']);
        $this->registerAnalyzersWithInvalidCategory();

        $this->artisan('shield:analyze')
            ->assertSuccessful()
            ->expectsOutputToContain('Report Card');
    }

    /** @test */
    #[Test]
    public function it_handles_null_category_in_report_card(): void
    {
        config(['shieldci.fail_on' => 'never']);
        $this->registerAnalyzersWithNullCategory();

        $this->artisan('shield:analyze')
            ->assertSuccessful()
            ->expectsOutputToContain('Report Card');
    }

    /** @test */
    #[Test]
    public function it_falls_back_when_all_results_are_skipped(): void
    {
        config(['shieldci.fail_on' => 'never']);
        $this->registerAllSkippedAnalyzers();

        $this->artisan('shield:analyze')
            ->assertSuccessful()
            ->expectsOutputToContain('Report Card');
    }

    /** @test */
    #[Test]
    public function it_rejects_non_writable_output_directory(): void
    {
        $this->registerTestAnalyzers();

        $readOnlyDir = base_path('tests/readonly-'.getmypid().'_'.bin2hex(random_bytes(8)));
        mkdir($readOnlyDir, 0555);

        $relativeDir = str_replace(base_path().'/', '', $readOnlyDir);

        try {
            $this->artisan('shield:analyze', [
                '--format' => 'json',
                '--output' => $relativeDir.'/report.json',
            ])->assertFailed();
        } finally {
            chmod($readOnlyDir, 0755);
            rmdir($readOnlyDir);
        }
    }

    /** @test */
    #[Test]
    public function it_handles_non_array_ignore_error_entry_at_runtime(): void
    {
        // Non-array entries in ignore_errors should be skipped during runtime filtering
        config([
            'shieldci.fail_on' => 'never',
            'shieldci.ignore_errors' => [
                'test-security-failed' => [
                    'string-not-array', // non-array entry
                    ['path' => '/app/Vulnerable.php'], // valid entry
                ],
            ],
        ]);
        $this->registerFailedAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_skips_empty_ignore_error_rule_at_runtime(): void
    {
        // Empty rules (no path/message/pattern keys) should be skipped during filtering
        config([
            'shieldci.fail_on' => 'never',
            'shieldci.ignore_errors' => [
                'test-security-failed' => [
                    [], // empty rule
                    ['path' => '/app/Vulnerable.php'], // valid entry
                ],
            ],
        ]);
        $this->registerFailedAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_handles_non_array_baseline_issue_entry(): void
    {
        $this->registerFailedAnalyzers();

        $baselinePath = base_path('tests/test-baseline-non-array.json');
        $baseline = [
            'generated_at' => '2024-01-01T00:00:00Z',
            'version' => '1.0.0',
            'errors' => [
                'test-security-failed' => [
                    'string-not-array', // non-array entry should be skipped
                ],
            ],
        ];

        file_put_contents($baselinePath, json_encode($baseline));
        config([
            'shieldci.baseline_file' => $baselinePath,
            'shieldci.fail_on' => 'never',
        ]);

        $this->artisan('shield:analyze', ['--baseline' => true, '--format' => 'json'])
            ->assertSuccessful();

        @unlink($baselinePath);
    }

    /** @test */
    #[Test]
    public function it_handles_baseline_without_errors_key(): void
    {
        $this->registerFailedAnalyzers();

        $baselinePath = base_path('tests/test-baseline-no-errors.json');
        $baseline = [
            'generated_at' => '2024-01-01T00:00:00Z',
            'version' => '1.0.0',
            // No 'errors' key at all
        ];

        file_put_contents($baselinePath, json_encode($baseline));
        config([
            'shieldci.baseline_file' => $baselinePath,
            'shieldci.fail_on' => 'never',
        ]);

        $this->artisan('shield:analyze', ['--baseline' => true, '--format' => 'json'])
            ->assertSuccessful();

        @unlink($baselinePath);
    }

    /** @test */
    #[Test]
    public function it_handles_string_category_in_skipped_streaming_output(): void
    {
        config(['shieldci.fail_on' => 'never']);
        $this->registerAnalyzersWithStringCategorySkipped();

        $this->artisan('shield:analyze')
            ->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_returns_empty_results_when_no_analyzers_run(): void
    {
        /** @phpstan-ignore-next-line */
        $this->app->singleton(AnalyzerManager::class, function ($app) {
            /** @var MockInterface&AnalyzerManager $manager */
            $manager = Mockery::mock(AnalyzerManager::class);

            $manager->shouldReceive('getAnalyzers')
                ->andReturn(collect());
            $this->stubRegisteredAnalyzerIds($manager, []);

            $manager->shouldReceive('getByCategory')
                ->with(Mockery::any())
                ->andReturn(collect());

            $manager->shouldReceive('getSkippedAnalyzers')
                ->andReturn(collect());

            $manager->shouldReceive('runAll')
                ->andReturn(collect());

            $manager->shouldReceive('clearParserCache')
                ->andReturn(null);
            $manager->shouldReceive('resetParseFailures')->andReturn(null);

            return $manager;
        });

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertFailed()
            ->expectsOutputToContain('No analyzers were run');
    }

    // ==========================================
    // Inline @shieldci-ignore suppression tests
    // ==========================================

    /**
     * @var list<string> Temp files/dirs to clean up
     */
    private array $tempPaths = [];

    private function createTempPhpFile(string $content): string
    {
        $dir = $this->uniqueTempPath('shieldci-cmd-test-');
        mkdir($dir, 0755, true);
        $path = $dir.'/test_'.uniqid().'.php';
        file_put_contents($path, $content);
        $this->tempPaths[] = $dir;

        return $path;
    }

    private function cleanupTempPaths(): void
    {
        foreach ($this->tempPaths as $dir) {
            if (is_dir($dir)) {
                $files = glob($dir.'/*');
                if ($files !== false) {
                    array_map('unlink', $files);
                }
                rmdir($dir);
            }
        }
        $this->tempPaths = [];
    }

    /**
     * Run shield:analyze --format=json with $cwd as the working directory, restoring the
     * previous one afterwards, and answer the decoded report. The cwd is asserted inside
     * the run so a chdir() that silently did nothing cannot make a test pass vacuously.
     *
     * @param  array<string, mixed>  $parameters
     * @return array<string, mixed>
     */
    private function analyzeJsonFrom(string $cwd, array $parameters = []): array
    {
        $previous = getcwd();
        $this->assertIsString($previous);
        $this->assertTrue(chdir($cwd));

        try {
            $this->assertSame(realpath($cwd), realpath((string) getcwd()));
            Artisan::call('shield:analyze', $parameters + ['--format' => 'json']);
        } finally {
            chdir($previous);
        }

        $output = Artisan::output();
        $decoded = json_decode(substr($output, (int) strpos($output, '{')), true);
        $this->assertIsArray($decoded, $output);

        /** @var array<string, mixed> $decoded */
        return $decoded;
    }

    /** @test */
    #[Test]
    public function inline_suppression_holds_when_cwd_is_not_the_project_root(): void
    {
        $base = $this->makeTempDirectory();
        $elsewhere = $this->makeTempDirectory();
        $this->assertTrue(@mkdir($base.'/app', 0755, true));
        file_put_contents($base.'/app/bad_name.php', "<?php\nnamespace App;\n// @shieldci-ignore naming-convention\nclass bad_name {}\n");
        $this->app?->setBasePath($base);
        config(['shieldci.paths.analyze' => ['app'], 'shieldci.fail_on' => 'never']);

        $json = $this->analyzeJsonFrom($elsewhere, ['--analyzer' => 'naming-convention']);

        $this->assertSame([], data_get($json, 'results.0.issues'));
        $this->assertSame(
            '@shieldci-ignore at app/bad_name.php:4',
            data_get($json, 'results.0.suppressed_issues.0.suppression.description')
        );
    }

    /** @test */
    #[Test]
    public function unsuppressed_issue_is_still_reported_when_cwd_is_not_the_project_root(): void
    {
        $base = $this->makeTempDirectory();
        $elsewhere = $this->makeTempDirectory();
        $this->assertTrue(@mkdir($base.'/app', 0755, true));
        file_put_contents($base.'/app/bad_name.php', "<?php\nnamespace App;\n\nclass bad_name {}\n");
        $this->app?->setBasePath($base);
        config(['shieldci.paths.analyze' => ['app'], 'shieldci.fail_on' => 'never']);

        $json = $this->analyzeJsonFrom($elsewhere, ['--analyzer' => 'naming-convention']);

        $this->assertSame('app/bad_name.php', data_get($json, 'results.0.issues.0.location.file'));
        $this->assertSame(4, data_get($json, 'results.0.issues.0.location.line'));
    }

    /**
     * @return array<string, array{bool, bool, bool, bool, int}>
     */
    public static function inlineSuppressionWorkingDirectoryCases(): array
    {
        // [relative location, cwd is the base, base file carries the comment, cwd holds a suppressing decoy, issues left]
        return [
            'relative location, cwd outside the base, suppressed' => [true, false, true, false, 0],
            'relative location, cwd is the base, suppressed' => [true, true, true, false, 0],
            'absolute location, cwd outside the base, suppressed' => [false, false, true, false, 0],
            'relative location, cwd outside the base, not suppressed' => [true, false, false, false, 1],
            'relative location, only a decoy under the cwd carries the comment' => [true, false, false, true, 1],
        ];
    }

    /**
     * @test
     *
     * @dataProvider inlineSuppressionWorkingDirectoryCases
     */
    #[Test]
    #[DataProvider('inlineSuppressionWorkingDirectoryCases')]
    public function inline_suppression_reads_the_file_under_the_base_path_whatever_the_working_directory(
        bool $relative,
        bool $cwdIsBase,
        bool $commented,
        bool $decoy,
        int $expectedIssues,
    ): void {
        $base = $this->makeTempDirectory();
        $elsewhere = $this->makeTempDirectory();
        $this->assertTrue(@mkdir($base.'/app', 0755, true));
        $comment = $commented ? '// @shieldci-ignore sql-injection' : '// unrelated';
        file_put_contents($base.'/app/Query.php', "<?php\n{$comment}\n\$rows = DB::select(\$sql);\n");

        if ($decoy) {
            $this->assertTrue(@mkdir($elsewhere.'/app', 0755, true));
            file_put_contents($elsewhere.'/app/Query.php', "<?php\n// @shieldci-ignore sql-injection\n\$rows = DB::select(\$sql);\n");
        }

        $this->app?->setBasePath($base);
        $file = $relative ? 'app/Query.php' : $base.'/app/Query.php';

        $this->registerManagerWithResults([new AnalysisResult(
            analyzerId: 'sql-injection',
            status: Status::Failed,
            message: 'Found 1 issues',
            issues: [
                new Issue(
                    message: 'SQL Injection detected',
                    location: new Location($file, 3),
                    severity: Severity::Critical,
                    recommendation: 'Use prepared statements',
                ),
            ],
            executionTime: 0.1,
            metadata: [
                'id' => 'sql-injection',
                'name' => 'SQL Injection',
                'description' => 'Detects SQL injection',
                'category' => Category::Security,
                'severity' => Severity::Critical,
            ],
        )]);
        config(['shieldci.fail_on' => 'never']);

        $json = $this->analyzeJsonFrom($cwdIsBase ? $base : $elsewhere);

        $issues = data_get($json, 'results.0.issues');
        $this->assertIsArray($issues);
        $this->assertCount($expectedIssues, $issues);

        if ($expectedIssues === 0) {
            // The record keeps the location as the analyzer reported it, not the resolved path.
            $this->assertSame(
                '@shieldci-ignore at '.$file.':3',
                data_get($json, 'results.0.suppressed_issues.0.suppression.description')
            );
        }
    }

    /**
     * @return array<string, array{string, string, bool, string}>
     */
    public static function issueFileResolutionCases(): array
    {
        return [
            'posix relative' => ['/srv/app', 'app/Models/User.php', false, '/srv/app/app/Models/User.php'],
            'posix relative, base with trailing slash' => ['/srv/app/', 'app/User.php', false, '/srv/app/app/User.php'],
            'posix absolute is kept' => ['/srv/app', '/etc/php/8.3/php.ini', false, '/etc/php/8.3/php.ini'],
            'windows relative with backslashes' => ['C:\\www\\app', 'app\\User.php', true, 'C:\\www\\app/app\\User.php'],
            'windows relative, base with trailing backslash' => ['C:\\www\\app\\', 'app/User.php', true, 'C:\\www\\app/app/User.php'],
            'windows drive absolute is kept' => ['C:\\www\\app', 'D:\\php\\php.ini', true, 'D:\\php\\php.ini'],
            'windows drive absolute with slashes is kept' => ['C:\\www\\app', 'D:/php/php.ini', true, 'D:/php/php.ini'],
            'windows UNC is kept' => ['C:\\www\\app', '\\\\server\\share\\php.ini', true, '\\\\server\\share\\php.ini'],
            'windows rooted slash is kept' => ['C:\\www\\app', '/php/php.ini', true, '/php/php.ini'],
        ];
    }

    /**
     * @test
     *
     * @dataProvider issueFileResolutionCases
     */
    #[Test]
    #[DataProvider('issueFileResolutionCases')]
    public function issue_file_is_resolved_against_the_base_path(string $basePath, string $file, bool $windows, string $expected): void
    {
        $method = new \ReflectionMethod(AnalyzeCommand::class, 'resolveIssueFile');
        $method->setAccessible(true);

        $this->assertSame($expected, $method->invoke(null, $file, $basePath, $windows));
    }

    /** @test */
    #[Test]
    public function inline_suppression_filters_issues_in_json_mode(): void
    {
        $file = $this->createTempPhpFile(<<<'PHP'
<?php
// @shieldci-ignore
$result = DB::select("SELECT * FROM users WHERE id = $id");
PHP);

        $result = new AnalysisResult(
            analyzerId: 'sql-injection',
            status: Status::Failed,
            message: 'Found 1 issues',
            issues: [
                new Issue(
                    message: 'SQL Injection detected',
                    location: new Location($file, 3),
                    severity: Severity::Critical,
                    recommendation: 'Use prepared statements',
                ),
            ],
            executionTime: 0.1,
            metadata: [
                'id' => 'sql-injection',
                'name' => 'SQL Injection',
                'description' => 'Detects SQL injection',
                'category' => Category::Security,
                'severity' => Severity::Critical,
            ],
        );

        $this->registerManagerWithResults([$result]);
        config(['shieldci.fail_on' => 'never']);

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful()
            ->expectsOutputToContain('"status": "passed"');

        $this->cleanupTempPaths();
    }

    /** @test */
    #[Test]
    public function inline_suppression_filters_issues_in_streaming_mode(): void
    {
        $file = $this->createTempPhpFile(<<<'PHP'
<?php
// @shieldci-ignore
$result = DB::select("SELECT * FROM users WHERE id = $id");
PHP);

        $result = new AnalysisResult(
            analyzerId: 'sql-injection',
            status: Status::Failed,
            message: 'Found 1 issues',
            issues: [
                new Issue(
                    message: 'SQL Injection detected',
                    location: new Location($file, 3),
                    severity: Severity::Critical,
                    recommendation: 'Use prepared statements',
                ),
            ],
            executionTime: 0.1,
            metadata: [
                'id' => 'sql-injection',
                'name' => 'SQL Injection',
                'description' => 'Detects SQL injection',
                'category' => Category::Security,
                'severity' => Severity::Critical,
            ],
        );

        $this->registerManagerWithResults([$result]);
        config(['shieldci.fail_on' => 'never']);

        $output = $this->artisan('shield:analyze', ['--format' => 'console']);
        $output->assertSuccessful();

        $this->cleanupTempPaths();
    }

    /** @test */
    #[Test]
    public function suppressed_issues_note_appears_directly_below_analyzer_status_with_no_blank_line(): void
    {
        $file = $this->createTempPhpFile(<<<'PHP'
<?php
// @shieldci-ignore
$result = DB::select("SELECT * FROM users WHERE id = $id");
PHP);

        $result = new AnalysisResult(
            analyzerId: 'sql-injection',
            status: Status::Failed,
            message: 'Found 1 issues',
            issues: [
                new Issue(
                    message: 'SQL Injection detected',
                    location: new Location($file, 3),
                    severity: Severity::Critical,
                    recommendation: 'Use prepared statements',
                ),
            ],
            executionTime: 0.1,
            metadata: [
                'id' => 'sql-injection',
                'name' => 'SQL Injection',
                'description' => 'Detects SQL injection',
                'category' => Category::Security,
                'severity' => Severity::Critical,
            ],
        );

        $this->registerManagerWithResults([$result]);
        config(['shieldci.fail_on' => 'never']);

        Artisan::call('shield:analyze', ['--format' => 'console']);
        $output = Artisan::output();

        // Note must be present
        $this->assertStringContainsString('(1 issue suppressed — use --format=json to see details)', $output);

        // Note must appear on the line immediately following the analyzer status (no blank line between)
        $lines = explode("\n", $output);
        $statusIdx = null;
        foreach ($lines as $i => $line) {
            if (str_contains($line, 'Analyzer 1/1:')) {
                $statusIdx = $i;
                break;
            }
        }
        $this->assertNotNull($statusIdx, 'Analyzer status line not found in output');
        $this->assertStringContainsString(
            'issue suppressed',
            $lines[$statusIdx + 1] ?? '',
            'Suppressed note must appear on the line immediately after the analyzer status (no blank line between)'
        );

        $this->cleanupTempPaths();
    }

    /** @test */
    #[Test]
    public function inline_suppression_partial_filtering_keeps_unsuppressed_issues(): void
    {
        $file = $this->createTempPhpFile(<<<'PHP'
<?php
// @shieldci-ignore sql-injection
$result = DB::select("SELECT * FROM users WHERE id = $id");

echo $userInput;
PHP);

        $result = new AnalysisResult(
            analyzerId: 'sql-injection',
            status: Status::Failed,
            message: 'Found 2 issues',
            issues: [
                new Issue(
                    message: 'SQL Injection on suppressed line',
                    location: new Location($file, 3),
                    severity: Severity::High,
                    recommendation: 'Use prepared statements',
                ),
                new Issue(
                    message: 'SQL Injection on unsuppressed line',
                    location: new Location($file, 5),
                    severity: Severity::High,
                    recommendation: 'Use prepared statements',
                ),
            ],
            executionTime: 0.1,
            metadata: [
                'id' => 'sql-injection',
                'name' => 'SQL Injection',
                'description' => 'Detects SQL injection',
                'category' => Category::Security,
                'severity' => Severity::High,
            ],
        );

        $this->registerManagerWithResults([$result]);
        config(['shieldci.fail_on' => 'never']);

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful()
            ->expectsOutputToContain('SQL Injection on unsuppressed line');

        $this->cleanupTempPaths();
    }

    /** @test */
    #[Test]
    public function inline_suppression_all_issues_suppressed_changes_status_to_passed(): void
    {
        $file = $this->createTempPhpFile(<<<'PHP'
<?php
// @shieldci-ignore
$a = DB::select("SELECT * FROM users WHERE id = $id");
// @shieldci-ignore
$b = DB::select("SELECT * FROM posts WHERE id = $id");
PHP);

        $result = new AnalysisResult(
            analyzerId: 'sql-injection',
            status: Status::Failed,
            message: 'Found 2 issues',
            issues: [
                new Issue(
                    message: 'SQL Injection issue 1',
                    location: new Location($file, 3),
                    severity: Severity::High,
                    recommendation: 'Use prepared statements',
                ),
                new Issue(
                    message: 'SQL Injection issue 2',
                    location: new Location($file, 5),
                    severity: Severity::High,
                    recommendation: 'Use prepared statements',
                ),
            ],
            executionTime: 0.1,
            metadata: [
                'id' => 'sql-injection',
                'name' => 'SQL Injection',
                'description' => 'Detects SQL injection',
                'category' => Category::Security,
                'severity' => Severity::High,
            ],
        );

        $this->registerManagerWithResults([$result]);
        config(['shieldci.fail_on' => 'never']);

        $exitCode = Artisan::call('shield:analyze', ['--format' => 'json']);
        $output = Artisan::output();

        $this->assertSame(0, $exitCode);
        $this->assertStringContainsString('"status": "passed"', $output);
        $this->assertStringContainsString('All issues are suppressed via @shieldci-ignore', $output);

        $this->cleanupTempPaths();
    }

    /** @test */
    #[Test]
    public function inline_suppression_keeps_issues_without_location(): void
    {
        $file = $this->createTempPhpFile(<<<'PHP'
<?php
// @shieldci-ignore
$x = 1;
PHP);

        $result = new AnalysisResult(
            analyzerId: 'app-wide-check',
            status: Status::Failed,
            message: 'Found 1 issues',
            issues: [
                new Issue(
                    message: 'Application-wide issue with no location',
                    location: null,
                    severity: Severity::Medium,
                    recommendation: 'Fix it',
                ),
            ],
            executionTime: 0.1,
            metadata: [
                'id' => 'app-wide-check',
                'name' => 'App Wide Check',
                'description' => 'Tests app-wide issues',
                'category' => Category::Reliability,
                'severity' => Severity::Medium,
            ],
        );

        $this->registerManagerWithResults([$result]);
        config(['shieldci.fail_on' => 'never']);

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful()
            ->expectsOutputToContain('Application-wide issue with no location');

        $this->cleanupTempPaths();
    }

    /** @test */
    #[Test]
    public function inline_suppression_keeps_issues_with_line_zero(): void
    {
        $file = $this->createTempPhpFile(<<<'PHP'
<?php
// @shieldci-ignore
$x = 1;
PHP);

        $result = new AnalysisResult(
            analyzerId: 'line-zero-check',
            status: Status::Failed,
            message: 'Found 1 issues',
            issues: [
                new Issue(
                    message: 'Issue at line zero',
                    location: new Location($file, 0),
                    severity: Severity::Medium,
                    recommendation: 'Fix it',
                ),
            ],
            executionTime: 0.1,
            metadata: [
                'id' => 'line-zero-check',
                'name' => 'Line Zero Check',
                'description' => 'Tests line zero handling',
                'category' => Category::Reliability,
                'severity' => Severity::Medium,
            ],
        );

        $this->registerManagerWithResults([$result]);
        config(['shieldci.fail_on' => 'never']);

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful()
            ->expectsOutputToContain('Issue at line zero');

        $this->cleanupTempPaths();
    }

    /** @test */
    #[Test]
    public function inline_suppression_passes_non_analysis_result_unchanged(): void
    {
        $command = new AnalyzeCommand;

        // Initialize the suppression parser via reflection
        $parserProp = new \ReflectionProperty($command, 'suppressionParser');
        $parserProp->setAccessible(true);
        $parserProp->setValue($command, new InlineSuppressionParser);

        $method = new \ReflectionMethod($command, 'filterAgainstInlineSuppressions');
        $method->setAccessible(true);

        // Create a mock ResultInterface that is NOT an AnalysisResult
        /** @var ResultInterface&MockInterface $mockResult */
        $mockResult = Mockery::mock(ResultInterface::class);
        $mockResult->shouldReceive('getAnalyzerId')->andReturn('mock-analyzer');
        $mockResult->shouldReceive('getStatus')->andReturn(Status::Failed);
        $mockResult->shouldReceive('getMessage')->andReturn('Mock failed');
        $mockResult->shouldReceive('getIssues')->andReturn([]);
        $mockResult->shouldReceive('getExecutionTime')->andReturn(0.1);
        $mockResult->shouldReceive('getMetadata')->andReturn([]);
        $mockResult->shouldReceive('isSuccess')->andReturn(false);
        $mockResult->shouldReceive('toArray')->andReturn([]);

        $report = new AnalysisReport(
            projectId: 'test-project-id',
            laravelVersion: '11.0',
            packageVersion: '1.0.0',
            results: $this->resultsOf($mockResult),
            totalExecutionTime: 0.1,
            analyzedAt: new \DateTimeImmutable('2026-01-01T00:00:00Z'),
        );

        /** @var AnalysisReport $filteredReport */
        $filteredReport = $method->invoke($command, $report);

        // The non-AnalysisResult object should pass through unchanged
        $this->assertSame($mockResult, $filteredReport->results->first());
    }

    // ==========================================
    // adjustFilteredMessage tests (via reflection)
    // ==========================================

    /** @test */
    #[Test]
    public function adjust_filtered_message_all_filtered_returns_suppressed_message(): void
    {
        $command = new AnalyzeCommand;
        $method = new \ReflectionMethod($command, 'adjustFilteredMessage');
        $method->setAccessible(true);

        $result = $method->invoke($command, 'Found 3 issues', 3, 0);

        $this->assertSame('All issues are suppressed via @shieldci-ignore', $result);
    }

    /** @test */
    #[Test]
    public function adjust_filtered_message_none_filtered_returns_original(): void
    {
        $command = new AnalyzeCommand;
        $method = new \ReflectionMethod($command, 'adjustFilteredMessage');
        $method->setAccessible(true);

        $result = $method->invoke($command, 'Found 3 issues', 3, 3);

        $this->assertSame('Found 3 issues', $result);
    }

    /** @test */
    #[Test]
    public function adjust_filtered_message_partial_filter_updates_count(): void
    {
        $command = new AnalyzeCommand;
        $method = new \ReflectionMethod($command, 'adjustFilteredMessage');
        $method->setAccessible(true);

        $result = $method->invoke($command, 'Found 3 issues', 3, 2);

        $this->assertSame('Found 2 issues', $result);
    }

    /** @test */
    #[Test]
    public function adjust_filtered_message_singular_grammar_for_issues(): void
    {
        $command = new AnalyzeCommand;
        $method = new \ReflectionMethod($command, 'adjustFilteredMessage');
        $method->setAccessible(true);

        $this->assertSame('Found 1 issue', $method->invoke($command, 'Found 3 issues', 3, 1));
        $this->assertSame('Found 1 error', $method->invoke($command, 'Found 3 errors', 3, 1));
        $this->assertSame('Found 1 vulnerability', $method->invoke($command, 'Found 3 vulnerabilities', 3, 1));
        $this->assertSame('Found 1 warning', $method->invoke($command, 'Found 3 warnings', 3, 1));
        $this->assertSame('Found 1 problem', $method->invoke($command, 'Found 3 problems', 3, 1));
    }

    /** @test */
    #[Test]
    public function adjust_filtered_message_zero_original_and_zero_filtered(): void
    {
        $command = new AnalyzeCommand;
        $method = new \ReflectionMethod($command, 'adjustFilteredMessage');
        $method->setAccessible(true);

        // filteredCount === 0, so it returns the suppressed message
        $result = $method->invoke($command, 'Something wrong', 0, 0);

        $this->assertSame('All issues are suppressed via @shieldci-ignore', $result);
    }

    // ==========================================
    // deriveSuppressedStatus tests (via reflection)
    // ==========================================

    /** @test */
    #[Test]
    public function derive_suppressed_status_returns_passed_when_no_issues_remain(): void
    {
        $command = new AnalyzeCommand;
        $method = new \ReflectionMethod($command, 'deriveSuppressedStatus');
        $method->setAccessible(true);

        $this->assertSame(Status::Passed, $method->invoke($command, Status::Failed, []));
        $this->assertSame(Status::Passed, $method->invoke($command, Status::Warning, []));
    }

    /** @test */
    #[Test]
    public function derive_suppressed_status_downgrades_failed_to_warning_when_only_low_medium_remain(): void
    {
        $command = new AnalyzeCommand;
        $method = new \ReflectionMethod($command, 'deriveSuppressedStatus');
        $method->setAccessible(true);

        // Mirrors the production case: a High issue was suppressed, leaving 25 Low issues.
        $remaining = array_map(
            fn () => $this->makeIssue(Severity::Low),
            range(1, 25)
        );

        $this->assertSame(Status::Warning, $method->invoke($command, Status::Failed, $remaining));

        // Medium-only also downgrades.
        $this->assertSame(
            Status::Warning,
            $method->invoke($command, Status::Failed, [$this->makeIssue(Severity::Medium)])
        );
    }

    /** @test */
    #[Test]
    public function derive_suppressed_status_keeps_failed_when_high_or_critical_survives(): void
    {
        $command = new AnalyzeCommand;
        $method = new \ReflectionMethod($command, 'deriveSuppressedStatus');
        $method->setAccessible(true);

        $this->assertSame(
            Status::Failed,
            $method->invoke($command, Status::Failed, [$this->makeIssue(Severity::Low), $this->makeIssue(Severity::High)])
        );
        $this->assertSame(
            Status::Failed,
            $method->invoke($command, Status::Failed, [$this->makeIssue(Severity::Critical)])
        );
    }

    /** @test */
    #[Test]
    public function derive_suppressed_status_never_upgrades_non_failed_status(): void
    {
        $command = new AnalyzeCommand;
        $method = new \ReflectionMethod($command, 'deriveSuppressedStatus');
        $method->setAccessible(true);

        // A Warning stays a Warning even if a High issue is present — suppression never worsens status.
        $this->assertSame(
            Status::Warning,
            $method->invoke($command, Status::Warning, [$this->makeIssue(Severity::High)])
        );

        // Error is left untouched when issues remain.
        $this->assertSame(
            Status::Error,
            $method->invoke($command, Status::Error, [$this->makeIssue(Severity::Low)])
        );
    }

    private function makeIssue(Severity $severity): Issue
    {
        return new Issue(
            message: 'Issue',
            location: new Location('app/Example.php', 1),
            severity: $severity,
            recommendation: 'Fix it',
        );
    }

    // ─── API Integration Tests ────────────────────────────────────────────

    /** @test */
    #[Test]
    public function it_does_not_send_to_api_when_config_is_not_set(): void
    {
        $this->registerTestAnalyzers();

        // Ensure send_to_api is not set (default)
        config(['shieldci.report.send_to_api' => false]);

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful()
            ->doesntExpectOutputToContain('Sending report to ShieldCI platform');
    }

    /** @test */
    #[Test]
    public function it_sends_to_api_when_report_flag_is_used(): void
    {
        $this->registerTestAnalyzers();

        config(['shieldci.report.send_to_api' => false]);

        Http::fake([
            'api.test.shieldci.com/api/reports' => Http::response([
                'success' => true,
            ]),
        ]);

        $this->artisan('shield:analyze', ['--format' => 'json', '--report' => true])
            ->assertSuccessful()
            ->expectsOutputToContain('Report sent successfully');
    }

    /** @test */
    #[Test]
    public function it_sends_to_api_when_configured_and_reports_success(): void
    {
        $this->registerTestAnalyzers();

        config(['shieldci.report.send_to_api' => true]);

        Http::fake([
            'api.test.shieldci.com/api/reports' => Http::response([
                'success' => true,
            ]),
        ]);

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful()
            ->expectsOutputToContain('Sending report to ShieldCI platform')
            ->expectsOutputToContain('Report sent successfully');
    }

    /** @test */
    #[Test]
    public function it_sends_to_api_and_reports_failure_response(): void
    {
        $this->registerTestAnalyzers();

        config(['shieldci.report.send_to_api' => true]);

        Http::fake([
            'api.test.shieldci.com/api/reports' => Http::response([
                'success' => false,
                'message' => 'Invalid token',
            ]),
        ]);

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful()
            ->expectsOutputToContain('Failed to send report: Invalid token');
    }

    /** @test */
    #[Test]
    public function it_sends_to_api_and_handles_failure_without_message(): void
    {
        $this->registerTestAnalyzers();

        config(['shieldci.report.send_to_api' => true]);

        Http::fake([
            'api.test.shieldci.com/api/reports' => Http::response([
                'error' => 'something',
            ]),
        ]);

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful()
            ->expectsOutputToContain('Failed to send report: Unknown error');
    }

    /** @test */
    #[Test]
    public function it_sends_to_api_and_handles_connection_exception(): void
    {
        $this->registerTestAnalyzers();

        config(['shieldci.report.send_to_api' => true]);

        // Mock the ClientInterface to throw an exception
        $this->app->singleton(ClientInterface::class, function () {
            $mock = Mockery::mock(ClientInterface::class);
            $mock->shouldReceive('sendReport')
                ->andThrow(new \Exception('Connection timed out'));

            return $mock;
        });

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful()
            ->expectsOutputToContain('Failed to send report to API: Connection timed out');
    }

    /** @test */
    #[Test]
    public function it_sends_to_api_in_streaming_mode(): void
    {
        $this->registerTestAnalyzers();

        config(['shieldci.report.send_to_api' => true]);

        Http::fake([
            'api.test.shieldci.com/api/reports' => Http::response([
                'success' => true,
            ]),
        ]);

        // Console format triggers streaming mode
        $this->artisan('shield:analyze', ['--format' => 'console'])
            ->assertSuccessful()
            ->expectsOutputToContain('Report sent successfully');
    }

    /** @test */
    #[Test]
    public function it_does_not_send_to_api_for_single_analyzer_run(): void
    {
        $this->registerTestAnalyzers();

        Http::fake([
            'api.test.shieldci.com/api/reports' => Http::response(['success' => true]),
        ]);

        $this->artisan('shield:analyze', [
            '--analyzer' => 'test-security-analyzer',
            '--format' => 'json',
            '--report' => true,
        ])
            ->assertSuccessful()
            ->expectsOutputToContain('Skipping platform upload');

        Http::assertNotSent(fn ($request) => str_contains($request->url(), '/api/reports'));
    }

    /** @test */
    #[Test]
    public function it_does_not_send_to_api_for_category_run(): void
    {
        $this->registerTestAnalyzers();

        Http::fake([
            'api.test.shieldci.com/api/reports' => Http::response(['success' => true]),
        ]);

        $this->artisan('shield:analyze', [
            '--category' => 'security',
            '--format' => 'json',
            '--report' => true,
        ])
            ->assertSuccessful()
            ->expectsOutputToContain('Skipping platform upload');

        Http::assertNotSent(fn ($request) => str_contains($request->url(), '/api/reports'));
    }

    /** @test */
    #[Test]
    public function it_still_sends_to_api_for_unscoped_ci_run(): void
    {
        $this->registerTestAnalyzers();

        Http::fake([
            'api.test.shieldci.com/api/reports' => Http::response(['success' => true]),
        ]);

        $this->artisan('shield:analyze', [
            '--ci' => true,
            '--format' => 'json',
            '--report' => true,
        ])
            ->assertSuccessful()
            ->expectsOutputToContain('Report sent successfully');
    }

    /** @test */
    #[Test]
    public function it_suppresses_report_card_for_single_analyzer_run(): void
    {
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', [
            '--analyzer' => 'test-security-analyzer',
            '--format' => 'console',
        ])
            ->assertSuccessful()
            ->expectsOutputToContain('Test Security Analyzer')
            ->doesntExpectOutputToContain('Report Card');
    }

    /** @test */
    #[Test]
    public function it_shows_report_card_for_category_run(): void
    {
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', [
            '--category' => 'security',
            '--format' => 'console',
        ])
            ->assertSuccessful()
            ->expectsOutputToContain('Report Card');
    }

    /** @test */
    #[Test]
    public function it_shows_report_card_for_multiple_analyzer_run(): void
    {
        $this->registerTestAnalyzers();

        // Suppression is keyed on a single analyzer; a multi-analyzer run keeps the card.
        $this->artisan('shield:analyze', [
            '--analyzer' => 'test-security-analyzer,test-performance-analyzer',
            '--format' => 'console',
        ])
            ->assertSuccessful()
            ->expectsOutputToContain('Report Card');
    }

    /** @test */
    #[Test]
    public function it_rejects_invalid_triggered_by_value(): void
    {
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', [
            '--triggered-by' => 'invalid_source',
        ])->assertFailed();
    }

    /** @test */
    #[Test]
    public function it_accepts_valid_triggered_by_values(): void
    {
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', [
            '--triggered-by' => 'manual',
            '--format' => 'json',
        ])->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_accepts_ci_cd_triggered_by(): void
    {
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', [
            '--triggered-by' => 'ci_cd',
            '--format' => 'json',
        ])->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function it_accepts_scheduled_triggered_by(): void
    {
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', [
            '--triggered-by' => 'scheduled',
            '--format' => 'json',
        ])->assertSuccessful();
    }

    /** @test */
    #[Test]
    public function json_output_includes_triggered_by_field(): void
    {
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', [
            '--triggered-by' => 'ci_cd',
            '--format' => 'json',
        ])->assertSuccessful()
            ->expectsOutputToContain('"triggered_by": "ci_cd"');
    }

    /** @test */
    #[Test]
    public function json_output_defaults_triggered_by_to_manual(): void
    {
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', [
            '--format' => 'json',
        ])->assertSuccessful()
            ->expectsOutputToContain('"triggered_by": "manual"');
    }

    /** @test */
    #[Test]
    public function ci_flag_sets_triggered_by_to_ci_cd(): void
    {
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', [
            '--ci' => true,
            '--format' => 'json',
        ])->assertSuccessful()
            ->expectsOutputToContain('"triggered_by": "ci_cd"');
    }

    /** @test */
    #[Test]
    public function triggered_by_flag_overrides_ci_flag(): void
    {
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', [
            '--ci' => true,
            '--triggered-by' => 'scheduled',
            '--format' => 'json',
        ])->assertSuccessful()
            ->expectsOutputToContain('"triggered_by": "scheduled"');
    }

    /** @test */
    #[Test]
    public function json_output_includes_php_version_in_metadata(): void
    {
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful()
            ->expectsOutputToContain('"php_version": "'.PHP_VERSION.'"');
    }

    /** @test */
    #[Test]
    public function json_output_includes_os_in_metadata(): void
    {
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful()
            ->expectsOutputToContain('"os": "'.PHP_OS_FAMILY.'"');
    }

    /** @test */
    #[Test]
    public function json_output_includes_environment_in_metadata(): void
    {
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful()
            ->expectsOutputToContain('"environment":');
    }

    /** @test */
    #[Test]
    public function json_output_includes_git_branch_when_provided(): void
    {
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', [
            '--format' => 'json',
            '--git-branch' => 'feature/test-branch',
        ])->assertSuccessful()
            ->expectsOutputToContain('"git_branch": "feature/test-branch"');
    }

    /** @test */
    #[Test]
    public function json_output_includes_git_commit_when_provided(): void
    {
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', [
            '--format' => 'json',
            '--git-commit' => 'abc1234def5678',
        ])->assertSuccessful()
            ->expectsOutputToContain('"git_commit": "abc1234def5678"');
    }

    /** @test */
    #[Test]
    public function json_output_includes_git_branch_and_commit_together(): void
    {
        $this->registerTestAnalyzers();

        // Use Artisan::call to capture full output and assert both fields
        Artisan::call('shield:analyze', [
            '--format' => 'json',
            '--git-branch' => 'main',
            '--git-commit' => 'deadbeef',
        ]);

        $output = Artisan::output();

        $this->assertStringContainsString('"git_branch": "main"', $output);
        $this->assertStringContainsString('"git_commit": "deadbeef"', $output);
    }

    /** @test */
    #[Test]
    public function json_output_excludes_git_fields_when_flags_not_provided(): void
    {
        $this->registerTestAnalyzers();
        $this->bindNullCiDetector();

        Artisan::call('shield:analyze', ['--format' => 'json']);
        $output = Artisan::output();

        $this->assertStringNotContainsString('"git_branch"', $output);
        $this->assertStringNotContainsString('"git_commit"', $output);
        $this->assertStringNotContainsString('"ci_provider"', $output);
    }

    /** @test */
    #[Test]
    public function analyzed_at_is_in_utc(): void
    {
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful()
            ->expectsOutputToContain('+00:00');
    }

    /**
     * Register test analyzers that produce failures.
     */
    private function registerFailedAnalyzers(): void
    {
        $failedAnalyzer = $this->createMockAnalyzer(
            'test-security-failed',
            'Test Security Failed',
            Category::Security,
            Severity::High,
            Status::Failed,
            'Found 1 security issue',
            [
                new Issue(
                    message: 'SQL Injection vulnerability',
                    location: new Location('/app/Vulnerable.php', 42),
                    severity: Severity::High,
                    recommendation: 'Use prepared statements',
                ),
            ]
        );

        /** @phpstan-ignore-next-line */
        $this->app->singleton(AnalyzerManager::class, function ($app) use ($failedAnalyzer) {
            /** @var MockInterface&AnalyzerManager $manager */
            $manager = Mockery::mock(AnalyzerManager::class);

            $manager->shouldReceive('getAnalyzers')
                ->andReturn(collect([$failedAnalyzer]));
            $this->stubRegisteredAnalyzerIds($manager, [$failedAnalyzer]);

            $manager->shouldReceive('getByCategory')
                ->with(Mockery::any())
                ->andReturn(collect());

            $manager->shouldReceive('getSkippedAnalyzers')
                ->andReturn(collect());

            $manager->shouldReceive('run')
                ->with('test-security-failed')
                ->andReturn($failedAnalyzer->analyze());

            $manager->shouldReceive('run')
                ->with(Mockery::any())
                ->andReturn(null);

            $manager->shouldReceive('runAll')
                ->andReturn(collect([$failedAnalyzer->analyze()]));

            $manager->shouldReceive('clearParserCache')
                ->andReturn(null);
            $manager->shouldReceive('resetParseFailures')->andReturn(null);

            return $manager;
        });
    }

    /**
     * Register test analyzers with multiple issues (for partial-filter testing).
     */
    private function registerMultiIssueAnalyzers(string $message = 'Found 2 security issues'): void
    {
        $failedAnalyzer = $this->createMockAnalyzer(
            'test-multi-issues',
            'Test Multi Issues',
            Category::Security,
            Severity::High,
            Status::Failed,
            $message,
            [
                new Issue(
                    message: 'SQL Injection vulnerability',
                    location: new Location('/app/Vulnerable.php', 42),
                    severity: Severity::High,
                    recommendation: 'Use prepared statements',
                ),
                new Issue(
                    message: 'XSS vulnerability',
                    location: new Location('/app/Other.php', 10),
                    severity: Severity::High,
                    recommendation: 'Escape output',
                ),
            ]
        );

        /** @phpstan-ignore-next-line */
        $this->app->singleton(AnalyzerManager::class, function ($app) use ($failedAnalyzer) {
            /** @var MockInterface&AnalyzerManager $manager */
            $manager = Mockery::mock(AnalyzerManager::class);

            $manager->shouldReceive('getAnalyzers')
                ->andReturn(collect([$failedAnalyzer]));
            $this->stubRegisteredAnalyzerIds($manager, [$failedAnalyzer]);

            $manager->shouldReceive('getByCategory')
                ->with(Mockery::any())
                ->andReturn(collect());

            $manager->shouldReceive('getSkippedAnalyzers')
                ->andReturn(collect());

            $manager->shouldReceive('run')
                ->with('test-multi-issues')
                ->andReturn($failedAnalyzer->analyze());

            $manager->shouldReceive('run')
                ->with(Mockery::any())
                ->andReturn(null);

            $manager->shouldReceive('runAll')
                ->andReturn(collect([$failedAnalyzer->analyze()]));

            $manager->shouldReceive('clearParserCache')
                ->andReturn(null);
            $manager->shouldReceive('resetParseFailures')->andReturn(null);

            return $manager;
        });
    }

    /**
     * Register test analyzers that produce warnings.
     */
    private function registerWarningAnalyzers(): void
    {
        $warningAnalyzer = $this->createMockAnalyzer(
            'test-warning-analyzer',
            'Test Warning Analyzer',
            Category::Security,
            Severity::Low,
            Status::Warning,
            'Found 1 warning',
            [
                new Issue(
                    message: 'Minor concern',
                    location: new Location('/app/Minor.php', 5),
                    severity: Severity::Low,
                    recommendation: 'Consider fixing',
                ),
            ]
        );

        /** @phpstan-ignore-next-line */
        $this->app->singleton(AnalyzerManager::class, function ($app) use ($warningAnalyzer) {
            /** @var MockInterface&AnalyzerManager $manager */
            $manager = Mockery::mock(AnalyzerManager::class);

            $manager->shouldReceive('getAnalyzers')
                ->andReturn(collect([$warningAnalyzer]));
            $this->stubRegisteredAnalyzerIds($manager, [$warningAnalyzer]);

            $manager->shouldReceive('getByCategory')
                ->with(Mockery::any())
                ->andReturn(collect());

            $manager->shouldReceive('getSkippedAnalyzers')
                ->andReturn(collect());

            $manager->shouldReceive('run')
                ->with('test-warning-analyzer')
                ->andReturn($warningAnalyzer->analyze());

            $manager->shouldReceive('run')
                ->with(Mockery::any())
                ->andReturn(null);

            $manager->shouldReceive('runAll')
                ->andReturn(collect([$warningAnalyzer->analyze()]));

            $manager->shouldReceive('clearParserCache')
                ->andReturn(null);
            $manager->shouldReceive('resetParseFailures')->andReturn(null);

            return $manager;
        });
    }

    /**
     * Register test analyzers that produce failures with a specific severity.
     */
    private function registerFailedAnalyzersWithSeverity(Severity $severity): void
    {
        $failedAnalyzer = $this->createMockAnalyzer(
            'test-severity-failed',
            'Test Severity Failed',
            Category::Security,
            $severity,
            Status::Failed,
            'Found 1 security issue',
            [
                new Issue(
                    message: 'Test vulnerability',
                    location: new Location('/app/Test.php', 10),
                    severity: $severity,
                    recommendation: 'Fix it',
                ),
            ]
        );

        /** @phpstan-ignore-next-line */
        $this->app->singleton(AnalyzerManager::class, function ($app) use ($failedAnalyzer) {
            /** @var MockInterface&AnalyzerManager $manager */
            $manager = Mockery::mock(AnalyzerManager::class);

            $manager->shouldReceive('getAnalyzers')
                ->andReturn(collect([$failedAnalyzer]));
            $this->stubRegisteredAnalyzerIds($manager, [$failedAnalyzer]);

            $manager->shouldReceive('getByCategory')
                ->with(Mockery::any())
                ->andReturn(collect());

            $manager->shouldReceive('getSkippedAnalyzers')
                ->andReturn(collect());

            $manager->shouldReceive('run')
                ->with('test-severity-failed')
                ->andReturn($failedAnalyzer->analyze());

            $manager->shouldReceive('run')
                ->with(Mockery::any())
                ->andReturn(null);

            $manager->shouldReceive('runAll')
                ->andReturn(collect([$failedAnalyzer->analyze()]));

            $manager->shouldReceive('clearParserCache')
                ->andReturn(null);
            $manager->shouldReceive('resetParseFailures')->andReturn(null);

            return $manager;
        });
    }

    /**
     * Run shield:analyze (--format=json unless the options say otherwise) against a real AnalyzerManager holding the synthetic
     * analyzers below, so filtering happens the way it does in an application.
     *
     * @param  array<string, mixed>  $options
     * @return array{0: int, 1: string, 2: string}
     */
    private function runWithRegisteredIdsManager(array $options): array
    {
        $app = $this->app;
        $this->assertNotNull($app);

        $app->singleton(AnalyzerManager::class, fn ($app) => new AnalyzerManager(
            $app->make('config'),
            [
                AnalyzeCommandSyntheticAlphaAnalyzer::class,
                AnalyzeCommandSyntheticBetaAnalyzer::class,
                AnalyzeCommandSyntheticLocalOnlyAnalyzer::class,
                AnalyzeCommandSyntheticNotApplicableAnalyzer::class,
            ],
            $app,
        ));

        $stdoutStream = fopen('php://memory', 'w+');
        $stderrStream = fopen('php://memory', 'w+');
        $this->assertIsResource($stdoutStream);
        $this->assertIsResource($stderrStream);

        $exitCode = Artisan::call(
            'shield:analyze',
            $options + ['--format' => 'json'],
            new AnalyzeCommandTwoStreamOutput($stdoutStream, $stderrStream)
        );

        rewind($stdoutStream);
        rewind($stderrStream);
        $stdout = (string) stream_get_contents($stdoutStream);
        $stderr = (string) stream_get_contents($stderrStream);
        fclose($stdoutStream);
        fclose($stderrStream);

        return [$exitCode, $stdout, $stderr];
    }

    /**
     * Each analyzer's status in a JSON report, keyed by analyzer id.
     *
     * @return array<string, mixed>
     */
    private function statusesFromJsonReport(string $json): array
    {
        $report = json_decode($json, true);
        $this->assertIsArray($report, 'stdout was not parseable JSON');

        $results = $report['results'] ?? null;
        $this->assertIsArray($results);

        $statuses = [];
        foreach ($results as $result) {
            if (is_array($result) && is_string($result['analyzer_id'] ?? null)) {
                $statuses[$result['analyzer_id']] = $result['status'] ?? null;
            }
        }

        return $statuses;
    }

    /**
     * A mocked manager registers exactly the analyzers it hands out.
     *
     * @param  MockInterface&AnalyzerManager  $manager
     * @param  array<int, AnalyzerInterface>  $analyzers
     */
    private function stubRegisteredAnalyzerIds(MockInterface $manager, array $analyzers): void
    {
        $manager->shouldReceive('getRegisteredAnalyzerIds')
            ->andReturn(array_map(fn (AnalyzerInterface $analyzer): string => $analyzer->getId(), $analyzers));
    }

    /**
     * Register test analyzers in the service container.
     */
    private function registerTestAnalyzers(): void
    {
        // Create mock analyzers
        $securityAnalyzer = $this->createMockAnalyzer(
            'test-security-analyzer',
            'Test Security Analyzer',
            Category::Security,
            Severity::High,
            Status::Passed,
            'No security issues'
        );

        $performanceAnalyzer = $this->createMockAnalyzer(
            'test-performance-analyzer',
            'Test Performance Analyzer',
            Category::Performance,
            Severity::Medium,
            Status::Passed,
            'No performance issues'
        );

        // Bind to container
        /** @phpstan-ignore-next-line */
        $this->app->singleton(AnalyzerManager::class, function ($app) use ($securityAnalyzer, $performanceAnalyzer) {
            /** @var MockInterface&AnalyzerManager $manager */
            $manager = Mockery::mock(AnalyzerManager::class);

            $manager->shouldReceive('getAnalyzers')
                ->andReturn(collect([$securityAnalyzer, $performanceAnalyzer]));
            $this->stubRegisteredAnalyzerIds($manager, [$securityAnalyzer, $performanceAnalyzer]);

            $manager->shouldReceive('getByCategory')
                ->with('security')
                ->andReturn(collect([$securityAnalyzer]));

            $manager->shouldReceive('getByCategory')
                ->with('performance')
                ->andReturn(collect([$performanceAnalyzer]));

            $manager->shouldReceive('getByCategory')
                ->with(Mockery::any())
                ->andReturn(collect());

            $manager->shouldReceive('getByCategories')
                ->with(['security'])
                ->andReturn(collect([$securityAnalyzer]));

            $manager->shouldReceive('getByCategories')
                ->with(['performance'])
                ->andReturn(collect([$performanceAnalyzer]));

            $manager->shouldReceive('getByCategories')
                ->with(['security', 'performance'])
                ->andReturn(collect([$securityAnalyzer, $performanceAnalyzer]));

            $manager->shouldReceive('getByCategories')
                ->with(Mockery::any())
                ->andReturn(collect());

            $manager->shouldReceive('getSkippedAnalyzers')
                ->andReturn(collect());

            $manager->shouldReceive('run')
                ->with('test-security-analyzer')
                ->andReturn($securityAnalyzer->analyze());

            $manager->shouldReceive('run')
                ->with('test-performance-analyzer')
                ->andReturn($performanceAnalyzer->analyze());

            $manager->shouldReceive('run')
                ->with(Mockery::any())
                ->andReturn(null);

            $manager->shouldReceive('runAll')
                ->andReturn(collect([
                    $securityAnalyzer->analyze(),
                    $performanceAnalyzer->analyze(),
                ]));

            $manager->shouldReceive('clearParserCache')
                ->andReturn(null);
            $manager->shouldReceive('resetParseFailures')->andReturn(null);

            return $manager;
        });
    }

    /**
     * Register test analyzers that produce warnings with a specific severity.
     */
    private function registerWarningAnalyzersWithSeverity(Severity $severity): void
    {
        $warningAnalyzer = $this->createMockAnalyzer(
            'test-warning-severity',
            'Test Warning Severity',
            Category::Security,
            $severity,
            Status::Warning,
            'Found 1 warning',
            [
                new Issue(
                    message: 'Warning issue',
                    location: new Location('/app/Warn.php', 5),
                    severity: $severity,
                    recommendation: 'Consider fixing',
                ),
            ]
        );

        /** @phpstan-ignore-next-line */
        $this->app->singleton(AnalyzerManager::class, function ($app) use ($warningAnalyzer) {
            /** @var MockInterface&AnalyzerManager $manager */
            $manager = Mockery::mock(AnalyzerManager::class);

            $manager->shouldReceive('getAnalyzers')
                ->andReturn(collect([$warningAnalyzer]));
            $this->stubRegisteredAnalyzerIds($manager, [$warningAnalyzer]);

            $manager->shouldReceive('getByCategory')
                ->with(Mockery::any())
                ->andReturn(collect());

            $manager->shouldReceive('getSkippedAnalyzers')
                ->andReturn(collect());

            $manager->shouldReceive('run')
                ->with('test-warning-severity')
                ->andReturn($warningAnalyzer->analyze());

            $manager->shouldReceive('run')
                ->with(Mockery::any())
                ->andReturn(null);

            $manager->shouldReceive('runAll')
                ->andReturn(collect([$warningAnalyzer->analyze()]));

            $manager->shouldReceive('clearParserCache')
                ->andReturn(null);
            $manager->shouldReceive('resetParseFailures')->andReturn(null);

            return $manager;
        });
    }

    /**
     * Register test analyzers with some skipped (for streaming/JSON mode coverage).
     */
    private function registerAnalyzersWithSkipped(): void
    {
        $passedAnalyzer = $this->createMockAnalyzer(
            'test-security-passed',
            'Test Security Passed',
            Category::Security,
            Severity::High,
            Status::Passed,
            'No security issues'
        );

        // Create a skipped result (simulating what getSkippedAnalyzers returns)
        $skippedResult = AnalysisResult::skipped(
            'test-skipped-analyzer',
            'Not applicable for this project',
            0.0,
            [
                'id' => 'test-skipped-analyzer',
                'name' => 'Test Skipped Analyzer',
                'description' => 'A skipped analyzer',
                'category' => Category::Security,
                'severity' => Severity::Medium,
            ],
        );

        /** @phpstan-ignore-next-line */
        $this->app->singleton(AnalyzerManager::class, function ($app) use ($passedAnalyzer, $skippedResult) {
            /** @var MockInterface&AnalyzerManager $manager */
            $manager = Mockery::mock(AnalyzerManager::class);

            $manager->shouldReceive('getAnalyzers')
                ->andReturn(collect([$passedAnalyzer]));
            $this->stubRegisteredAnalyzerIds($manager, [$passedAnalyzer]);

            $manager->shouldReceive('getByCategory')
                ->with('security')
                ->andReturn(collect([$passedAnalyzer]));

            $manager->shouldReceive('getByCategory')
                ->with(Mockery::any())
                ->andReturn(collect());

            $manager->shouldReceive('getByCategories')
                ->with(['security'])
                ->andReturn(collect([$passedAnalyzer]));

            $manager->shouldReceive('getByCategories')
                ->with(Mockery::any())
                ->andReturn(collect());

            $manager->shouldReceive('getSkippedAnalyzers')
                ->andReturn(collect([$skippedResult]));

            $manager->shouldReceive('run')
                ->with('test-security-passed')
                ->andReturn($passedAnalyzer->analyze());

            $manager->shouldReceive('run')
                ->with(Mockery::any())
                ->andReturn(null);

            $manager->shouldReceive('runAll')
                ->andReturn(collect([$passedAnalyzer->analyze()]));

            $manager->shouldReceive('clearParserCache')
                ->andReturn(null);
            $manager->shouldReceive('resetParseFailures')->andReturn(null);

            return $manager;
        });
    }

    /**
     * Register analyzers where result metadata contains a string category (not enum).
     */
    private function registerAnalyzersWithStringCategory(): void
    {
        $result = new AnalysisResult(
            analyzerId: 'test-string-cat',
            status: Status::Passed,
            message: 'All good',
            issues: [],
            executionTime: 0.1,
            metadata: [
                'id' => 'test-string-cat',
                'name' => 'String Category Test',
                'description' => 'Test',
                'category' => 'security', // String, not Category enum
                'severity' => Severity::Low,
            ],
        );

        $this->registerManagerWithResults([$result]);
    }

    /**
     * Register analyzers where result metadata has an invalid category enum value.
     */
    private function registerAnalyzersWithInvalidCategory(): void
    {
        $result = new AnalysisResult(
            analyzerId: 'test-invalid-cat',
            status: Status::Passed,
            message: 'All good',
            issues: [],
            executionTime: 0.1,
            metadata: [
                'id' => 'test-invalid-cat',
                'name' => 'Invalid Category Test',
                'description' => 'Test',
                'category' => 'not_a_real_category', // Invalid enum value
                'severity' => Severity::Low,
            ],
        );

        $this->registerManagerWithResults([$result]);
    }

    /**
     * Register analyzers where result metadata has null category.
     */
    private function registerAnalyzersWithNullCategory(): void
    {
        $result = new AnalysisResult(
            analyzerId: 'test-null-cat',
            status: Status::Passed,
            message: 'All good',
            issues: [],
            executionTime: 0.1,
            metadata: [
                'id' => 'test-null-cat',
                'name' => 'Null Category Test',
                'description' => 'Test',
                // No 'category' key — triggers null path
                'severity' => Severity::Low,
            ],
        );

        $this->registerManagerWithResults([$result]);
    }

    /**
     * Register analyzers where all results are skipped (for fallback coverage).
     */
    private function registerAllSkippedAnalyzers(): void
    {
        $skipped = AnalysisResult::skipped(
            'test-all-skipped',
            'Not applicable',
            0.0,
            [
                'id' => 'test-all-skipped',
                'name' => 'All Skipped Test',
                'description' => 'Test',
                'category' => Category::Security,
                'severity' => Severity::Low,
            ],
        );

        /** @phpstan-ignore-next-line */
        $this->app->singleton(AnalyzerManager::class, function ($app) use ($skipped) {
            /** @var MockInterface&AnalyzerManager $manager */
            $manager = Mockery::mock(AnalyzerManager::class);

            $manager->shouldReceive('getAnalyzers')
                ->andReturn(collect());
            $this->stubRegisteredAnalyzerIds($manager, []);

            $manager->shouldReceive('getByCategory')
                ->with(Mockery::any())
                ->andReturn(collect());

            $manager->shouldReceive('getSkippedAnalyzers')
                ->andReturn(collect([$skipped]));

            $manager->shouldReceive('runAll')
                ->andReturn(collect([$skipped]));

            $manager->shouldReceive('clearParserCache')
                ->andReturn(null);
            $manager->shouldReceive('resetParseFailures')->andReturn(null);

            return $manager;
        });
    }

    /**
     * Register analyzers with a skipped result that has string category metadata.
     */
    private function registerAnalyzersWithStringCategorySkipped(): void
    {
        $passedAnalyzer = $this->createMockAnalyzer(
            'test-passed-scs',
            'Test Passed SCS',
            Category::Security,
            Severity::High,
            Status::Passed,
            'No issues'
        );

        $skippedResult = AnalysisResult::skipped(
            'test-skipped-str-cat',
            'Not applicable',
            0.0,
            [
                'id' => 'test-skipped-str-cat',
                'name' => 'Skipped String Cat',
                'description' => 'Test',
                'category' => 'security', // String, not Category enum
                'severity' => Severity::Low,
            ],
        );

        /** @phpstan-ignore-next-line */
        $this->app->singleton(AnalyzerManager::class, function ($app) use ($passedAnalyzer, $skippedResult) {
            /** @var MockInterface&AnalyzerManager $manager */
            $manager = Mockery::mock(AnalyzerManager::class);

            $manager->shouldReceive('getAnalyzers')
                ->andReturn(collect([$passedAnalyzer]));
            $this->stubRegisteredAnalyzerIds($manager, [$passedAnalyzer]);

            $manager->shouldReceive('getByCategory')
                ->with(Mockery::any())
                ->andReturn(collect());

            $manager->shouldReceive('getSkippedAnalyzers')
                ->andReturn(collect([$skippedResult]));

            $manager->shouldReceive('run')
                ->with('test-passed-scs')
                ->andReturn($passedAnalyzer->analyze());

            $manager->shouldReceive('run')
                ->with(Mockery::any())
                ->andReturn(null);

            $manager->shouldReceive('runAll')
                ->andReturn(collect([$passedAnalyzer->analyze()]));

            $manager->shouldReceive('clearParserCache')
                ->andReturn(null);
            $manager->shouldReceive('resetParseFailures')->andReturn(null);

            return $manager;
        });
    }

    /** @test */
    #[Test]
    public function a_run_does_not_report_parse_failures_left_by_an_earlier_run(): void
    {
        $parser = app(AstParser::class);

        // Stand in for a previous shield:analyze in this same process. The parser is a
        // container singleton, so without a run-scoped reset this survives into the run
        // below and is reported as though this run had hit it.
        $parser->parseCode('<?php $x = ;', '/from/an/earlier/run.php');

        $seeded = array_map(fn ($failure) => $failure->path, $parser->failures());
        $this->assertContains('/from/an/earlier/run.php', $seeded, 'Precondition: the earlier failure is on the shared parser.');

        Artisan::call('shield:analyze', ['--format' => 'json']);

        $after = array_map(fn ($failure) => $failure->path, app(AstParser::class)->failures());
        $this->assertNotContains('/from/an/earlier/run.php', $after, 'A run must not report an earlier run\'s parse failures.');
    }

    /** @test */
    #[Test]
    public function the_json_report_keeps_parse_failures_through_every_filter_and_still_passes(): void
    {
        $this->registerManagerWithResults([
            AnalysisResult::passed('clean-analyzer', 'No issues detected'),
        ]);

        // registerManagerWithResults() stubs resetParseFailures(), so this stands in for a
        // failure an analyzer recorded during the run.
        app(AstParser::class)->parseCode("<?php\n\$x = ;", base_path('app/Broken.php'));

        // Each filter rebuilds the report: inline suppression on every non-streaming run,
        // ignore_errors only once an entry is configured, and the baseline only with --baseline
        // and a real file.
        config(['shieldci.ignore_errors' => ['clean-analyzer' => [['path' => 'app/Other.php']]]]);
        $baselinePath = base_path('tests/test-baseline-parse-failures.json');
        file_put_contents($baselinePath, json_encode([
            'generated_at' => '2024-01-01T00:00:00Z',
            'version' => '1.0.0',
            'errors' => [],
            'dont_report' => [],
        ]));
        config(['shieldci.baseline_file' => $baselinePath]);
        $outputPath = base_path('tests/shieldci-parse-failures.json');
        @unlink($outputPath);

        $exitCode = Artisan::call('shield:analyze', [
            '--baseline' => true,
            '--format' => 'json',
            '--output' => 'tests/shieldci-parse-failures.json',
        ]);

        $report = json_decode((string) file_get_contents($outputPath), true);
        @unlink($outputPath);
        @unlink($baselinePath);

        $this->assertSame(0, $exitCode, 'A file that would not parse is reported, not failed on.');
        $this->assertIsArray($report);
        $this->assertSame([[
            'path' => 'app/Broken.php',
            'line' => 2,
            'message' => 'Syntax error, unexpected \';\'',
            'cause' => 'syntax-error',
            'recovered' => false,
        ]], $report['parse_failures']);
        $this->assertIsArray($report['parser_compatibility']);
        $this->assertArrayHasKey('supported', $report['parser_compatibility']);
    }

    /** @test */
    #[Test]
    public function the_console_report_names_the_files_that_would_not_parse(): void
    {
        $this->registerManagerWithResults([
            AnalysisResult::passed('clean-analyzer', 'No issues detected'),
            AnalysisResult::passed('other-analyzer', 'No issues detected'),
        ]);
        app(AstParser::class)->parseCode('<?php $x = ;', base_path('app/Broken.php'));

        $exitCode = Artisan::call('shield:analyze', ['--no-ansi' => true]);
        $output = Artisan::output();

        $this->assertSame(0, $exitCode);
        $this->assertStringContainsString('1 file could not be parsed', $output);
        $this->assertStringContainsString('app/Broken.php:1', $output);
    }

    /** @test */
    #[Test]
    public function a_single_analyzer_run_still_names_the_files_that_would_not_parse(): void
    {
        $this->registerManagerWithResults([
            AnalysisResult::passed('clean-analyzer', 'No issues detected'),
        ]);
        app(AstParser::class)->parseCode('<?php $x = ;', base_path('app/Broken.php'));

        Artisan::call('shield:analyze', ['--analyzer' => 'clean-analyzer', '--no-ansi' => true]);
        $output = Artisan::output();

        $this->assertStringNotContainsString('Report Card', $output);
        $this->assertStringContainsString('app/Broken.php:1', $output);
    }

    /**
     * Helper to register a manager with pre-built results.
     *
     * @param  array<int, AnalysisResult>  $results
     */
    private function registerManagerWithResults(array $results): void
    {
        $analyzers = [];
        foreach ($results as $result) {
            $metadata = $result->getMetadata();
            $id = $result->getAnalyzerId();

            /** @var AnalyzerInterface&MockInterface $analyzer */
            $analyzer = Mockery::mock(AnalyzerInterface::class);
            $analyzer->shouldReceive('getId')->andReturn($id);
            $categoryValue = $metadata['category'] ?? null;
            $severityValue = $metadata['severity'] ?? null;

            $analyzer->shouldReceive('getMetadata')->andReturn(new AnalyzerMetadata(
                id: $id,
                name: is_string($metadata['name'] ?? null) ? $metadata['name'] : $id,
                description: is_string($metadata['description'] ?? null) ? $metadata['description'] : 'Test',
                category: $categoryValue instanceof Category ? $categoryValue : Category::Security,
                severity: $severityValue instanceof Severity ? $severityValue : Severity::Low,
            ));
            $analyzer->shouldReceive('analyze')->andReturn($result);
            $analyzer->shouldReceive('shouldRun')->andReturn(true);
            $analyzer->shouldReceive('getSkipReason')->andReturn('');

            $analyzers[] = $analyzer;
        }

        /** @phpstan-ignore-next-line */
        $this->app->singleton(AnalyzerManager::class, function ($app) use ($analyzers, $results) {
            /** @var MockInterface&AnalyzerManager $manager */
            $manager = Mockery::mock(AnalyzerManager::class);

            $manager->shouldReceive('getAnalyzers')
                ->andReturn(collect($analyzers));
            $this->stubRegisteredAnalyzerIds($manager, $analyzers);

            $manager->shouldReceive('getByCategory')
                ->with(Mockery::any())
                ->andReturn(collect());

            $manager->shouldReceive('getSkippedAnalyzers')
                ->andReturn(collect());

            $manager->shouldReceive('runAll')
                ->andReturn(collect($results));

            foreach ($analyzers as $analyzer) {
                $manager->shouldReceive('run')
                    ->with($analyzer->getId())
                    ->andReturn($analyzer->analyze());
            }

            $manager->shouldReceive('run')
                ->with(Mockery::any())
                ->andReturn(null);

            $manager->shouldReceive('clearParserCache')
                ->andReturn(null);
            $manager->shouldReceive('resetParseFailures')->andReturn(null);

            return $manager;
        });
    }

    /**
     * Bind a manager whose single analyzer records the time limit in force while it runs.
     */
    private function registerManagerRecordingTimeLimit(bool $throw = false): stdClass
    {
        $recorded = new stdClass;
        $recorded->value = null;

        $result = $this->createMockAnalyzer(
            'test-security-analyzer',
            'Test Security Analyzer',
            Category::Security,
            Severity::High,
            Status::Passed,
            'No security issues'
        )->analyze();

        /** @var AnalyzerInterface&MockInterface $analyzer */
        $analyzer = Mockery::mock(AnalyzerInterface::class);
        $analyzer->shouldReceive('getId')->andReturn('test-security-analyzer');
        $analyzer->shouldReceive('getMetadata')->andReturn(new AnalyzerMetadata(
            id: 'test-security-analyzer',
            name: 'Test Security Analyzer',
            description: 'Test analyzer: Test Security Analyzer',
            category: Category::Security,
            severity: Severity::High,
        ));
        $analyzer->shouldReceive('shouldRun')->andReturn(true);
        $analyzer->shouldReceive('getSkipReason')->andReturn('');
        $analyzer->shouldReceive('analyze')->andReturnUsing(function () use ($recorded, $result, $throw) {
            $recorded->value = ini_get('max_execution_time');

            if ($throw) {
                throw new RuntimeException('Analyzer crashed');
            }

            return $result;
        });

        /** @phpstan-ignore-next-line */
        $this->app->singleton(AnalyzerManager::class, function ($app) use ($analyzer) {
            /** @var MockInterface&AnalyzerManager $manager */
            $manager = Mockery::mock(AnalyzerManager::class);

            $manager->shouldReceive('getAnalyzers')->andReturn(collect([$analyzer]));
            $this->stubRegisteredAnalyzerIds($manager, [$analyzer]);
            $manager->shouldReceive('getSkippedAnalyzers')->andReturn(collect());
            $manager->shouldReceive('clearParserCache')->andReturn(null);
            $manager->shouldReceive('resetParseFailures')->andReturn(null);

            return $manager;
        });

        return $recorded;
    }

    /**
     * @param  array<int, Issue>  $issues
     * @return AnalyzerInterface&MockInterface
     */
    private function createMockAnalyzer(
        string $id,
        string $name,
        Category $category,
        Severity $severity,
        Status $status,
        string $message,
        array $issues = []
    ): AnalyzerInterface {
        /** @var AnalyzerInterface&MockInterface $analyzer */
        $analyzer = Mockery::mock(AnalyzerInterface::class);

        $metadata = new AnalyzerMetadata(
            id: $id,
            name: $name,
            description: "Test analyzer: {$name}",
            category: $category,
            severity: $severity,
        );

        $result = new AnalysisResult(
            analyzerId: $id,
            status: $status,
            message: $message,
            issues: $issues,
            executionTime: 0.1,
            metadata: [
                'id' => $metadata->id,
                'name' => $metadata->name,
                'description' => $metadata->description,
                'category' => $metadata->category,
                'severity' => $metadata->severity,
                'docsUrl' => $metadata->docsUrl,
            ],
        );

        $analyzer->shouldReceive('getId')->andReturn($id);
        $analyzer->shouldReceive('getMetadata')->andReturn($metadata);
        $analyzer->shouldReceive('analyze')->andReturn($result);
        $analyzer->shouldReceive('shouldRun')->andReturn(true);
        $analyzer->shouldReceive('getSkipReason')->andReturn('');

        return $analyzer;
    }

    // ─── Failure Notification Tests ──────────────────────────────────

    /** @test */
    #[Test]
    public function it_sends_failure_notification_on_invalid_options(): void
    {
        $this->registerTestAnalyzers();

        Http::fake([
            'api.test.shieldci.com/api/reports/failure' => Http::response(['success' => true]),
        ]);

        $this->artisan('shield:analyze', [
            '--analyzer' => 'non-existent-analyzer',
            '--report' => true,
        ])->assertFailed();

        Http::assertSent(function ($request) {
            return str_contains($request->url(), '/api/reports/failure')
                && $request['status'] === 'failed'
                && $request['failure_reason'] === 'invalid_options';
        });
    }

    /** @test */
    #[Test]
    public function it_does_not_send_failure_notification_when_api_disabled(): void
    {
        $this->registerTestAnalyzers();

        config(['shieldci.report.send_to_api' => false]);

        Http::fake();

        $this->artisan('shield:analyze', [
            '--analyzer' => 'non-existent-analyzer',
        ])->assertFailed();

        Http::assertNothingSent();
    }

    /** @test */
    #[Test]
    public function it_sends_failure_notification_on_all_categories_disabled(): void
    {
        $this->registerTestAnalyzers();

        config([
            'shieldci.analyzers.security.enabled' => false,
            'shieldci.analyzers.performance.enabled' => false,
            'shieldci.analyzers.reliability.enabled' => false,
            'shieldci.analyzers.code-quality.enabled' => false,
            'shieldci.analyzers.best-practices.enabled' => false,
        ]);

        Http::fake([
            'api.test.shieldci.com/api/reports/failure' => Http::response(['success' => true]),
        ]);

        $this->artisan('shield:analyze', ['--report' => true])
            ->assertFailed();

        Http::assertSent(function ($request) {
            return str_contains($request->url(), '/api/reports/failure')
                && $request['failure_reason'] === 'all_categories_disabled';
        });
    }

    /** @test */
    #[Test]
    public function it_sends_failure_notification_on_no_analyzers_ran(): void
    {
        // Register a manager that returns empty results
        /** @phpstan-ignore-next-line */
        $this->app->singleton(AnalyzerManager::class, function () {
            /** @var MockInterface&AnalyzerManager $manager */
            $manager = Mockery::mock(AnalyzerManager::class);

            $manager->shouldReceive('getAnalyzers')->andReturn(collect());
            $this->stubRegisteredAnalyzerIds($manager, []);
            $manager->shouldReceive('getByCategory')->with(Mockery::any())->andReturn(collect());
            $manager->shouldReceive('getSkippedAnalyzers')->andReturn(collect());
            $manager->shouldReceive('runAll')->andReturn(collect());
            $manager->shouldReceive('clearParserCache')->andReturn(null);
            $manager->shouldReceive('resetParseFailures')->andReturn(null);

            return $manager;
        });

        Http::fake([
            'api.test.shieldci.com/api/reports/failure' => Http::response(['success' => true]),
        ]);

        $this->artisan('shield:analyze', ['--format' => 'json', '--report' => true])
            ->assertFailed();

        Http::assertSent(function ($request) {
            return str_contains($request->url(), '/api/reports/failure')
                && $request['failure_reason'] === 'no_analyzers_ran';
        });
    }

    /** @test */
    #[Test]
    public function it_sends_failure_notification_on_uncaught_exception(): void
    {
        // Create an analyzer mock that throws during analyze()
        /** @var AnalyzerInterface&MockInterface $throwingAnalyzer */
        $throwingAnalyzer = Mockery::mock(AnalyzerInterface::class);
        $throwingAnalyzer->shouldReceive('getId')->andReturn('throwing-analyzer');
        $throwingAnalyzer->shouldReceive('getMetadata')->andReturn(new AnalyzerMetadata(
            id: 'throwing-analyzer',
            name: 'Throwing Analyzer',
            description: 'An analyzer that throws',
            category: Category::Security,
            severity: Severity::High,
        ));
        $throwingAnalyzer->shouldReceive('analyze')->andThrow(new RuntimeException('AST parser crashed'));
        $throwingAnalyzer->shouldReceive('shouldRun')->andReturn(true);
        $throwingAnalyzer->shouldReceive('getSkipReason')->andReturn('');

        /** @phpstan-ignore-next-line */
        $this->app->singleton(AnalyzerManager::class, function () use ($throwingAnalyzer) {
            /** @var MockInterface&AnalyzerManager $manager */
            $manager = Mockery::mock(AnalyzerManager::class);

            $manager->shouldReceive('getAnalyzers')->andReturn(collect([$throwingAnalyzer]));
            $this->stubRegisteredAnalyzerIds($manager, [$throwingAnalyzer]);
            $manager->shouldReceive('getByCategory')->with(Mockery::any())->andReturn(collect());
            $manager->shouldReceive('getSkippedAnalyzers')->andReturn(collect());
            $manager->shouldReceive('clearParserCache')->andReturn(null);
            $manager->shouldReceive('resetParseFailures')->andReturn(null);

            return $manager;
        });

        Http::fake([
            'api.test.shieldci.com/api/reports/failure' => Http::response(['success' => true]),
        ]);

        $this->artisan('shield:analyze', ['--format' => 'json', '--report' => true])
            ->assertFailed()
            ->expectsOutputToContain('Analysis failed with error: AST parser crashed');

        Http::assertSent(function ($request) {
            return str_contains($request->url(), '/api/reports/failure')
                && $request['failure_reason'] === 'uncaught_exception'
                && str_contains($request['error_message'], 'AST parser crashed');
        });
    }

    /** @test */
    #[Test]
    public function a_failure_notification_carries_no_credentials_from_the_exception(): void
    {
        // notifyFailure() is the command's outermost report of why a run died, and the only
        // one of its callers that passes free-form text is this one.
        /** @var AnalyzerInterface&MockInterface $throwingAnalyzer */
        $throwingAnalyzer = Mockery::mock(AnalyzerInterface::class);
        $throwingAnalyzer->shouldReceive('getId')->andReturn('throwing-analyzer');
        $throwingAnalyzer->shouldReceive('getMetadata')->andReturn(new AnalyzerMetadata(
            id: 'throwing-analyzer',
            name: 'Throwing Analyzer',
            description: 'An analyzer that throws',
            category: Category::Security,
            severity: Severity::High,
        ));
        $throwingAnalyzer->shouldReceive('analyze')->andThrow(
            new RuntimeException('connect failed: mysql://deploy:hunter2pass@10.0.0.5/app')
        );
        $throwingAnalyzer->shouldReceive('shouldRun')->andReturn(true);
        $throwingAnalyzer->shouldReceive('getSkipReason')->andReturn('');

        /** @phpstan-ignore-next-line */
        $this->app->singleton(AnalyzerManager::class, function () use ($throwingAnalyzer) {
            /** @var MockInterface&AnalyzerManager $manager */
            $manager = Mockery::mock(AnalyzerManager::class);

            $manager->shouldReceive('getAnalyzers')->andReturn(collect([$throwingAnalyzer]));
            $this->stubRegisteredAnalyzerIds($manager, [$throwingAnalyzer]);
            $manager->shouldReceive('getByCategory')->with(Mockery::any())->andReturn(collect());
            $manager->shouldReceive('getSkippedAnalyzers')->andReturn(collect());
            $manager->shouldReceive('clearParserCache')->andReturn(null);
            $manager->shouldReceive('resetParseFailures')->andReturn(null);

            return $manager;
        });

        Http::fake([
            'api.test.shieldci.com/api/reports/failure' => Http::response(['success' => true]),
        ]);

        $this->artisan('shield:analyze', ['--format' => 'json', '--report' => true])->assertFailed();

        $uploaded = Http::recorded()
            ->map(fn (array $pair): string => $pair[0]->body())
            ->implode("\n");

        $this->assertStringNotContainsString('hunter2pass', $uploaded);
        $this->assertStringNotContainsString('10.0.0.5', $uploaded);

        // Still reports the failure rather than swallowing it.
        $this->assertStringContainsString('connect failed', $uploaded);
    }

    /** @test */
    #[Test]
    public function a_failure_notification_is_redacted_like_a_report(): void
    {
        $message = 'Unable to boot: kJ83hdQ0zLm29XvbT5 is not a valid license, '.implode('', ['AIza', 'SyD3x9K2mQ7rT5vW8yB1nC4fG6hJ0kL2pZs']);
        $manager = Mockery::mock(AnalyzerManager::class);
        $manager->shouldReceive('getAnalyzers')->andThrow(new RuntimeException($message));
        $manager->shouldIgnoreMissing();
        $app = $this->app;
        $this->assertNotNull($app);
        $app->instance(AnalyzerManager::class, $manager);
        config(['app.url' => 'https://admin:Hunter2Pass@acme.test', 'app.name' => 'Shop']);
        Http::fake(['api.test.shieldci.com/api/reports/failure' => Http::response(['success' => true])]);

        $withoutUpload = [Artisan::call('shield:analyze'), Artisan::output()];
        $withUpload = [Artisan::call('shield:analyze', ['--report' => true]), Artisan::output()];

        $this->assertSame($withoutUpload, $withUpload);
        $this->assertStringContainsString('kJ83hdQ0zLm29XvbT5', $withUpload[1]);

        $request = Http::recorded()->map(static fn (array $pair): mixed => $pair[0]->data())->first();
        $this->assertSame('Unable to boot: *** is not a valid license, ***', data_get($request, 'error_message'));
        $this->assertSame('https://***:***@acme.test', data_get($request, 'metadata.app_url'));
        $this->assertSame('Shop', data_get($request, 'metadata.app_name'));
        $this->assertSame('uncaught_exception', data_get($request, 'failure_reason'));
    }

    /** @test */
    #[Test]
    public function a_failure_notification_is_sent_when_truncation_splits_a_multibyte_character(): void
    {
        // The sanitizer caps the message at 500 bytes, which can cut a two-byte character in
        // half and leave a lone lead byte for the encoder.
        /** @var AnalyzerInterface&MockInterface $throwingAnalyzer */
        $throwingAnalyzer = Mockery::mock(AnalyzerInterface::class);
        $throwingAnalyzer->shouldReceive('getId')->andReturn('throwing-analyzer');
        $throwingAnalyzer->shouldReceive('getMetadata')->andReturn(new AnalyzerMetadata(
            id: 'throwing-analyzer',
            name: 'Throwing Analyzer',
            description: 'An analyzer that throws',
            category: Category::Security,
            severity: Severity::High,
        ));
        $throwingAnalyzer->shouldReceive('analyze')->andThrow(
            new RuntimeException(str_repeat('a', 499)."\u{E9} more text")
        );
        $throwingAnalyzer->shouldReceive('shouldRun')->andReturn(true);
        $throwingAnalyzer->shouldReceive('getSkipReason')->andReturn('');

        /** @phpstan-ignore-next-line */
        $this->app->singleton(AnalyzerManager::class, function () use ($throwingAnalyzer) {
            /** @var MockInterface&AnalyzerManager $manager */
            $manager = Mockery::mock(AnalyzerManager::class);

            $manager->shouldReceive('getAnalyzers')->andReturn(collect([$throwingAnalyzer]));
            $this->stubRegisteredAnalyzerIds($manager, [$throwingAnalyzer]);
            $manager->shouldReceive('getByCategory')->with(Mockery::any())->andReturn(collect());
            $manager->shouldReceive('getSkippedAnalyzers')->andReturn(collect());
            $manager->shouldReceive('clearParserCache')->andReturn(null);
            $manager->shouldReceive('resetParseFailures')->andReturn(null);

            return $manager;
        });

        Http::fake([
            'api.test.shieldci.com/api/reports/failure' => Http::response(['success' => true]),
        ]);

        $this->artisan('shield:analyze', ['--format' => 'json', '--report' => true])->assertFailed();

        Http::assertSent(function ($request) {
            return str_contains($request->url(), '/api/reports/failure')
                && $request['failure_reason'] === 'uncaught_exception'
                && is_string($request['error_message'])
                && str_starts_with($request['error_message'], str_repeat('a', 499));
        });
    }

    /** @test */
    #[Test]
    public function it_silently_handles_failure_notification_api_error(): void
    {
        $this->registerTestAnalyzers();

        // Mock the client to throw on sendFailureNotification
        /** @phpstan-ignore-next-line */
        $this->app->singleton(ClientInterface::class, function () {
            $mock = Mockery::mock(ClientInterface::class);
            $mock->shouldReceive('sendFailureNotification')
                ->andThrow(new \Exception('Connection refused'));

            return $mock;
        });

        // Trigger a failure (invalid analyzer) with --report
        $this->artisan('shield:analyze', [
            '--analyzer' => 'non-existent-analyzer',
            '--report' => true,
        ])->assertFailed();

        // Command should still return FAILURE, not crash
    }

    /** @test */
    #[Test]
    public function it_includes_metadata_in_failure_notification(): void
    {
        $this->registerTestAnalyzers();

        Http::fake([
            'api.test.shieldci.com/api/reports/failure' => Http::response(['success' => true]),
        ]);

        $this->artisan('shield:analyze', [
            '--analyzer' => 'non-existent-analyzer',
            '--report' => true,
        ])->assertFailed();

        Http::assertSent(function ($request) {
            $metadata = $request['metadata'] ?? [];

            return str_contains($request->url(), '/api/reports/failure')
                && isset($request['laravel_version'])
                && isset($request['package_version'])
                && isset($metadata['php_version'])
                && isset($metadata['environment'])
                && isset($metadata['os']);
        });
    }

    /** @test */
    #[Test]
    public function it_includes_git_context_in_failure_notification(): void
    {
        $this->registerTestAnalyzers();

        Http::fake([
            'api.test.shieldci.com/api/reports/failure' => Http::response(['success' => true]),
        ]);

        $this->artisan('shield:analyze', [
            '--analyzer' => 'non-existent-analyzer',
            '--report' => true,
            '--git-branch' => 'feature/test',
            '--git-commit' => 'abc123',
        ])->assertFailed();

        Http::assertSent(function ($request) {
            $metadata = $request['metadata'] ?? [];

            return str_contains($request->url(), '/api/reports/failure')
                && ($metadata['git_branch'] ?? '') === 'feature/test'
                && ($metadata['git_commit'] ?? '') === 'abc123';
        });
    }

    /** @test */
    #[Test]
    public function it_sends_failure_notification_with_send_to_api_config(): void
    {
        $this->registerTestAnalyzers();

        config(['shieldci.report.send_to_api' => true]);

        Http::fake([
            'api.test.shieldci.com/api/reports/failure' => Http::response(['success' => true]),
        ]);

        $this->artisan('shield:analyze', [
            '--analyzer' => 'non-existent-analyzer',
        ])->assertFailed();

        Http::assertSent(function ($request) {
            return str_contains($request->url(), '/api/reports/failure');
        });
    }

    // ─── CI Provider Detection Tests ──────────────────────────────────

    /** @test */
    #[Test]
    public function it_includes_ci_provider_in_metadata_when_github_actions_detected(): void
    {
        $this->registerTestAnalyzers();

        putenv('GITHUB_ACTIONS=true');
        putenv('GITHUB_REF_NAME=main');
        putenv('GITHUB_SHA=abc1234def5678');

        try {
            Artisan::call('shield:analyze', ['--format' => 'json']);
            $output = Artisan::output();
        } finally {
            putenv('GITHUB_ACTIONS');
            putenv('GITHUB_REF_NAME');
            putenv('GITHUB_SHA');
        }

        $this->assertStringContainsString('"ci_provider": "github_actions"', $output);
    }

    /** @test */
    #[Test]
    public function it_does_not_include_ci_provider_when_no_ci_detected(): void
    {
        $this->registerTestAnalyzers();
        $this->bindNullCiDetector();

        Artisan::call('shield:analyze', ['--format' => 'json']);
        $output = Artisan::output();

        $this->assertStringNotContainsString('"ci_provider"', $output);
    }

    /** @test */
    #[Test]
    public function it_auto_detects_branch_from_github_head_ref(): void
    {
        $this->registerTestAnalyzers();

        putenv('GITHUB_ACTIONS=true');
        putenv('GITHUB_HEAD_REF=feature/auto-detect');
        putenv('GITHUB_SHA=abc1234');

        try {
            Artisan::call('shield:analyze', ['--format' => 'json']);
            $output = Artisan::output();
        } finally {
            putenv('GITHUB_ACTIONS');
            putenv('GITHUB_HEAD_REF');
            putenv('GITHUB_SHA');
        }

        $this->assertStringContainsString('"git_branch": "feature/auto-detect"', $output);
    }

    /** @test */
    #[Test]
    public function it_auto_detects_commit_from_github_sha(): void
    {
        $this->registerTestAnalyzers();

        putenv('GITHUB_ACTIONS=true');
        putenv('GITHUB_REF_NAME=main');
        putenv('GITHUB_SHA=deadbeef12345678');

        try {
            Artisan::call('shield:analyze', ['--format' => 'json']);
            $output = Artisan::output();
        } finally {
            putenv('GITHUB_ACTIONS');
            putenv('GITHUB_REF_NAME');
            putenv('GITHUB_SHA');
        }

        $this->assertStringContainsString('"git_commit": "deadbeef12345678"', $output);
    }

    /** @test */
    #[Test]
    public function it_prefers_cli_flag_over_ci_env_vars_for_branch(): void
    {
        $this->registerTestAnalyzers();

        putenv('GITHUB_ACTIONS=true');
        putenv('GITHUB_REF_NAME=main');
        putenv('GITHUB_SHA=abc1234');

        try {
            Artisan::call('shield:analyze', [
                '--format' => 'json',
                '--git-branch' => 'cli-override-branch',
            ]);
            $output = Artisan::output();
        } finally {
            putenv('GITHUB_ACTIONS');
            putenv('GITHUB_REF_NAME');
            putenv('GITHUB_SHA');
        }

        $this->assertStringContainsString('"git_branch": "cli-override-branch"', $output);
        $this->assertStringNotContainsString('"git_branch": "main"', $output);
    }

    /** @test */
    #[Test]
    public function it_prefers_cli_flag_over_ci_env_vars_for_commit(): void
    {
        $this->registerTestAnalyzers();

        putenv('GITHUB_ACTIONS=true');
        putenv('GITHUB_REF_NAME=main');
        putenv('GITHUB_SHA=env-sha-000');

        try {
            Artisan::call('shield:analyze', [
                '--format' => 'json',
                '--git-commit' => 'cli-override-sha',
            ]);
            $output = Artisan::output();
        } finally {
            putenv('GITHUB_ACTIONS');
            putenv('GITHUB_REF_NAME');
            putenv('GITHUB_SHA');
        }

        $this->assertStringContainsString('"git_commit": "cli-override-sha"', $output);
        $this->assertStringNotContainsString('"git_commit": "env-sha-000"', $output);
    }

    /** @test */
    #[Test]
    public function it_includes_ci_provider_in_failure_notification_metadata(): void
    {
        $this->registerTestAnalyzers();

        putenv('GITHUB_ACTIONS=true');
        putenv('GITHUB_REF_NAME=main');
        putenv('GITHUB_SHA=abc1234');

        Http::fake([
            'api.test.shieldci.com/api/reports/failure' => Http::response(['success' => true]),
        ]);

        try {
            $this->artisan('shield:analyze', [
                '--analyzer' => 'non-existent-analyzer',
                '--report' => true,
            ])->assertFailed();
        } finally {
            putenv('GITHUB_ACTIONS');
            putenv('GITHUB_REF_NAME');
            putenv('GITHUB_SHA');
        }

        Http::assertSent(function ($request) {
            $metadata = $request['metadata'] ?? [];

            return str_contains($request->url(), '/api/reports/failure')
                && ($metadata['ci_provider'] ?? '') === 'github_actions';
        });
    }

    /**
     * Bind a stub CiEnvironmentDetector that returns null for everything.
     * Prevents the real detector from auto-detecting branch/commit from the
     * package's own git repository during tests.
     */
    private function bindNullCiDetector(): void
    {
        /** @phpstan-ignore-next-line */
        $this->app->bind(CiEnvironmentDetector::class, function () {
            return new class extends CiEnvironmentDetector
            {
                public function detectProvider(): ?string
                {
                    return null;
                }

                public function resolveBranch(?string $provider): ?string
                {
                    return null;
                }

                public function resolveCommit(?string $provider): ?string
                {
                    return null;
                }

                public function resolvePrNumber(?string $provider): ?int
                {
                    return null;
                }

                public function resolveRepository(?string $provider): ?string
                {
                    return null;
                }

                public function resolveBaseBranch(?string $provider): ?string
                {
                    return null;
                }
            };
        });
    }

    // ─── PR metadata auto-detection tests ─────────────────────────────────

    /** @test */
    #[Test]
    public function it_auto_detects_pr_number_from_github_ref_number(): void
    {
        $this->registerTestAnalyzers();

        putenv('GITHUB_ACTIONS=true');
        putenv('GITHUB_REF_NUMBER=42');
        putenv('GITHUB_SHA=abc1234');
        putenv('GITHUB_REF_NAME=main');

        try {
            Artisan::call('shield:analyze', ['--format' => 'json']);
            $output = Artisan::output();
        } finally {
            putenv('GITHUB_ACTIONS');
            putenv('GITHUB_REF_NUMBER');
            putenv('GITHUB_SHA');
            putenv('GITHUB_REF_NAME');
        }

        $this->assertStringContainsString('"pr_number": "42"', $output);
    }

    /** @test */
    #[Test]
    public function it_auto_detects_repository_from_github_repository(): void
    {
        $this->registerTestAnalyzers();

        putenv('GITHUB_ACTIONS=true');
        putenv('GITHUB_REPOSITORY=owner/repo');
        putenv('GITHUB_SHA=abc1234');
        putenv('GITHUB_REF_NAME=main');

        try {
            Artisan::call('shield:analyze', ['--format' => 'json']);
            $output = Artisan::output();
        } finally {
            putenv('GITHUB_ACTIONS');
            putenv('GITHUB_REPOSITORY');
            putenv('GITHUB_SHA');
            putenv('GITHUB_REF_NAME');
        }

        $this->assertStringContainsString('"repository": "owner/repo"', $output);
    }

    /** @test */
    #[Test]
    public function it_auto_detects_base_branch_from_github_base_ref(): void
    {
        $this->registerTestAnalyzers();

        putenv('GITHUB_ACTIONS=true');
        putenv('GITHUB_BASE_REF=main');
        putenv('GITHUB_SHA=abc1234');
        putenv('GITHUB_REF_NAME=feature/x');

        try {
            Artisan::call('shield:analyze', ['--format' => 'json']);
            $output = Artisan::output();
        } finally {
            putenv('GITHUB_ACTIONS');
            putenv('GITHUB_BASE_REF');
            putenv('GITHUB_SHA');
            putenv('GITHUB_REF_NAME');
        }

        $this->assertStringContainsString('"base_branch": "main"', $output);
    }

    /** @test */
    #[Test]
    public function it_prefers_cli_flags_over_ci_env_vars_for_pr_number(): void
    {
        $this->registerTestAnalyzers();

        putenv('GITHUB_ACTIONS=true');
        putenv('GITHUB_REF_NUMBER=1');
        putenv('GITHUB_SHA=abc1234');
        putenv('GITHUB_REF_NAME=main');

        try {
            Artisan::call('shield:analyze', [
                '--format' => 'json',
                '--git-pr-number' => '99',
            ]);
            $output = Artisan::output();
        } finally {
            putenv('GITHUB_ACTIONS');
            putenv('GITHUB_REF_NUMBER');
            putenv('GITHUB_SHA');
            putenv('GITHUB_REF_NAME');
        }

        $this->assertStringContainsString('"pr_number": "99"', $output);
        $this->assertStringNotContainsString('"pr_number": "1"', $output);
    }

    /** @test */
    #[Test]
    public function it_does_not_include_pr_fields_when_not_on_a_pr(): void
    {
        $this->registerTestAnalyzers();
        $this->bindNullCiDetector();

        Artisan::call('shield:analyze', ['--format' => 'json']);
        $output = Artisan::output();

        $this->assertStringNotContainsString('"pr_number"', $output);
        $this->assertStringNotContainsString('"repository"', $output);
        $this->assertStringNotContainsString('"base_branch"', $output);
    }

    /** @test */
    #[Test]
    public function it_includes_pr_fields_in_failure_notification_metadata(): void
    {
        $this->registerTestAnalyzers();

        putenv('GITHUB_ACTIONS=true');
        putenv('GITHUB_REF_NUMBER=42');
        putenv('GITHUB_REPOSITORY=owner/repo');
        putenv('GITHUB_BASE_REF=main');
        putenv('GITHUB_SHA=abc1234');
        putenv('GITHUB_REF_NAME=feature/x');

        Http::fake([
            'api.test.shieldci.com/api/reports/failure' => Http::response(['success' => true]),
        ]);

        try {
            $this->artisan('shield:analyze', [
                '--analyzer' => 'non-existent-analyzer',
                '--report' => true,
            ])->assertFailed();
        } finally {
            putenv('GITHUB_ACTIONS');
            putenv('GITHUB_REF_NUMBER');
            putenv('GITHUB_REPOSITORY');
            putenv('GITHUB_BASE_REF');
            putenv('GITHUB_SHA');
            putenv('GITHUB_REF_NAME');
        }

        Http::assertSent(function ($request) {
            $metadata = $request['metadata'] ?? [];

            return str_contains($request->url(), '/api/reports/failure')
                && ($metadata['pr_number'] ?? '') === '42'
                && ($metadata['repository'] ?? '') === 'owner/repo'
                && ($metadata['base_branch'] ?? '') === 'main';
        });
    }

    // ─── Suppressed Issues Tracking ───────────────────────────────────────────

    /** @test */
    #[Test]
    public function json_output_includes_suppressed_issues_for_config_suppression(): void
    {
        $outputPath = $this->uniqueTempPath('shieldci-suppression-config-test-').'.json';

        config([
            'shieldci.fail_on' => 'never',
            'shieldci.report.output_file' => $outputPath,
            'shieldci.ignore_errors' => [
                'test-security-failed' => [
                    ['path' => '/app/Vulnerable.php'],
                ],
            ],
        ]);
        $this->registerFailedAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();

        $this->assertFileExists($outputPath);
        $json = (string) file_get_contents($outputPath);
        /** @var array<string, mixed> $data */
        $data = json_decode($json, true);

        // Verify suppressed_issues present in result
        $result = collect((array) $data['results'])->firstWhere('analyzer_id', 'test-security-failed');
        $this->assertNotNull($result, 'Result for test-security-failed not found');
        $this->assertIsArray($result);
        $this->assertArrayHasKey('suppressed_issues', $result);
        $this->assertCount(1, $result['suppressed_issues']);
        $this->assertSame('config', $result['suppressed_issues'][0]['suppression']['type']);
        $this->assertSame('SQL Injection vulnerability', $result['suppressed_issues'][0]['message']);

        // Verify summary counts
        $this->assertSame(1, $data['summary']['suppressed_issues']['config']);
        $this->assertSame(1, $data['summary']['suppressed_issues']['total']);

        @unlink($outputPath);
    }

    /** @test */
    #[Test]
    public function json_output_includes_suppressed_issues_for_inline_suppression(): void
    {
        $file = $this->createTempPhpFile(<<<'PHP'
<?php
// @shieldci-ignore
$result = DB::select("SELECT * FROM users WHERE id = $id");
PHP);

        $result = new AnalysisResult(
            analyzerId: 'sql-injection',
            status: Status::Failed,
            message: 'Found 1 issues',
            issues: [
                new Issue(
                    message: 'SQL Injection detected',
                    location: new Location($file, 3),
                    severity: Severity::Critical,
                    recommendation: 'Use prepared statements',
                ),
            ],
            executionTime: 0.1,
            metadata: [
                'id' => 'sql-injection',
                'name' => 'SQL Injection',
                'description' => 'Detects SQL injection',
                'category' => Category::Security,
                'severity' => Severity::Critical,
            ],
        );

        $outputPath = $this->uniqueTempPath('shieldci-suppression-inline-test-').'.json';

        $this->registerManagerWithResults([$result]);
        config([
            'shieldci.fail_on' => 'never',
            'shieldci.report.output_file' => $outputPath,
        ]);

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();

        $this->assertFileExists($outputPath);
        $json = (string) file_get_contents($outputPath);
        /** @var array<string, mixed> $data */
        $data = json_decode($json, true);

        $result = collect((array) $data['results'])->firstWhere('analyzer_id', 'sql-injection');
        $this->assertNotNull($result, 'Result for sql-injection not found');
        $this->assertIsArray($result);
        $this->assertArrayHasKey('suppressed_issues', $result);
        $this->assertCount(1, $result['suppressed_issues']);
        $this->assertSame('inline', $result['suppressed_issues'][0]['suppression']['type']);
        $this->assertSame('SQL Injection detected', $result['suppressed_issues'][0]['message']);

        unlink($outputPath);
        $this->cleanupTempPaths();
    }

    /** @test */
    #[Test]
    public function json_output_includes_suppressed_issues_for_baseline_suppression(): void
    {
        $this->registerFailedAnalyzers();

        $baselinePath = $this->uniqueTempPath('test-baseline-suppression-').'.json';
        $outputPath = $this->uniqueTempPath('shieldci-suppression-baseline-test-').'.json';

        $issueHash = hash('sha256', json_encode([
            'file' => '/app/Vulnerable.php',
            'line' => 42,
            'message' => 'SQL Injection vulnerability',
        ]) ?: '');

        $baseline = [
            'generated_at' => '2024-01-01T00:00:00Z',
            'version' => '1.0.0',
            'errors' => [
                'test-security-failed' => [
                    ['hash' => $issueHash],
                ],
            ],
        ];

        file_put_contents($baselinePath, json_encode($baseline));
        config([
            'shieldci.baseline_file' => $baselinePath,
            'shieldci.fail_on' => 'never',
            'shieldci.report.output_file' => $outputPath,
        ]);

        $this->artisan('shield:analyze', ['--baseline' => true, '--format' => 'json'])
            ->assertSuccessful();

        $this->assertFileExists($outputPath);
        $json = (string) file_get_contents($outputPath);
        /** @var array<string, mixed> $data */
        $data = json_decode($json, true);

        $result = collect((array) $data['results'])->firstWhere('analyzer_id', 'test-security-failed');
        $this->assertNotNull($result, 'Result for test-security-failed not found');
        $this->assertIsArray($result);
        $this->assertArrayHasKey('suppressed_issues', $result);
        $this->assertCount(1, $result['suppressed_issues']);
        $this->assertSame('baseline', $result['suppressed_issues'][0]['suppression']['type']);
        $this->assertSame('SQL Injection vulnerability', $result['suppressed_issues'][0]['message']);

        @unlink($baselinePath);
        @unlink($outputPath);
    }

    /** @test */
    #[Test]
    public function json_summary_includes_suppressed_issues_counts(): void
    {
        $outputPath = $this->uniqueTempPath('shieldci-suppression-summary-test-').'.json';

        config([
            'shieldci.fail_on' => 'never',
            'shieldci.report.output_file' => $outputPath,
            'shieldci.ignore_errors' => [
                'test-security-failed' => [
                    ['path' => '/app/Vulnerable.php'],
                ],
            ],
        ]);
        $this->registerFailedAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();

        $this->assertFileExists($outputPath);
        $json = (string) file_get_contents($outputPath);
        /** @var array<string, mixed> $data */
        $data = json_decode($json, true);

        $this->assertSame(1, $data['summary']['suppressed_issues']['config']);
        $this->assertSame(0, $data['summary']['suppressed_issues']['inline']);
        $this->assertSame(0, $data['summary']['suppressed_issues']['baseline']);
        $this->assertSame(1, $data['summary']['suppressed_issues']['total']);

        unlink($outputPath);
    }

    /** @test */
    #[Test]
    public function console_output_shows_suppression_count_hint(): void
    {
        config([
            'shieldci.fail_on' => 'never',
            'shieldci.ignore_errors' => [
                'test-security-failed' => [
                    ['path' => '/app/Vulnerable.php'],
                ],
            ],
        ]);
        $this->registerFailedAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'console'])
            ->assertSuccessful()
            ->expectsOutputToContain('suppressed');
    }

    /** @test */
    #[Test]
    public function suppressed_issues_is_empty_array_when_no_suppression_occurs(): void
    {
        $outputPath = $this->uniqueTempPath('shieldci-suppression-empty-test-').'.json';

        $this->registerTestAnalyzers();
        config(['shieldci.report.output_file' => $outputPath]);

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();

        $this->assertFileExists($outputPath);
        $json = (string) file_get_contents($outputPath);
        /** @var array<string, mixed> $data */
        $data = json_decode($json, true);

        /** @var array<int, array<string, mixed>> $results */
        $results = $data['results'];
        foreach ($results as $result) {
            $this->assertSame([], $result['suppressed_issues'] ?? null, "Expected empty suppressed_issues for {$result['analyzer_id']}");
        }
        $this->assertSame(0, $data['summary']['suppressed_issues']['total']);

        unlink($outputPath);
    }

    /** @test */
    #[Test]
    public function json_output_does_not_contain_status_messages(): void
    {
        $this->registerTestAnalyzers();

        $result = $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();

        // Status messages (e.g. "Running all N analyzers...") must not appear in STDOUT
        // as they would corrupt JSON piped to jq or other tools
        $result->expectsOutputToContain('"summary"');
        $result->doesntExpectOutput('Running all');
        $result->doesntExpectOutput('Running analyzers');
        $result->doesntExpectOutput('Running analyzer');
    }

    /** @test */
    #[Test]
    public function json_output_with_specific_analyzer_does_not_contain_status_messages(): void
    {
        $this->registerTestAnalyzers();

        $result = $this->artisan('shield:analyze', [
            '--analyzer' => 'test-security-analyzer',
            '--format' => 'json',
        ])->assertSuccessful();

        $result->doesntExpectOutput('Running analyzer');
        $result->doesntExpectOutput('Running analyzers');
    }

    /** @test */
    #[Test]
    public function json_output_with_multiple_analyzers_does_not_contain_status_messages(): void
    {
        $this->registerTestAnalyzers();

        $result = $this->artisan('shield:analyze', [
            '--analyzer' => 'test-security-analyzer,test-performance-analyzer',
            '--format' => 'json',
        ])->assertSuccessful();

        $result->doesntExpectOutput('Running analyzers');
    }

    /** @test */
    #[Test]
    public function json_output_with_category_does_not_contain_status_messages(): void
    {
        $this->registerTestAnalyzers();

        $result = $this->artisan('shield:analyze', [
            '--category' => 'security',
            '--format' => 'json',
        ])->assertSuccessful();

        $result->doesntExpectOutput('Running');
    }

    /** @test */
    #[Test]
    public function console_format_still_shows_output_without_regression(): void
    {
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'console'])
            ->assertSuccessful()
            ->expectsOutputToContain('ShieldCI');
    }

    /** @test */
    #[Test]
    public function progress_bar_renders_when_progress_enabled_for_all_analyzers(): void
    {
        $manager = $this->buildProgressTestManager();
        $results = $this->invokeRunAnalysisWithProgress([], $manager);

        $this->assertCount(2, $results);
    }

    /** @test */
    #[Test]
    public function progress_bar_renders_when_progress_enabled_for_specific_analyzer(): void
    {
        $manager = $this->buildProgressTestManager();
        $results = $this->invokeRunAnalysisWithProgress(['--analyzer' => 'test-security-analyzer'], $manager);

        $this->assertCount(1, $results);
    }

    /** @test */
    #[Test]
    public function progress_bar_renders_when_progress_enabled_for_multiple_analyzers(): void
    {
        $manager = $this->buildProgressTestManager();
        $results = $this->invokeRunAnalysisWithProgress(['--analyzer' => 'test-security-analyzer,test-performance-analyzer'], $manager);

        $this->assertCount(2, $results);
    }

    /** @test */
    #[Test]
    public function progress_bar_renders_when_progress_enabled_for_category(): void
    {
        $manager = $this->buildProgressTestManager();
        $results = $this->invokeRunAnalysisWithProgress(['--category' => 'security'], $manager);

        $this->assertCount(1, $results);
    }

    /**
     * Directly invoke runAnalysis() on a progress-enabled command via reflection,
     * bypassing the full Artisan stack so we get clean coverage of the progress bar branches.
     *
     * @param  array<string, mixed>  $options
     * @return Collection<int, mixed>
     */
    private function invokeRunAnalysisWithProgress(array $options, AnalyzerManager $manager): Collection
    {
        $command = new class extends AnalyzeCommand
        {
            protected function isProgressEnabled(mixed $stderrStream): bool
            {
                return true;
            }
        };

        $input = new ArrayInput($options);
        $input->bind($command->getDefinition());
        $output = new NullOutput;
        $command->setInput($input);
        $command->setOutput(new OutputStyle($input, $output));

        $reflection = new \ReflectionMethod($command, 'runAnalysis');

        /** @var Collection<int, mixed> */
        return $reflection->invoke($command, $manager);
    }

    /**
     * @return MockInterface&AnalyzerManager
     */
    private function buildProgressTestManager(): AnalyzerManager
    {
        $securityAnalyzer = $this->createMockAnalyzer(
            'test-security-analyzer',
            'Test Security Analyzer',
            Category::Security,
            Severity::High,
            Status::Passed,
            'No issues',
        );
        $performanceAnalyzer = $this->createMockAnalyzer(
            'test-performance-analyzer',
            'Test Performance Analyzer',
            Category::Performance,
            Severity::Medium,
            Status::Passed,
            'No issues',
        );

        /** @var MockInterface&AnalyzerManager $manager */
        $manager = Mockery::mock(AnalyzerManager::class);
        $manager->shouldReceive('getAnalyzers')->andReturn(collect([$securityAnalyzer, $performanceAnalyzer]));
        $this->stubRegisteredAnalyzerIds($manager, [$securityAnalyzer, $performanceAnalyzer]);
        $manager->shouldReceive('getByCategories')->with(['security'])->andReturn(collect([$securityAnalyzer]));
        $manager->shouldReceive('getSkippedAnalyzers')->andReturn(collect());
        $manager->shouldReceive('run')->with('test-security-analyzer')->andReturn($securityAnalyzer->analyze());
        $manager->shouldReceive('run')->with('test-performance-analyzer')->andReturn($performanceAnalyzer->analyze());
        $manager->shouldReceive('resolveAnalyzerDisplayName')->andReturn('Test Security Analyzer');
        $manager->shouldReceive('clearParserCache')->andReturn(null);
        $manager->shouldReceive('resetParseFailures')->andReturn(null);

        return $manager;
    }

    // ==========================================
    // configuration forwarding tests
    // ==========================================

    /** @test */
    #[Test]
    public function filter_against_ignore_errors_forwards_configuration(): void
    {
        $command = new AnalyzeCommand;
        $method = new \ReflectionMethod($command, 'filterAgainstIgnoreErrors');
        $method->setAccessible(true);

        $configuration = ['paths' => ['app'], 'categories' => ['security']];
        $report = new AnalysisReport(
            projectId: 'proj',
            laravelVersion: '11.0',
            packageVersion: '1.0.0',
            results: collect(),
            totalExecutionTime: 0.1,
            analyzedAt: new \DateTimeImmutable('2026-01-01T00:00:00Z'),
            configuration: $configuration,
        );

        config(['shieldci.ignore_errors' => []]);

        /** @var AnalysisReport $result */
        $result = $method->invoke($command, $report);

        $this->assertSame($configuration, $result->configuration);
    }

    /** @test */
    #[Test]
    public function filter_against_inline_suppressions_forwards_configuration(): void
    {
        $command = new AnalyzeCommand;

        $parserProp = new \ReflectionProperty($command, 'suppressionParser');
        $parserProp->setAccessible(true);
        $parserProp->setValue($command, new InlineSuppressionParser);

        $method = new \ReflectionMethod($command, 'filterAgainstInlineSuppressions');
        $method->setAccessible(true);

        $configuration = ['paths' => ['app'], 'categories' => ['security']];
        $report = new AnalysisReport(
            projectId: 'proj',
            laravelVersion: '11.0',
            packageVersion: '1.0.0',
            results: collect(),
            totalExecutionTime: 0.1,
            analyzedAt: new \DateTimeImmutable('2026-01-01T00:00:00Z'),
            configuration: $configuration,
        );

        /** @var AnalysisReport $result */
        $result = $method->invoke($command, $report);

        $this->assertSame($configuration, $result->configuration);
    }

    /** @test */
    #[Test]
    public function filter_against_baseline_forwards_configuration(): void
    {
        $outputPath = $this->uniqueTempPath('shieldci-baseline-cfg-').'.json';
        $baselinePath = base_path('tests/test-config-fwd-baseline.json');

        file_put_contents($baselinePath, json_encode([
            'version' => '1.0',
            'generated_at' => '2026-01-01T00:00:00+00:00',
            'errors' => [],
        ]));

        config([
            'shieldci.fail_on' => 'never',
            'shieldci.baseline_file' => $baselinePath,
            'shieldci.report.output_file' => $outputPath,
        ]);

        $result = new AnalysisResult(
            analyzerId: 'baseline-cfg-test',
            status: Status::Passed,
            message: 'No issues',
            issues: [],
            executionTime: 0.1,
            metadata: [
                'id' => 'baseline-cfg-test',
                'name' => 'Baseline Cfg Test',
                'description' => 'Config forwarding through baseline',
                'category' => Category::Security,
                'severity' => Severity::Low,
            ],
        );

        $this->registerManagerWithResults([$result]);

        $this->artisan('shield:analyze', ['--baseline' => true, '--format' => 'json'])
            ->assertSuccessful();

        @unlink($baselinePath);

        $this->assertFileExists($outputPath);
        /** @var array<string, mixed> $decoded */
        $decoded = json_decode((string) file_get_contents($outputPath), true);

        $this->assertArrayHasKey('configuration', $decoded);
        $this->assertIsArray($decoded['configuration']);
        $this->assertNotEmpty($decoded['configuration']);

        @unlink($outputPath);
    }

    /** @test */
    #[Test]
    public function handle_forwards_configuration_through_suppressed_issues_inject(): void
    {
        $outputPath = $this->uniqueTempPath('shieldci-handle-cfg-').'.json';

        config([
            'shieldci.fail_on' => 'never',
            'shieldci.report.output_file' => $outputPath,
        ]);

        $result = new AnalysisResult(
            analyzerId: 'cfg-test',
            status: Status::Passed,
            message: 'No issues',
            issues: [],
            executionTime: 0.1,
            metadata: [
                'id' => 'cfg-test',
                'name' => 'Cfg Test',
                'description' => 'Config forwarding test',
                'category' => Category::Security,
                'severity' => Severity::Low,
            ],
        );

        $this->registerManagerWithResults([$result]);

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();

        $this->assertFileExists($outputPath);
        /** @var array<string, mixed> $decoded */
        $decoded = json_decode((string) file_get_contents($outputPath), true);

        // The configuration key must exist and not be an empty array — the reporter
        // builds it from the live config, so it will contain at least the keys that
        // Reporter::buildConfiguration() captures.
        $this->assertArrayHasKey('configuration', $decoded);
        $this->assertIsArray($decoded['configuration']);
        $this->assertNotEmpty($decoded['configuration']);

        @unlink($outputPath);
    }

    /** @test */
    #[Test]
    public function it_warns_when_app_env_is_unrecognized_and_not_mapped(): void
    {
        config(['app.env' => 'production-eu']);
        config(['shieldci.environment_mapping' => []]);
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful()
            ->expectsOutputToContain("APP_ENV 'production-eu' is not a recognized standard environment");
    }

    /** @test */
    #[Test]
    public function it_does_not_warn_when_app_env_is_standard(): void
    {
        config(['app.env' => 'production']);
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful()
            ->doesntExpectOutputToContain('is not a recognized standard environment');
    }

    /** @test */
    #[Test]
    public function it_does_not_warn_when_custom_env_has_mapping(): void
    {
        config(['app.env' => 'production-eu']);
        config(['shieldci.environment_mapping' => ['production-eu' => 'production']]);
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful()
            ->doesntExpectOutputToContain('is not a recognized standard environment');
    }

    /** @test */
    #[Test]
    public function it_warns_when_analyze_paths_are_empty(): void
    {
        // An unusable paths.analyze is substituted, not obeyed, so without this line the run
        // silently scans directories the user did not write. Reported before the analysis
        // for the same reason fail_on is: afterwards the report is already on stdout.
        config(['shieldci.paths.analyze' => []]);
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful()
            ->expectsOutputToContain('paths.analyze is empty. Falling back to app, config, database, routes, resources/views.');
    }

    /** @test */
    #[Test]
    public function it_warns_when_analyze_paths_are_not_a_list(): void
    {
        config(['shieldci.paths.analyze' => 'app']);
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful()
            ->expectsOutputToContain('paths.analyze is a string, not a list of directories.');
    }

    /** @test */
    #[Test]
    public function it_warns_when_analyze_paths_hold_no_directory_names(): void
    {
        config(['shieldci.paths.analyze' => [42, null]]);
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful()
            ->expectsOutputToContain('paths.analyze holds no directory names.');
    }

    /** @test */
    #[Test]
    public function it_does_not_warn_when_analyze_paths_are_usable(): void
    {
        config(['shieldci.paths.analyze' => ['app', 'routes']]);
        $this->registerTestAnalyzers();

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful()
            ->doesntExpectOutputToContain('paths.analyze');
    }

    // ─── clearAstParserCache() call site tests ────────────────────────

    /** @test */
    #[Test]
    public function it_calls_clear_ast_parser_cache_in_streaming_single_analyzer_path(): void
    {
        $astCacheAnalyzer = new AnalyzeCommandAstCacheAnalyzer;

        /** @phpstan-ignore-next-line */
        $this->app->singleton(AnalyzerManager::class, function ($app) use ($astCacheAnalyzer) {
            /** @var MockInterface&AnalyzerManager $manager */
            $manager = Mockery::mock(AnalyzerManager::class);

            $manager->shouldReceive('getAnalyzers')
                ->andReturn(collect([$astCacheAnalyzer]));
            $this->stubRegisteredAnalyzerIds($manager, [$astCacheAnalyzer]);

            $manager->shouldReceive('getSkippedAnalyzers')
                ->andReturn(collect());

            $manager->shouldReceive('clearParserCache')
                ->andReturn(null);
            $manager->shouldReceive('resetParseFailures')->andReturn(null);

            return $manager;
        });

        $this->artisan('shield:analyze', [
            '--analyzer' => 'ast-cache-analyzer',
            '--format' => 'console',
        ])->assertSuccessful();

        $this->assertTrue($astCacheAnalyzer->clearAstParserCacheCalled);
    }

    /** @test */
    #[Test]
    public function it_calls_clear_ast_parser_cache_in_streaming_category_path(): void
    {
        $astCacheAnalyzer = new AnalyzeCommandAstCacheAnalyzer;

        /** @phpstan-ignore-next-line */
        $this->app->singleton(AnalyzerManager::class, function ($app) use ($astCacheAnalyzer) {
            /** @var MockInterface&AnalyzerManager $manager */
            $manager = Mockery::mock(AnalyzerManager::class);

            $manager->shouldReceive('getAnalyzers')
                ->andReturn(collect([$astCacheAnalyzer]));
            $this->stubRegisteredAnalyzerIds($manager, [$astCacheAnalyzer]);

            $manager->shouldReceive('getSkippedAnalyzers')
                ->andReturn(collect());

            $manager->shouldReceive('clearParserCache')
                ->andReturn(null);
            $manager->shouldReceive('resetParseFailures')->andReturn(null);

            return $manager;
        });

        $this->artisan('shield:analyze', ['--format' => 'console'])
            ->assertSuccessful();

        $this->assertTrue($astCacheAnalyzer->clearAstParserCacheCalled);
    }

    /** @test */
    #[Test]
    public function it_calls_clear_ast_parser_cache_in_non_streaming_path(): void
    {
        $astCacheAnalyzer = new AnalyzeCommandAstCacheAnalyzer;

        /** @phpstan-ignore-next-line */
        $this->app->singleton(AnalyzerManager::class, function ($app) use ($astCacheAnalyzer) {
            /** @var MockInterface&AnalyzerManager $manager */
            $manager = Mockery::mock(AnalyzerManager::class);

            $manager->shouldReceive('getAnalyzers')
                ->andReturn(collect([$astCacheAnalyzer]));
            $this->stubRegisteredAnalyzerIds($manager, [$astCacheAnalyzer]);

            $manager->shouldReceive('getSkippedAnalyzers')
                ->andReturn(collect());

            $manager->shouldReceive('clearParserCache')
                ->andReturn(null);
            $manager->shouldReceive('resetParseFailures')->andReturn(null);

            return $manager;
        });

        $this->artisan('shield:analyze', ['--format' => 'json'])
            ->assertSuccessful();

        $this->assertTrue($astCacheAnalyzer->clearAstParserCacheCalled);
    }
}

class AnalyzeCommandAstCacheAnalyzer implements AnalyzerInterface
{
    public bool $clearAstParserCacheCalled = false;

    public function clearAstParserCache(): void
    {
        $this->clearAstParserCacheCalled = true;
    }

    public function analyze(): ResultInterface
    {
        return new AnalysisResult(
            analyzerId: 'ast-cache-analyzer',
            status: Status::Passed,
            message: 'No issues',
            issues: [],
            executionTime: 0.0,
            metadata: [
                'id' => 'ast-cache-analyzer',
                'name' => 'AST Cache Analyzer',
                'description' => 'Test analyzer',
                'category' => Category::Security,
                'severity' => Severity::High,
                'docsUrl' => null,
            ],
        );
    }

    public function getMetadata(): AnalyzerMetadata
    {
        return new AnalyzerMetadata(
            id: 'ast-cache-analyzer',
            name: 'AST Cache Analyzer',
            description: 'Test analyzer with clearAstParserCache',
            category: Category::Security,
            severity: Severity::High,
        );
    }

    public function shouldRun(): bool
    {
        return true;
    }

    public function getSkipReason(): string
    {
        return '';
    }

    public function getId(): string
    {
        return 'ast-cache-analyzer';
    }
}

/**
 * A real analyzer that throws, to exercise the error path the framework builds rather than a
 * hand-made error result: AbstractAnalyzer::analyze() is final and converts any Throwable
 * into an errored result, which is the most common way an error reaches the exit code.
 *
 * It throws from a frame whose arguments carry a credential, because that is the shape
 * analyzers-core#64 leaked: getTraceAsString() rendered every frame's arguments, so a value on
 * the stack when an analyzer threw was written into the report and POSTed to /api/reports. The
 * credential is an argument and never part of the message, which is the half a denylist over
 * free-form text can still miss.
 */
class AnalyzeCommandThrowingAnalyzer extends AbstractAnalyzer
{
    /**
     * Eleven characters, so it survives zend.exception_string_param_max_len's fifteen-character
     * truncation, and alphanumeric, so json_encode() does not escape it out of reach of a raw
     * substring search over the report.
     */
    public const CREDENTIAL = 'hunter2pass';

    protected function metadata(): AnalyzerMetadata
    {
        return new AnalyzerMetadata(
            id: 'throwing-analyzer',
            name: 'Throwing Analyzer',
            description: 'Throws during analysis',
            category: Category::Reliability,
            severity: Severity::High,
        );
    }

    protected function runAnalysis(): never
    {
        $this->parseWithConnection('mysql:host=db.internal;dbname=prod', 'root', self::CREDENTIAL);
    }

    /**
     * The analyzer's own throw, rendered the way analyzers-core used to record it. A test asserts
     * the credential is in here before asserting it is not in the report, so that "absent from
     * the report" is a finding rather than a php.ini that captured no frame arguments at all.
     */
    public static function credentialBearingTrace(): string
    {
        try {
            (new self)->runAnalysis();
        } catch (RuntimeException $e) {
            return $e->getTraceAsString();
        }
    }

    private function parseWithConnection(string $dsn, string $user, string $password): never
    {
        throw new RuntimeException('parser exploded');
    }
}

/**
 * A console output with genuinely separate stdout and stderr, which the test harness does not
 * otherwise provide: it buffers one stream, so a message written to stderr is indistinguishable
 * from one written to stdout. Only a real two-stream output can show that the JSON report and
 * the advisory lines end up in different places.
 */
class AnalyzeCommandTwoStreamOutput extends StreamOutput implements ConsoleOutputInterface
{
    private OutputInterface $stderr;

    /**
     * @param  resource  $stdoutStream
     * @param  resource  $stderrStream
     */
    public function __construct($stdoutStream, $stderrStream)
    {
        parent::__construct($stdoutStream);

        $this->stderr = new StreamOutput($stderrStream);
    }

    public function getErrorOutput(): OutputInterface
    {
        return $this->stderr;
    }

    public function setErrorOutput(OutputInterface $error): void
    {
        $this->stderr = $error;
    }

    public function section(): ConsoleSectionOutput
    {
        throw new RuntimeException('Sections are not used by shield:analyze.');
    }
}

/**
 * A passing Security analyzer with a synthetic id.
 */
class AnalyzeCommandSyntheticAlphaAnalyzer extends AbstractAnalyzer
{
    protected function metadata(): AnalyzerMetadata
    {
        return new AnalyzerMetadata(
            id: 'synthetic-alpha',
            name: 'Synthetic Alpha Analyzer',
            description: 'Always passes',
            category: Category::Security,
            severity: Severity::High,
        );
    }

    protected function runAnalysis(): ResultInterface
    {
        return $this->passed('No issues');
    }
}

/**
 * A passing Performance analyzer with a synthetic id.
 */
class AnalyzeCommandSyntheticBetaAnalyzer extends AbstractAnalyzer
{
    protected function metadata(): AnalyzerMetadata
    {
        return new AnalyzerMetadata(
            id: 'synthetic-beta',
            name: 'Synthetic Beta Analyzer',
            description: 'Always passes',
            category: Category::Performance,
            severity: Severity::Medium,
        );
    }

    protected function runAnalysis(): ResultInterface
    {
        return $this->passed('No issues');
    }
}

/**
 * A passing Security analyzer that does not run in CI unless whitelisted.
 */
class AnalyzeCommandSyntheticLocalOnlyAnalyzer extends AbstractAnalyzer
{
    public static bool $runInCI = false;

    protected function metadata(): AnalyzerMetadata
    {
        return new AnalyzerMetadata(
            id: 'synthetic-local-only',
            name: 'Synthetic Local Only Analyzer',
            description: 'Always passes',
            category: Category::Security,
            severity: Severity::Low,
        );
    }

    protected function runAnalysis(): ResultInterface
    {
        return $this->passed('No issues');
    }
}

/**
 * A Security analyzer that never applies, so shouldRun() keeps it out of every run.
 */
class AnalyzeCommandSyntheticNotApplicableAnalyzer extends AbstractAnalyzer
{
    protected function metadata(): AnalyzerMetadata
    {
        return new AnalyzerMetadata(
            id: 'synthetic-not-applicable',
            name: 'Synthetic Not Applicable Analyzer',
            description: 'Never applies',
            category: Category::Security,
            severity: Severity::Low,
        );
    }

    public function shouldRun(): bool
    {
        return false;
    }

    protected function runAnalysis(): ResultInterface
    {
        return $this->passed('No issues');
    }
}
