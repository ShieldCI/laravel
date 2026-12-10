<?php

declare(strict_types=1);

namespace ShieldCI\Tests\Unit\Commands;

use Illuminate\Support\Facades\Artisan;
use Mockery;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use ShieldCI\AnalyzerManager;
use ShieldCI\AnalyzersCore\Enums\Severity;
use ShieldCI\AnalyzersCore\Enums\Status;
use ShieldCI\AnalyzersCore\Results\AnalysisResult;
use ShieldCI\AnalyzersCore\ValueObjects\Issue;
use ShieldCI\AnalyzersCore\ValueObjects\Location;
use ShieldCI\Tests\TestCase;

class BaselineCommandTest extends TestCase
{
    private string $baselinePath;

    protected function setUp(): void
    {
        parent::setUp();
        $this->baselinePath = base_path('.shieldci-baseline-test.json');

        // Clean up any existing baseline file
        if (file_exists($this->baselinePath)) {
            unlink($this->baselinePath);
        }
    }

    protected function tearDown(): void
    {
        // Clean up baseline file
        if (file_exists($this->baselinePath)) {
            unlink($this->baselinePath);
        }

        Mockery::close();
        parent::tearDown();
    }

    /** @test */
    #[Test]
    public function it_generates_baseline_file(): void
    {
        $this->registerMockAnalyzerManager([]);

        config(['shieldci.baseline_file' => $this->baselinePath]);

        $this->artisan('shield:baseline')
            ->assertSuccessful()
            ->expectsOutputToContain('Baseline file generated successfully');

        $this->assertFileExists($this->baselinePath);
    }

    /** @test */
    #[Test]
    public function it_generates_baseline_with_issues(): void
    {
        $issues = [
            new Issue(
                message: 'Test issue',
                location: new Location('/app/Test.php', 10),
                severity: Severity::High,
                recommendation: 'Fix this issue',
            ),
        ];

        $this->registerMockAnalyzerManager($issues);

        config(['shieldci.baseline_file' => $this->baselinePath]);

        $this->artisan('shield:baseline')
            ->assertSuccessful()
            ->expectsOutputToContain('Total issues');

        $this->assertFileExists($this->baselinePath);

        // Verify baseline content
        $content = json_decode(file_get_contents($this->baselinePath), true);
        $this->assertIsArray($content);
        $this->assertArrayHasKey('errors', $content);
        $this->assertArrayHasKey('generated_at', $content);
        $this->assertArrayHasKey('version', $content);
    }

    /** @test */
    #[Test]
    public function it_creates_missing_parent_directories_for_the_baseline(): void
    {
        $this->registerMockAnalyzerManager([$this->highSeverityIssue()]);

        $baselinePath = $this->makeTempDirectory().'/missing/nested/baseline.json';
        config(['shieldci.baseline_file' => $baselinePath]);

        $exitCode = Artisan::call('shield:baseline');

        $this->assertSame(0, $exitCode);
        $this->assertFileExists($baselinePath);
        $this->assertIsArray(json_decode((string) file_get_contents($baselinePath), true));
    }

    /** @test */
    #[Test]
    public function it_fails_when_the_baseline_directory_cannot_be_created(): void
    {
        $this->registerMockAnalyzerManager([$this->highSeverityIssue()]);

        // A regular file occupies the parent path, so mkdir() fails and is_dir() stays false.
        $blocker = $this->makeTempDirectory().'/not-a-directory';
        touch($blocker);
        config(['shieldci.baseline_file' => $blocker.'/baseline.json']);

        $exitCode = Artisan::call('shield:baseline');
        $output = Artisan::output();

        $this->assertSame(1, $exitCode);
        $this->assertStringContainsString('Could not create the baseline directory', $output);
        $this->assertStringNotContainsString('Baseline file generated successfully', $output);
    }

    /** @test */
    #[Test]
    public function it_fails_when_the_baseline_file_cannot_be_written(): void
    {
        $this->registerMockAnalyzerManager([$this->highSeverityIssue()]);

        // The configured path is an existing directory: the parent exists, the write fails.
        config(['shieldci.baseline_file' => $this->makeTempDirectory()]);

        $exitCode = Artisan::call('shield:baseline');
        $output = Artisan::output();

        $this->assertSame(1, $exitCode);
        $this->assertStringContainsString('Could not write the baseline', $output);
        $this->assertStringNotContainsString('Baseline file generated successfully', $output);
    }

    /** @test */
    #[Test]
    public function it_writes_a_baseline_for_issues_holding_invalid_utf8(): void
    {
        $this->registerMockAnalyzerManager([
            new Issue(
                message: "Hardcoded label 'r\xE9sum\xE9'",
                location: new Location('/app/First.php', 3),
                severity: Severity::High,
                recommendation: 'Store the file as UTF-8',
            ),
            new Issue(
                message: "Hardcoded label 'caf\xE9'",
                location: new Location('/app/Second.php', 7),
                severity: Severity::High,
                recommendation: 'Store the file as UTF-8',
            ),
        ]);

        config(['shieldci.baseline_file' => $this->baselinePath]);

        $this->artisan('shield:baseline')->assertSuccessful();

        $content = json_decode((string) file_get_contents($this->baselinePath), true);
        $this->assertIsArray($content);

        $entries = $content['errors']['test-analyzer'];
        $this->assertCount(2, $entries);
        $this->assertSame("Hardcoded label 'r\u{FFFD}sum\u{FFFD}'", $entries[0]['message']);
        $this->assertSame('/app/Second.php', $entries[1]['path']);
        $this->assertNotSame($entries[0]['hash'], $entries[1]['hash']);
        $this->assertNotSame(hash('sha256', ''), $entries[0]['hash']);
    }

    /** @test */
    #[Test]
    public function it_supports_ci_mode_flag(): void
    {
        $this->registerMockAnalyzerManager([]);

        config(['shieldci.baseline_file' => $this->baselinePath]);

        $this->artisan('shield:baseline', ['--ci' => true])
            ->assertSuccessful()
            ->expectsOutputToContain('CI mode');
    }

    /** @test */
    #[Test]
    public function it_can_merge_with_existing_baseline(): void
    {
        // Create an existing baseline
        $existingBaseline = [
            'generated_at' => date('c'),
            'version' => '1.0.0',
            'errors' => [
                'existing-analyzer' => [
                    [
                        'type' => 'hash',
                        'path' => '/app/Existing.php',
                        'line' => 5,
                        'message' => 'Existing issue',
                        'hash' => 'abc123',
                    ],
                ],
            ],
            'dont_report' => [],
        ];

        config(['shieldci.baseline_file' => $this->baselinePath]);
        file_put_contents($this->baselinePath, json_encode($existingBaseline, JSON_PRETTY_PRINT));

        $this->registerMockAnalyzerManager([
            new Issue(
                message: 'New issue',
                location: new Location('/app/New.php', 20),
                severity: Severity::Medium,
                recommendation: 'Fix this',
            ),
        ]);

        $this->artisan('shield:baseline', ['--merge' => true])
            ->assertSuccessful()
            ->expectsOutputToContain('Merging with existing baseline');

        // Verify merged content
        $content = json_decode(file_get_contents($this->baselinePath), true);
        $this->assertIsArray($content);
        $this->assertArrayHasKey('errors', $content);
    }

    /** @test */
    #[Test]
    public function it_adds_failed_analyzers_without_issues_to_dont_report(): void
    {
        // Create an analyzer that fails but has no specific issues
        $manager = Mockery::mock(AnalyzerManager::class);

        $result = new AnalysisResult(
            analyzerId: 'failed-no-issues',
            status: Status::Failed,
            message: 'Failed with no specific issues',
            issues: [], // No issues despite being failed
            executionTime: 0.1,
            metadata: [
                'name' => 'Failed No Issues Analyzer',
            ],
        );

        $manager->shouldReceive('runAll')->andReturn(collect([$result]));

        $this->app->singleton(AnalyzerManager::class, fn () => $manager);

        config(['shieldci.baseline_file' => $this->baselinePath]);

        $this->artisan('shield:baseline')
            ->assertSuccessful()
            ->expectsOutputToContain('dont_report');

        // Verify dont_report contains the analyzer
        $content = json_decode(file_get_contents($this->baselinePath), true);
        $this->assertIsArray($content);
        $this->assertArrayHasKey('dont_report', $content);
        $this->assertContains('failed-no-issues', $content['dont_report']);
    }

    /** @test */
    #[Test]
    public function it_does_not_add_an_errored_analyzer_to_dont_report(): void
    {
        // An errored analyzer has no issues by construction, so it used to land in the
        // dont_report branch alongside a genuine issueless failure. One baseline taken while
        // an analyzer was broken then waived it for good, outliving the fix.
        $manager = Mockery::mock(AnalyzerManager::class);

        $result = new AnalysisResult(
            analyzerId: 'broken-analyzer',
            status: Status::Error,
            message: 'Analysis failed: parser exploded',
            issues: [],
            executionTime: 0.1,
            metadata: [
                'name' => 'Broken Analyzer',
            ],
        );

        $manager->shouldReceive('runAll')->andReturn(collect([$result]));

        $this->app->singleton(AnalyzerManager::class, fn () => $manager);

        config(['shieldci.baseline_file' => $this->baselinePath]);

        $this->artisan('shield:baseline')->assertSuccessful();

        $content = json_decode((string) file_get_contents($this->baselinePath), true);
        $this->assertIsArray($content);

        $dontReport = $content['dont_report'] ?? null;
        $this->assertIsArray($dontReport);
        $this->assertNotContains('broken-analyzer', $dontReport);
        $this->assertArrayNotHasKey('broken-analyzer', $content['errors']);
    }

    /** @test */
    #[Test]
    public function it_reports_an_analyzer_that_could_not_run(): void
    {
        // The baseline file cannot record that it is incomplete, so the command has to say so.
        $manager = Mockery::mock(AnalyzerManager::class);

        $result = new AnalysisResult(
            analyzerId: 'broken-analyzer',
            status: Status::Error,
            message: 'Analysis failed: parser exploded',
            issues: [],
            executionTime: 0.1,
            metadata: [
                'name' => 'Broken Analyzer',
            ],
        );

        $manager->shouldReceive('runAll')->andReturn(collect([$result]));

        $this->app->singleton(AnalyzerManager::class, fn () => $manager);

        config(['shieldci.baseline_file' => $this->baselinePath]);

        $exitCode = Artisan::call('shield:baseline');
        $output = Artisan::output();

        $this->assertSame(0, $exitCode);
        $this->assertStringContainsString('could not run', $output);
        $this->assertStringContainsString('broken-analyzer', $output);
        $this->assertStringContainsString('Broken Analyzer', $output);
    }

    /** @test */
    #[Test]
    public function it_still_adds_an_issueless_failure_to_dont_report_alongside_an_errored_analyzer(): void
    {
        // The two shapes both reach the command with no issues, and only one of them is a
        // verdict the user can choose to waive.
        $manager = Mockery::mock(AnalyzerManager::class);

        $manager->shouldReceive('runAll')->andReturn(collect([
            new AnalysisResult(
                analyzerId: 'broken-analyzer',
                status: Status::Error,
                message: 'Analysis failed: parser exploded',
                issues: [],
                executionTime: 0.1,
                metadata: ['name' => 'Broken Analyzer'],
            ),
            new AnalysisResult(
                analyzerId: 'issueless-analyzer',
                status: Status::Failed,
                message: 'Configuration is invalid',
                issues: [],
                executionTime: 0.1,
                metadata: ['name' => 'Issueless Analyzer'],
            ),
        ]));

        $this->app->singleton(AnalyzerManager::class, fn () => $manager);

        config(['shieldci.baseline_file' => $this->baselinePath]);

        $this->artisan('shield:baseline')->assertSuccessful();

        $content = json_decode((string) file_get_contents($this->baselinePath), true);
        $this->assertIsArray($content);

        $dontReport = $content['dont_report'] ?? null;
        $this->assertIsArray($dontReport);
        $this->assertContains('issueless-analyzer', $dontReport);
        $this->assertNotContains('broken-analyzer', $dontReport);
    }

    /** @test */
    #[Test]
    public function it_does_not_add_an_issueless_warning_to_dont_report(): void
    {
        // An issue-less warning says part of the check could not be completed. Waiving the
        // analyzer for it would hide every later finding from the exit code under --baseline.
        $manager = Mockery::mock(AnalyzerManager::class);

        $manager->shouldReceive('runAll')->andReturn(collect([
            new AnalysisResult(
                analyzerId: 'partial-analyzer',
                status: Status::Warning,
                message: 'Nothing found in code, but the remote check timed out',
                issues: [],
                executionTime: 0.1,
                metadata: ['name' => 'Partial Analyzer'],
            ),
        ]));

        $this->app->singleton(AnalyzerManager::class, fn () => $manager);

        config(['shieldci.baseline_file' => $this->baselinePath]);

        $exitCode = Artisan::call('shield:baseline');
        $output = Artisan::output();

        $this->assertSame(0, $exitCode);

        $content = json_decode((string) file_get_contents($this->baselinePath), true);
        $this->assertIsArray($content);

        $dontReport = $content['dont_report'] ?? null;
        $this->assertIsArray($dontReport);
        $this->assertNotContains('partial-analyzer', $dontReport);
        $this->assertArrayNotHasKey('partial-analyzer', $content['errors']);

        $this->assertStringContainsString('Partial Analyzer: its check was not completed, so nothing was recorded for it', $output);
        $this->assertStringNotContainsString('added to dont_report', $output);
        $this->assertStringContainsString('1 analyzer did not complete its check (partial-analyzer)', $output);
    }

    /** @test */
    #[Test]
    public function it_names_errored_and_incomplete_analyzers_in_separate_notices(): void
    {
        $manager = Mockery::mock(AnalyzerManager::class);

        $manager->shouldReceive('runAll')->andReturn(collect([
            new AnalysisResult(
                analyzerId: 'broken-analyzer',
                status: Status::Error,
                message: 'Analysis failed: parser exploded',
                issues: [],
                executionTime: 0.1,
                metadata: ['name' => 'Broken Analyzer'],
            ),
            new AnalysisResult(
                analyzerId: 'partial-one',
                status: Status::Warning,
                message: 'Remote check timed out',
                issues: [],
                executionTime: 0.1,
                metadata: ['name' => 'Partial One'],
            ),
            new AnalysisResult(
                analyzerId: 'partial-two',
                status: Status::Warning,
                message: 'Remote check timed out',
                issues: [],
                executionTime: 0.1,
                metadata: ['name' => 'Partial Two'],
            ),
        ]));

        $this->app->singleton(AnalyzerManager::class, fn () => $manager);

        config(['shieldci.baseline_file' => $this->baselinePath]);

        $exitCode = Artisan::call('shield:baseline');
        $output = Artisan::output();

        $this->assertSame(0, $exitCode);
        $this->assertStringContainsString('1 analyzer could not run (broken-analyzer)', $output);
        $this->assertStringContainsString('2 analyzers did not complete their check (partial-one, partial-two)', $output);

        $content = json_decode((string) file_get_contents($this->baselinePath), true);
        $this->assertIsArray($content);
        $this->assertSame([], $content['dont_report']);
    }

    /** @test */
    #[Test]
    public function it_still_records_the_issues_of_a_warning_that_has_them(): void
    {
        $manager = Mockery::mock(AnalyzerManager::class);

        $manager->shouldReceive('runAll')->andReturn(collect([
            new AnalysisResult(
                analyzerId: 'warning-analyzer',
                status: Status::Warning,
                message: 'Found 1 issue',
                issues: [
                    new Issue(
                        message: 'Synthetic warning issue',
                        location: new Location('/app/Sample.php', 7),
                        severity: Severity::Medium,
                        recommendation: 'Address the sample',
                    ),
                ],
                executionTime: 0.1,
                metadata: ['name' => 'Warning Analyzer'],
            ),
        ]));

        $this->app->singleton(AnalyzerManager::class, fn () => $manager);

        config(['shieldci.baseline_file' => $this->baselinePath]);

        $exitCode = Artisan::call('shield:baseline');
        $output = Artisan::output();

        $this->assertSame(0, $exitCode);
        $this->assertStringNotContainsString('nothing was recorded', $output);

        $content = json_decode((string) file_get_contents($this->baselinePath), true);
        $this->assertIsArray($content);
        $dontReport = $content['dont_report'] ?? null;
        $errors = $content['errors'] ?? null;
        $this->assertIsArray($dontReport);
        $this->assertIsArray($errors);
        $this->assertNotContains('warning-analyzer', $dontReport);
        $this->assertArrayHasKey('warning-analyzer', $errors);
        $this->assertCount(1, $errors['warning-analyzer']);
        $this->assertSame('Synthetic warning issue', $errors['warning-analyzer'][0]['message']);
    }

    /** @test */
    #[Test]
    public function merging_keeps_an_existing_dont_report_entry_for_an_analyzer_that_now_warns_without_issues(): void
    {
        // Existing baselines are not migrated: an entry already there stays.
        config(['shieldci.baseline_file' => $this->baselinePath]);
        file_put_contents($this->baselinePath, json_encode([
            'generated_at' => date('c'),
            'version' => '1.0.0',
            'errors' => [],
            'dont_report' => ['partial-analyzer'],
        ]));

        $manager = Mockery::mock(AnalyzerManager::class);
        $manager->shouldReceive('runAll')->andReturn(collect([
            new AnalysisResult(
                analyzerId: 'partial-analyzer',
                status: Status::Warning,
                message: 'Remote check timed out',
                issues: [],
                executionTime: 0.1,
                metadata: ['name' => 'Partial Analyzer'],
            ),
        ]));
        $this->app->singleton(AnalyzerManager::class, fn () => $manager);

        $this->artisan('shield:baseline', ['--merge' => true])->assertSuccessful();

        $content = json_decode((string) file_get_contents($this->baselinePath), true);
        $this->assertIsArray($content);
        $this->assertSame(['partial-analyzer'], $content['dont_report']);
    }

    /** @test */
    #[Test]
    public function it_skips_passed_analyzers(): void
    {
        $manager = Mockery::mock(AnalyzerManager::class);

        $result = new AnalysisResult(
            analyzerId: 'passed-analyzer',
            status: Status::Passed,
            message: 'All checks passed',
            issues: [],
            executionTime: 0.1,
            metadata: [],
        );

        $manager->shouldReceive('runAll')->andReturn(collect([$result]));

        $this->app->singleton(AnalyzerManager::class, fn () => $manager);

        config(['shieldci.baseline_file' => $this->baselinePath]);

        $this->artisan('shield:baseline')
            ->assertSuccessful();

        // Verify no errors for passed analyzer
        $content = json_decode(file_get_contents($this->baselinePath), true);
        $this->assertArrayNotHasKey('passed-analyzer', $content['errors']);
    }

    /** @test */
    #[Test]
    public function it_skips_skipped_analyzers(): void
    {
        $manager = Mockery::mock(AnalyzerManager::class);

        $result = new AnalysisResult(
            analyzerId: 'skipped-analyzer',
            status: Status::Skipped,
            message: 'Skipped',
            issues: [],
            executionTime: 0.0,
            metadata: [],
        );

        $manager->shouldReceive('runAll')->andReturn(collect([$result]));

        $this->app->singleton(AnalyzerManager::class, fn () => $manager);

        config(['shieldci.baseline_file' => $this->baselinePath]);

        $this->artisan('shield:baseline')
            ->assertSuccessful();

        // Verify no errors for skipped analyzer
        $content = json_decode(file_get_contents($this->baselinePath), true);
        $this->assertArrayNotHasKey('skipped-analyzer', $content['errors']);
    }

    /** @test */
    #[Test]
    public function it_preserves_existing_dont_report_when_merging(): void
    {
        // Create existing baseline with dont_report
        $existingBaseline = [
            'generated_at' => date('c'),
            'version' => '1.0.0',
            'errors' => [],
            'dont_report' => ['existing-dont-report-analyzer'],
        ];

        config(['shieldci.baseline_file' => $this->baselinePath]);
        file_put_contents($this->baselinePath, json_encode($existingBaseline, JSON_PRETTY_PRINT));

        $this->registerMockAnalyzerManager([]);

        $this->artisan('shield:baseline', ['--merge' => true])
            ->assertSuccessful();

        $content = json_decode(file_get_contents($this->baselinePath), true);
        $this->assertContains('existing-dont-report-analyzer', $content['dont_report']);
    }

    /** @test */
    #[Test]
    public function it_generates_unique_hashes_for_issues(): void
    {
        $issues = [
            new Issue(
                message: 'Issue 1',
                location: new Location('/app/Test.php', 10),
                severity: Severity::High,
                recommendation: 'Fix 1',
            ),
            new Issue(
                message: 'Issue 2',
                location: new Location('/app/Test.php', 20),
                severity: Severity::High,
                recommendation: 'Fix 2',
            ),
        ];

        $this->registerMockAnalyzerManager($issues);

        config(['shieldci.baseline_file' => $this->baselinePath]);

        $this->artisan('shield:baseline')
            ->assertSuccessful();

        $content = json_decode(file_get_contents($this->baselinePath), true);
        $this->assertIsArray($content);

        // Verify hashes are present and unique
        $hashes = [];
        $errors = $content['errors'] ?? [];
        $this->assertIsArray($errors);
        foreach ($errors as $analyzerIssues) {
            $this->assertIsArray($analyzerIssues);
            foreach ($analyzerIssues as $issue) {
                $this->assertIsArray($issue);
                $this->assertArrayHasKey('hash', $issue);
                $hashes[] = $issue['hash'];
            }
        }

        $this->assertCount(count($hashes), array_unique(array_values(array_filter($hashes, 'is_string'))), 'Hashes should be unique');
    }

    /** @test */
    #[Test]
    public function it_does_not_duplicate_issues_when_merging(): void
    {
        // Create an existing baseline with an issue
        $existingBaseline = [
            'generated_at' => date('c'),
            'version' => '1.0.0',
            'errors' => [
                'test-analyzer' => [
                    [
                        'type' => 'hash',
                        'path' => '/app/Test.php',
                        'line' => 10,
                        'message' => 'Test issue',
                        'hash' => hash('sha256', json_encode([
                            'file' => '/app/Test.php',
                            'line' => 10,
                            'message' => 'Test issue',
                        ])),
                    ],
                ],
            ],
            'dont_report' => [],
        ];

        config(['shieldci.baseline_file' => $this->baselinePath]);
        file_put_contents($this->baselinePath, json_encode($existingBaseline, JSON_PRETTY_PRINT));

        // Register analyzer with same issue
        $manager = Mockery::mock(AnalyzerManager::class);

        $result = new AnalysisResult(
            analyzerId: 'test-analyzer',
            status: Status::Failed,
            message: 'Found issues',
            issues: [
                new Issue(
                    message: 'Test issue',
                    location: new Location('/app/Test.php', 10),
                    severity: Severity::High,
                    recommendation: 'Fix it',
                ),
            ],
            executionTime: 0.1,
            metadata: ['name' => 'Test Analyzer'],
        );

        $manager->shouldReceive('runAll')->andReturn(collect([$result]));
        $this->app->singleton(AnalyzerManager::class, fn () => $manager);

        $this->artisan('shield:baseline', ['--merge' => true])
            ->assertSuccessful();

        $content = json_decode(file_get_contents($this->baselinePath), true);

        // Should not have duplicate issues
        $this->assertCount(1, $content['errors']['test-analyzer']);
    }

    /** @test */
    #[Test]
    public function it_merges_with_baseline_missing_errors_key(): void
    {
        $existingBaseline = [
            'generated_at' => date('c'),
            'version' => '1.0.0',
            'dont_report' => ['some-analyzer'],
        ];

        config(['shieldci.baseline_file' => $this->baselinePath]);
        file_put_contents($this->baselinePath, json_encode($existingBaseline, JSON_PRETTY_PRINT));

        $this->registerMockAnalyzerManager([]);

        $this->artisan('shield:baseline', ['--merge' => true])
            ->assertSuccessful();

        $content = json_decode(file_get_contents($this->baselinePath), true);
        $this->assertIsArray($content);
        $this->assertArrayHasKey('errors', $content);
        $this->assertContains('some-analyzer', $content['dont_report']);
    }

    /** @test */
    #[Test]
    public function it_merges_with_baseline_missing_dont_report_key(): void
    {
        $existingBaseline = [
            'generated_at' => date('c'),
            'version' => '1.0.0',
            'errors' => [
                'old-analyzer' => [
                    ['type' => 'hash', 'path' => '/app/Old.php', 'line' => 1, 'message' => 'old', 'hash' => 'xyz'],
                ],
            ],
        ];

        config(['shieldci.baseline_file' => $this->baselinePath]);
        file_put_contents($this->baselinePath, json_encode($existingBaseline, JSON_PRETTY_PRINT));

        $this->registerMockAnalyzerManager([]);

        $this->artisan('shield:baseline', ['--merge' => true])
            ->assertSuccessful();

        $content = json_decode(file_get_contents($this->baselinePath), true);
        $this->assertIsArray($content);
        $this->assertArrayHasKey('errors', $content);
        $this->assertIsArray($content['errors']);
        $this->assertArrayHasKey('old-analyzer', $content['errors']);
    }

    /**
     * @return array<string, array{0: string}>
     */
    public static function unmergeableBaselines(): array
    {
        return [
            'truncated JSON' => ['{"errors": {"sample-analyzer": [{"type": "hash", "hash": "f00d"}]}, "dont_report": ["waived-analyzer"],'],
            'empty file' => [''],
            'scalar top level' => ['"sample"'],
            'errors is not an object' => ['{"errors": "sample", "dont_report": ["waived-analyzer"]}'],
            'dont_report is not a list' => ['{"errors": {"sample-analyzer": []}, "dont_report": "waived-analyzer"}'],
            'top-level list' => ['[{"errors": {"sample-analyzer": [{"type": "hash", "hash": "f00d"}]}, "dont_report": ["waived-analyzer"]}]'],
            'object without baseline fields' => ['{"name": "sample/package", "require": {}}'],
        ];
    }

    /**
     * @dataProvider unmergeableBaselines
     *
     * @test
     */
    #[Test]
    #[DataProvider('unmergeableBaselines')]
    public function it_refuses_to_merge_into_a_baseline_it_cannot_decode(string $contents): void
    {
        config(['shieldci.baseline_file' => $this->baselinePath]);
        file_put_contents($this->baselinePath, $contents);

        $ran = $this->registerRecordingAnalyzerManager();

        $exitCode = Artisan::call('shield:baseline', ['--merge' => true]);
        $output = Artisan::output();

        $this->assertSame(1, $exitCode);
        $this->assertFalse($ran->ran, 'The analyzers ran although the baseline could not be merged');
        $this->assertSame($contents, file_get_contents($this->baselinePath));
        $this->assertStringContainsString($this->baselinePath, $output);
        $this->assertStringContainsString('without --merge', $output);
        $this->assertStringNotContainsString('Merging with existing baseline', $output);
        $this->assertStringNotContainsString('Baseline file generated successfully', $output);
    }

    /** @test */
    #[Test]
    public function it_refuses_to_merge_into_a_baseline_it_cannot_read(): void
    {
        if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
            $this->markTestSkipped('chmod does not stop root from reading the file');
        }

        $contents = (string) json_encode([
            'errors' => ['sample-analyzer' => [['type' => 'hash', 'hash' => 'f00d']]],
            'dont_report' => ['waived-analyzer'],
        ]);

        config(['shieldci.baseline_file' => $this->baselinePath]);
        file_put_contents($this->baselinePath, $contents);

        $ran = $this->registerRecordingAnalyzerManager();

        chmod($this->baselinePath, 0000);

        try {
            $exitCode = Artisan::call('shield:baseline', ['--merge' => true]);
            $output = Artisan::output();
        } finally {
            chmod($this->baselinePath, 0644);
        }

        $this->assertSame(1, $exitCode);
        $this->assertFalse($ran->ran, 'The analyzers ran although the baseline could not be merged');
        $this->assertSame($contents, file_get_contents($this->baselinePath));
        $this->assertStringContainsString($this->baselinePath, $output);
        $this->assertStringContainsString('could not be read', $output);
        $this->assertStringNotContainsString('Baseline file generated successfully', $output);
    }

    /** @test */
    #[Test]
    public function it_skips_a_baseline_entry_that_is_not_a_list_when_merging(): void
    {
        config(['shieldci.baseline_file' => $this->baselinePath]);
        file_put_contents($this->baselinePath, (string) json_encode([
            'errors' => [
                'malformed-analyzer' => 'sample',
                'kept-analyzer' => [['type' => 'hash', 'path' => '/app/Kept.php', 'line' => 2, 'message' => 'kept', 'hash' => 'beef']],
            ],
            'dont_report' => ['waived-analyzer'],
        ]));

        $this->registerMockAnalyzerManager([$this->highSeverityIssue()]);

        $exitCode = Artisan::call('shield:baseline', ['--merge' => true]);
        $output = Artisan::output();

        $this->assertSame(0, $exitCode);
        $this->assertStringContainsString('Dropped the baseline entry for malformed-analyzer: it is not a list of issues, so its old value is discarded', $output);

        $content = json_decode((string) file_get_contents($this->baselinePath), true);
        $this->assertIsArray($content);
        $this->assertArrayNotHasKey('malformed-analyzer', $content['errors']);
        $this->assertCount(1, $content['errors']['kept-analyzer']);
        $this->assertCount(1, $content['errors']['test-analyzer']);
        $this->assertSame(['waived-analyzer'], $content['dont_report']);
        $this->assertSame(2, $content['total_issues']);
    }

    /** @test */
    #[Test]
    public function it_refuses_a_top_level_json_list(): void
    {
        config(['shieldci.baseline_file' => $this->baselinePath]);
        $contents = '[{"errors": {"sample-analyzer": [{"type": "hash", "hash": "f00d"}]}, "dont_report": ["waived-analyzer"]}]';
        file_put_contents($this->baselinePath, $contents);

        $ran = $this->registerRecordingAnalyzerManager();

        $this->assertSame(1, Artisan::call('shield:baseline', ['--merge' => true]));
        $this->assertFalse($ran->ran, 'The analyzers ran although the baseline could not be merged');
        $this->assertSame($contents, file_get_contents($this->baselinePath));
    }

    /** @test */
    #[Test]
    public function it_replaces_a_malformed_entry_with_the_issues_the_same_analyzer_reports_now(): void
    {
        config(['shieldci.baseline_file' => $this->baselinePath]);
        file_put_contents($this->baselinePath, (string) json_encode([
            'errors' => ['test-analyzer' => 'sample'],
            'dont_report' => [],
        ]));

        $this->registerMockAnalyzerManager([$this->highSeverityIssue()]);

        $exitCode = Artisan::call('shield:baseline', ['--merge' => true]);
        $output = Artisan::output();

        $this->assertSame(0, $exitCode);
        $this->assertStringContainsString('Dropped the baseline entry for test-analyzer: it is not a list of issues, so its old value is discarded', $output);

        $content = json_decode((string) file_get_contents($this->baselinePath), true);
        $this->assertIsArray($content);
        $this->assertCount(1, $content['errors']['test-analyzer']);
        $this->assertSame('/app/Test.php', $content['errors']['test-analyzer'][0]['path']);
        $this->assertSame(1, $content['total_issues']);
    }

    /**
     * @return array<string, array{0: string}>
     */
    public static function emptyBaselines(): array
    {
        return [
            'empty object' => ['{}'],
            'empty list' => ['[]'],
        ];
    }

    /**
     * @dataProvider emptyBaselines
     *
     * @test
     */
    #[Test]
    #[DataProvider('emptyBaselines')]
    public function it_merges_into_an_empty_baseline(string $contents): void
    {
        config(['shieldci.baseline_file' => $this->baselinePath]);
        file_put_contents($this->baselinePath, $contents);

        $this->registerMockAnalyzerManager([$this->highSeverityIssue()]);

        $this->artisan('shield:baseline', ['--merge' => true])->assertSuccessful();

        $content = json_decode((string) file_get_contents($this->baselinePath), true);
        $this->assertIsArray($content);
        $this->assertCount(1, $content['errors']['test-analyzer']);
    }

    /** @test */
    #[Test]
    public function it_keeps_existing_entries_and_waivers_when_merging_a_valid_baseline(): void
    {
        config(['shieldci.baseline_file' => $this->baselinePath]);
        file_put_contents($this->baselinePath, (string) json_encode([
            'generated_at' => '2024-01-01T00:00:00Z',
            'version' => '1.0.0',
            'errors' => [
                'kept-analyzer' => [['type' => 'hash', 'path' => '/app/Kept.php', 'line' => 2, 'message' => 'kept', 'hash' => 'beef']],
            ],
            'dont_report' => ['waived-analyzer'],
        ]));

        $this->registerMockAnalyzerManager([$this->highSeverityIssue()]);

        $this->artisan('shield:baseline', ['--merge' => true])
            ->assertSuccessful()
            ->expectsOutputToContain('Merging with existing baseline');

        $content = json_decode((string) file_get_contents($this->baselinePath), true);
        $this->assertIsArray($content);
        $this->assertSame('beef', $content['errors']['kept-analyzer'][0]['hash']);
        $this->assertCount(1, $content['errors']['test-analyzer']);
        $this->assertSame(['waived-analyzer'], $content['dont_report']);
        $this->assertSame(2, $content['total_issues']);
    }

    /** @test */
    #[Test]
    public function it_adds_new_issues_when_merging_a_baseline_without_errors(): void
    {
        config(['shieldci.baseline_file' => $this->baselinePath]);
        file_put_contents($this->baselinePath, (string) json_encode(['dont_report' => ['waived-analyzer']]));

        $this->registerMockAnalyzerManager([$this->highSeverityIssue()]);

        $this->artisan('shield:baseline', ['--merge' => true])->assertSuccessful();

        $content = json_decode((string) file_get_contents($this->baselinePath), true);
        $this->assertIsArray($content);
        $this->assertCount(1, $content['errors']['test-analyzer']);
        $this->assertSame(['waived-analyzer'], $content['dont_report']);
    }

    /** @test */
    #[Test]
    public function it_uses_analyzer_id_when_metadata_has_no_name(): void
    {
        $manager = Mockery::mock(AnalyzerManager::class);

        $result = new AnalysisResult(
            analyzerId: 'unnamed-analyzer',
            status: Status::Failed,
            message: 'Failed check',
            issues: [],
            executionTime: 0.1,
            metadata: [],
        );

        $manager->shouldReceive('runAll')->andReturn(collect([$result]));

        $this->app->singleton(AnalyzerManager::class, fn () => $manager);

        config(['shieldci.baseline_file' => $this->baselinePath]);

        $this->artisan('shield:baseline')
            ->assertSuccessful()
            ->expectsOutputToContain('dont_report');

        $content = json_decode(file_get_contents($this->baselinePath), true);
        $this->assertContains('unnamed-analyzer', $content['dont_report']);
    }

    private function highSeverityIssue(): Issue
    {
        return new Issue(
            message: 'Test issue',
            location: new Location('/app/Test.php', 10),
            severity: Severity::High,
            recommendation: 'Fix this issue',
        );
    }

    /**
     * Register an AnalyzerManager whose runAll() records that it was called and reports one
     * issue, so a refusal that came too late shows up as both a run and a rewritten file.
     */
    private function registerRecordingAnalyzerManager(): \stdClass
    {
        $probe = new \stdClass;
        $probe->ran = false;

        $result = new AnalysisResult(
            analyzerId: 'test-analyzer',
            status: Status::Failed,
            message: 'Found issues',
            issues: [$this->highSeverityIssue()],
            executionTime: 0.1,
            metadata: ['name' => 'Test Analyzer'],
        );

        $manager = Mockery::mock(AnalyzerManager::class);
        $manager->shouldReceive('runAll')->andReturnUsing(function () use ($probe, $result) {
            $probe->ran = true;

            return collect([$result]);
        });

        $this->app->singleton(AnalyzerManager::class, fn () => $manager);

        return $probe;
    }

    /**
     * Register a mock AnalyzerManager with the given issues.
     *
     * @param  array<int, Issue>  $issues
     */
    private function registerMockAnalyzerManager(array $issues): void
    {
        $manager = Mockery::mock(AnalyzerManager::class);

        $result = new AnalysisResult(
            analyzerId: 'test-analyzer',
            status: empty($issues) ? Status::Passed : Status::Failed,
            message: empty($issues) ? 'No issues' : 'Found issues',
            issues: $issues,
            executionTime: 0.1,
            metadata: [
                'name' => 'Test Analyzer',
            ],
        );

        $manager->shouldReceive('runAll')->andReturn(collect([$result]));

        $this->app->singleton(AnalyzerManager::class, fn () => $manager);
    }
}
