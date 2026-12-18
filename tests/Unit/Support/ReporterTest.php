<?php

declare(strict_types=1);

namespace ShieldCI\Tests\Unit\Support;

use Composer\InstalledVersions;
use Illuminate\Config\Repository as ConfigRepository;
use Mockery;
use PHPUnit\Framework\Attributes\Test;
use ShieldCI\AnalyzerManager;
use ShieldCI\Analyzers\CodeQuality\MethodLengthAnalyzer;
use ShieldCI\Analyzers\Reliability\EnvFileAnalyzer;
use ShieldCI\AnalyzersCore\Contracts\ParserInterface;
use ShieldCI\AnalyzersCore\Enums\Category;
use ShieldCI\AnalyzersCore\Enums\ParseFailureCause;
use ShieldCI\AnalyzersCore\Enums\Severity;
use ShieldCI\AnalyzersCore\Enums\Status;
use ShieldCI\AnalyzersCore\Results\AnalysisResult;
use ShieldCI\AnalyzersCore\Support\AstParser;
use ShieldCI\AnalyzersCore\ValueObjects\CodeSnippet;
use ShieldCI\AnalyzersCore\ValueObjects\Issue;
use ShieldCI\AnalyzersCore\ValueObjects\Location;
use ShieldCI\AnalyzersCore\ValueObjects\ParseFailure;
use ShieldCI\AnalyzersCore\ValueObjects\ParserCompatibility;
use ShieldCI\Enums\TriggerSource;
use ShieldCI\Support\Reporter;
use ShieldCI\Tests\TestCase;
use ShieldCI\ValueObjects\AnalysisReport;

class ReporterTest extends TestCase
{
    protected Reporter $reporter;

    protected function setUp(): void
    {
        parent::setUp();
        $this->reporter = new Reporter;
    }

    /** @test */
    #[Test]
    public function it_generates_report_with_default_trigger_source(): void
    {
        $results = $this->resultsOf(
            AnalysisResult::passed('analyzer-1', 'Passed'),
        );

        $report = $this->reporter->generate($results);

        $this->assertEquals(TriggerSource::Manual, $report->triggeredBy);
    }

    /** @test */
    #[Test]
    public function it_generates_report_with_custom_trigger_source(): void
    {
        $results = $this->resultsOf(
            AnalysisResult::passed('analyzer-1', 'Passed'),
        );

        $report = $this->reporter->generate($results, TriggerSource::CiCd);

        $this->assertEquals(TriggerSource::CiCd, $report->triggeredBy);
    }

    /** @test */
    #[Test]
    public function api_payload_includes_triggered_by(): void
    {
        $results = $this->resultsOf(
            AnalysisResult::passed('analyzer-1', 'Passed'),
        );

        $report = $this->reporter->generate($results, TriggerSource::Scheduled);
        $payload = $this->reporter->toApi($report);

        $this->assertArrayHasKey('triggered_by', $payload);
        $this->assertEquals('scheduled', $payload['triggered_by']);
    }

    /** @test */
    #[Test]
    public function it_can_generate_report_from_results(): void
    {
        $results = $this->resultsOf(
            AnalysisResult::passed('analyzer-1', 'Passed'),
            AnalysisResult::failed('analyzer-2', 'Failed', [
                new Issue(
                    message: 'Test issue',
                    location: new Location('/test.php', 10),
                    severity: Severity::High,
                    recommendation: 'Fix it',
                ),
            ]),
        );

        $report = $this->reporter->generate($results);

        $this->assertInstanceOf(AnalysisReport::class, $report);
        $this->assertCount(2, $report->results);
    }

    /** @test */
    #[Test]
    public function it_can_format_to_console(): void
    {
        $results = $this->resultsOf(
            AnalysisResult::passed('test-analyzer', 'All checks passed'),
        );

        $report = $this->reporter->generate($results);
        $output = $this->reporter->toConsole($report);

        $this->assertIsString($output);
        $this->assertStringContainsString('ShieldCI', $output);
        $this->assertStringContainsString('Report Card', $output);
    }

    /** @test */
    #[Test]
    public function the_report_card_counts_errored_analyzers(): void
    {
        // Nothing asserted the Error row before this. The only test that mentioned 'Error'
        // was satisfied by the per-analyzer status label, and the row's own literal is
        // present with a zero count in every report, so a broken count could not fail it.
        $this->reporter->setDecorated(false);

        $results = $this->resultsOf(
            AnalysisResult::passed('a', 'fine'),
            AnalysisResult::passed('b', 'fine'),
            AnalysisResult::error('c', 'Analysis failed: parser exploded'),
        );

        $card = $this->reporter->reportCard($this->reporter->generate($results));

        // One of three gradable analyzers errored.
        $this->assertMatchesRegularExpression('/\|\s*Error\s*\|[^|]*\b1\s+\(33%\)/', $card);
        // ... and the passed row has to agree with it.
        $this->assertMatchesRegularExpression('/\|\s*Passed\s*\|[^|]*\b2\s+\(67%\)/', $card);
    }

    /** @test */
    #[Test]
    public function the_report_card_excludes_skipped_analyzers_from_the_error_percentage(): void
    {
        // Skipped analyzers leave the denominator entirely, so adding one must not move the
        // Error percentage.
        $this->reporter->setDecorated(false);

        $results = $this->resultsOf(
            AnalysisResult::passed('a', 'fine'),
            AnalysisResult::passed('b', 'fine'),
            AnalysisResult::error('c', 'Analysis failed: parser exploded'),
            AnalysisResult::skipped('d', 'Not applicable'),
        );

        $card = $this->reporter->reportCard($this->reporter->generate($results));

        $this->assertMatchesRegularExpression('/\|\s*Error\s*\|[^|]*\b1\s+\(33%\)/', $card);
        $this->assertMatchesRegularExpression('/\|\s*Not Applicable\s*\|[^|]*\b1\b/', $card);
    }

    /** @test */
    #[Test]
    public function the_streaming_and_full_console_cards_agree(): void
    {
        // The command carried a second copy of this table for the streaming path. The two
        // agreed on every number and disagreed on colour, so the same run rendered
        // differently depending on which path produced it.
        $this->reporter->setDecorated(false);

        $results = $this->resultsOf(
            AnalysisResult::passed('a', 'fine'),
            AnalysisResult::error('c', 'Analysis failed: parser exploded'),
        );

        $report = $this->reporter->generate($results);

        $this->assertStringContainsString($this->reporter->reportCard($report), $this->reporter->toConsole($report));
    }

    /** @test */
    #[Test]
    public function it_renders_a_code_preview_for_an_issue_with_a_snippet(): void
    {
        $output = $this->consoleWithSnippet();

        $this->assertStringContainsString('Code Preview:', $output);
        $this->assertStringContainsString('→', $output);

        // The target line carries the gutter, the marker and the background; the line above
        // it is token coloured instead.
        $this->assertStringContainsString("\033[0;31m  44\033[0m", $output);
        $this->assertStringContainsString("\033[0;37;41m        \$data = \$request->all();\033[0m", $output);
        $this->assertStringContainsString("\033[0;36mfunction\033[0m", $output);
    }

    /** @test */
    #[Test]
    public function it_renders_no_code_preview_for_a_snippet_with_no_lines(): void
    {
        // Issue::fromArray() rebuilds a CodeSnippet from a stored report, where the lines
        // may not have survived, so an empty block is reachable without a file behind it.
        $output = $this->consoleWithSnippet([]);

        $this->assertStringNotContainsString('Code Preview:', $output);
    }

    /** @test */
    #[Test]
    public function it_renders_no_code_preview_when_snippets_are_disabled(): void
    {
        config(['shieldci.report.show_code_snippets' => false]);

        $this->assertStringNotContainsString('Code Preview:', $this->consoleWithSnippet());
    }

    /** @test */
    #[Test]
    public function it_renders_a_plain_code_preview_in_plain_mode(): void
    {
        config(['shieldci.report.snippet_plain_mode' => true]);

        // Decoration is on, so the rest of the report is still coloured. Only the block is
        // plain, which is the whole point of the key: the lines survive a copy into an
        // issue tracker even when the terminal can render colour.
        $output = $this->consoleWithSnippet();

        $this->assertStringContainsString("\033[", $output);
        $this->assertStringContainsString('  Code Preview:'.PHP_EOL, $output);
        $this->assertStringContainsString('    44 → '.'        $data = $request->all();', $output);
        $this->assertStringContainsString('    43   '.'        public function update()', $output);
    }

    /** @test */
    #[Test]
    public function it_leaves_the_code_uncoloured_when_syntax_highlighting_is_off(): void
    {
        config(['shieldci.report.snippet_syntax_highlighting' => false]);

        $output = $this->consoleWithSnippet();

        $this->assertStringContainsString('Code Preview:', $output);

        // The gutter still marks the target line; only per token colour goes away.
        $this->assertStringContainsString("\033[0;90m  43\033[0m", $output);
        $this->assertStringNotContainsString("\033[0;36mpublic\033[0m", $output);
        $this->assertStringNotContainsString("\033[0;32m\$request\033[0m", $output);
    }

    /** @test */
    #[Test]
    public function it_writes_no_escape_sequences_in_a_code_preview_when_decoration_is_off(): void
    {
        $this->reporter->setDecorated(false);

        // Both keys are at their defaults, so highlighting is nominally on. isDecorated()
        // is the outer gate and neither key can talk past it.
        $output = $this->consoleWithSnippet();

        $this->assertStringContainsString('Code Preview:', $output);
        $this->assertStringNotContainsString("\033[", $output);
    }

    /** @test */
    #[Test]
    public function it_colours_a_keyword_inside_a_string_as_part_of_the_string(): void
    {
        $output = $this->consoleWithSnippet([
            43 => '        $label = "the public class";',
            44 => '        $data = $request->all();',
        ]);

        // The tokeniser sees one string, so the regex era's habit of recolouring keywords
        // inside an already yellow literal cannot come back.
        $this->assertStringContainsString("\033[0;33m\"the public class\"\033[0m", $output);
        $this->assertStringNotContainsString("\033[0;36mpublic\033[0m", $output);
    }

    /** @test */
    #[Test]
    public function it_does_not_write_an_escape_sequence_inside_another(): void
    {
        // The regex highlighter ran a number pass last, which matched the 0 inside every
        // "\033[0;32m" it had already written and spliced a second sequence into it.
        $output = $this->consoleWithSnippet([
            43 => '        $count = 42;',
            44 => '        $data = $request->all();',
        ]);

        $this->assertStringContainsString("\033[0;35m42\033[0m", $output);
        $this->assertStringNotContainsString("\033[\033[", $output);
    }

    /** @test */
    #[Test]
    public function it_colours_a_string_that_spans_several_lines(): void
    {
        // Tokenising line by line would end the literal at the newline and colour the rest
        // of the block as code.
        $output = $this->consoleWithSnippet([
            43 => '        $sql = "select *',
            44 => '            from users";',
            45 => '        $data = $request->all();',
        ], 45);

        $this->assertStringContainsString("\033[0;33m\"select *\033[0m", $output);
        $this->assertStringContainsString("\033[0;33m            from users\"\033[0m", $output);
    }

    /** @test */
    #[Test]
    public function it_renders_one_code_preview_for_issues_sharing_a_location(): void
    {
        $location = new Location('app/Http/Controllers/UserController.php', 44);
        $snippet = new CodeSnippet('app/Http/Controllers/UserController.php', 44, [
            43 => '        // one',
            44 => '        $data = $request->all();',
        ]);

        $results = $this->resultsOf(
            AnalysisResult::failed('test-analyzer', 'Two findings on one line', [
                new Issue('First', $location, Severity::High, 'Fix it', [], $snippet),
                new Issue('Second', $location, Severity::High, 'Fix it too', [], $snippet),
            ]),
        );

        $output = $this->reporter->toConsole($this->reporter->generate($results));

        $this->assertSame(1, substr_count($output, 'Code Preview:'));
    }

    /** @test */
    #[Test]
    public function it_renders_a_code_preview_in_streamed_output(): void
    {
        $result = AnalysisResult::failed('test-analyzer', 'Mass assignment', [
            new Issue(
                'Unguarded update',
                new Location('app/Http/Controllers/UserController.php', 44),
                Severity::High,
                'Whitelist the columns',
                [],
                new CodeSnippet('app/Http/Controllers/UserController.php', 44, [
                    43 => '        $user = auth()->user();',
                    44 => '        $data = $request->all();',
                ]),
            ),
        ]);

        $output = $this->reporter->streamResult($result, 1, 1, 'Security');

        $this->assertStringContainsString('Code Preview:', $output);
        $this->assertStringContainsString('44', $output);
    }

    /**
     * A console report for one failed issue carrying a snippet.
     *
     * @param  array<int, string>|null  $lines
     */
    private function consoleWithSnippet(?array $lines = null, int $targetLine = 44): string
    {
        $lines ??= [
            43 => '        public function update()',
            44 => '        $data = $request->all();',
        ];

        $results = $this->resultsOf(
            AnalysisResult::failed('test-analyzer', 'Mass assignment', [
                new Issue(
                    'Unguarded update',
                    new Location('app/Http/Controllers/UserController.php', $targetLine),
                    Severity::High,
                    'Whitelist the columns',
                    [],
                    new CodeSnippet('app/Http/Controllers/UserController.php', $targetLine, $lines),
                ),
            ]),
        );

        return $this->reporter->toConsole($this->reporter->generate($results));
    }

    /** @test */
    #[Test]
    public function it_writes_no_escape_sequences_when_decoration_is_off(): void
    {
        $this->reporter->setDecorated(false);

        $results = $this->resultsOf(
            AnalysisResult::failed('test-analyzer', 'Something is wrong', [
                new Issue(
                    message: 'A finding',
                    location: new Location('app/Thing.php', 10),
                    severity: Severity::High,
                    recommendation: 'Fix it',
                ),
            ]),
            AnalysisResult::skipped('skipped-analyzer', 'Not applicable'),
            AnalysisResult::error('broken-analyzer', 'Analysis failed: parser exploded'),
        );

        $report = $this->reporter->generate($results);
        $output = $this->reporter->toConsole($report);

        // The banner, the status labels, the report card and the issue lines were all
        // written unconditionally, so a redirected run wrote raw escapes into the file.
        $this->assertStringNotContainsString("\033[", $output);

        // The content still has to be there; only the escapes go away.
        $this->assertStringContainsString('ShieldCI', $output);
        $this->assertStringContainsString('Report Card', $output);
        $this->assertStringContainsString('parser exploded', $output);
    }

    /** @test */
    #[Test]
    public function it_still_writes_escape_sequences_by_default(): void
    {
        $results = $this->resultsOf(
            AnalysisResult::passed('test-analyzer', 'All checks passed'),
        );

        $output = $this->reporter->toConsole($this->reporter->generate($results));

        $this->assertStringContainsString("\033[", $output);
    }

    /** @test */
    #[Test]
    public function it_can_format_to_json(): void
    {
        $results = $this->resultsOf(
            AnalysisResult::passed('test-analyzer', 'All checks passed'),
        );

        $report = $this->reporter->generate($results);
        $json = $this->reporter->toJson($report);

        $this->assertJson($json);

        $decoded = json_decode($json, true);
        $this->assertIsArray($decoded);
        $this->assertArrayHasKey('project_id', $decoded);
        $this->assertArrayHasKey('summary', $decoded);
        $this->assertIsArray($decoded['summary']);
        $this->assertArrayHasKey('score', $decoded['summary']);
        $this->assertArrayHasKey('results', $decoded);
    }

    /** @test */
    #[Test]
    public function it_can_format_to_api(): void
    {
        $results = $this->resultsOf(
            AnalysisResult::passed('test-analyzer', 'All checks passed'),
        );

        $report = $this->reporter->generate($results);
        $apiPayload = $this->reporter->toApi($report);

        $this->assertIsArray($apiPayload);
        $this->assertArrayHasKey('project_id', $apiPayload);
        $this->assertArrayHasKey('summary', $apiPayload);
        $this->assertArrayHasKey('results', $apiPayload);
        $this->assertArrayHasKey('laravel_version', $apiPayload);
        $this->assertArrayHasKey('package_version', $apiPayload);
        $this->assertEquals('test-project-id', $apiPayload['project_id']);
    }

    /** @test */
    #[Test]
    public function console_output_includes_failed_analyzers(): void
    {
        $results = $this->resultsOf(
            AnalysisResult::failed('test-analyzer', 'Found issues', [
                new Issue(
                    message: 'Security vulnerability detected',
                    location: new Location('/app/Controller.php', 42),
                    severity: Severity::Critical,
                    recommendation: 'Sanitize user input',
                ),
            ]),
        );

        $report = $this->reporter->generate($results);
        $output = $this->reporter->toConsole($report);

        $this->assertStringContainsString('Failed', $output);
        $this->assertStringContainsString('Found issues', $output);
        $this->assertStringContainsString('/app/Controller.php:42', $output);
    }

    /** @test */
    #[Test]
    public function console_output_includes_warnings(): void
    {
        $results = $this->resultsOf(
            AnalysisResult::warning('test-analyzer', 'Warning issued', [
                new Issue(
                    message: 'Potential performance issue',
                    location: new Location('/app/Service.php', 100),
                    severity: Severity::Medium,
                    recommendation: 'Consider caching',
                ),
            ]),
        );

        $report = $this->reporter->generate($results);
        $output = $this->reporter->toConsole($report);

        $this->assertStringContainsString('Warning', $output);
        $this->assertStringContainsString('test-analyzer', $output);
        $this->assertStringContainsString('Warning issued', $output);
    }

    /** @test */
    #[Test]
    public function it_generates_stream_header(): void
    {
        $header = $this->reporter->streamHeader();

        $this->assertIsString($header);
        $this->assertStringContainsString('ShieldCI', $header);
        $this->assertStringContainsString('Please wait', $header);
    }

    /** @test */
    #[Test]
    public function it_generates_stream_category_header(): void
    {
        $header = $this->reporter->streamCategoryHeader('Security');

        $this->assertIsString($header);
        $this->assertStringContainsString('Security', $header);
        $this->assertStringContainsString('Running', $header);
    }

    /** @test */
    #[Test]
    public function it_streams_passed_result(): void
    {
        $result = AnalysisResult::passed('test-analyzer', 'All checks passed');

        $output = $this->reporter->streamResult($result, 1, 5, 'Security');

        $this->assertIsString($output);
        $this->assertStringContainsString('1/5', $output);
        $this->assertStringContainsString('Passed', $output);
    }

    /** @test */
    #[Test]
    public function it_streams_failed_result_with_issues(): void
    {
        $result = new AnalysisResult(
            analyzerId: 'test-analyzer',
            status: Status::Failed,
            message: 'Found 2 issues',
            issues: [
                new Issue(
                    message: 'SQL Injection risk',
                    location: new Location('/app/UserController.php', 42),
                    severity: Severity::Critical,
                    recommendation: 'Use prepared statements',
                ),
                new Issue(
                    message: 'Unvalidated input',
                    location: new Location('/app/UserController.php', 55),
                    severity: Severity::High,
                    recommendation: 'Add validation',
                ),
            ],
            executionTime: 0.5,
            metadata: [
                'name' => 'Test Analyzer',
                'docsUrl' => 'https://docs.shieldci.com/test',
            ],
        );

        $output = $this->reporter->streamResult($result, 2, 5, 'Security');

        $this->assertStringContainsString('Failed', $output);
        $this->assertStringContainsString('Found 2 issues', $output);
        $this->assertStringContainsString('/app/UserController.php', $output);
        $this->assertStringContainsString('Documentation URL', $output);
    }

    /** @test */
    #[Test]
    public function it_streams_skipped_result(): void
    {
        $result = AnalysisResult::skipped('test-analyzer', 'Not applicable for this project');

        $output = $this->reporter->streamResult($result, 3, 5, 'Security');

        $this->assertStringContainsString('Not Applicable', $output);
        $this->assertStringContainsString('Not applicable for this project', $output);
    }

    /** @test */
    #[Test]
    public function it_streams_result_with_time_to_fix(): void
    {
        $result = new AnalysisResult(
            analyzerId: 'test-analyzer',
            status: Status::Failed,
            message: 'Found issues',
            issues: [
                new Issue(
                    message: 'Issue',
                    location: new Location('/app/Test.php', 1),
                    severity: Severity::Medium,
                    recommendation: 'Fix it',
                ),
            ],
            executionTime: 0.1,
            metadata: [
                'name' => 'Test Analyzer',
                'timeToFix' => 5,
            ],
        );

        $output = $this->reporter->streamResult($result, 1, 1, 'Performance');

        $this->assertStringContainsString('5 mins', $output);
    }

    /** @test */
    #[Test]
    public function it_streams_result_with_one_minute_to_fix(): void
    {
        $result = new AnalysisResult(
            analyzerId: 'test-analyzer',
            status: Status::Warning,
            message: 'Warning issued',
            issues: [
                new Issue(
                    message: 'Issue',
                    location: new Location('/app/Test.php', 1),
                    severity: Severity::Low,
                    recommendation: 'Fix it',
                ),
            ],
            executionTime: 0.1,
            metadata: [
                'name' => 'Test Analyzer',
                'timeToFix' => 1,
            ],
        );

        $output = $this->reporter->streamResult($result, 1, 1, 'Performance');

        $this->assertStringContainsString('1 min', $output);
    }

    /** @test */
    #[Test]
    public function it_limits_displayed_issues_per_check(): void
    {
        config(['shieldci.report.max_issues_per_check' => 2]);

        $issues = [];
        for ($i = 0; $i < 10; $i++) {
            $issues[] = new Issue(
                message: "Issue {$i}",
                location: new Location("/app/File{$i}.php", $i + 1),
                severity: Severity::Medium,
                recommendation: 'Fix it',
            );
        }

        $result = new AnalysisResult(
            analyzerId: 'test-analyzer',
            status: Status::Failed,
            message: 'Found 10 issues',
            issues: $issues,
            executionTime: 0.1,
            metadata: ['name' => 'Test Analyzer'],
        );

        $output = $this->reporter->streamResult($result, 1, 1, 'Security');

        $this->assertStringContainsString('more issue(s)', $output);
    }

    /** @test */
    #[Test]
    public function console_output_includes_report_card_table(): void
    {
        $results = $this->resultsOf(
            new AnalysisResult(
                analyzerId: 'sec-1',
                status: Status::Passed,
                message: 'Passed',
                issues: [],
                executionTime: 0.1,
                metadata: ['category' => Category::Security, 'name' => 'Security 1'],
            ),
            new AnalysisResult(
                analyzerId: 'perf-1',
                status: Status::Failed,
                message: 'Failed',
                issues: [
                    new Issue(
                        message: 'Slow query',
                        location: new Location('/app/Query.php', 10),
                        severity: Severity::High,
                        recommendation: 'Optimize query',
                    ),
                ],
                executionTime: 0.2,
                metadata: ['category' => Category::Performance, 'name' => 'Perf 1'],
            ),
        );

        $report = $this->reporter->generate($results);
        $output = $this->reporter->toConsole($report);

        // Report card table should have status rows
        $this->assertStringContainsString('Passed', $output);
        $this->assertStringContainsString('Failed', $output);
        $this->assertStringContainsString('Total', $output);
    }

    /** @test */
    #[Test]
    public function it_shows_recommendations_when_enabled(): void
    {
        config(['shieldci.report.show_recommendations' => true]);

        $result = new AnalysisResult(
            analyzerId: 'test-analyzer',
            status: Status::Failed,
            message: 'Found issues',
            issues: [
                new Issue(
                    message: 'XSS detected',
                    location: new Location('/app/View.php', 10),
                    severity: Severity::Critical,
                    recommendation: 'Escape all user output',
                ),
            ],
            executionTime: 0.1,
            metadata: ['name' => 'XSS Analyzer'],
        );

        $output = $this->reporter->streamResult($result, 1, 1, 'Security');

        $this->assertStringContainsString('Escape all user output', $output);
    }

    /** @test */
    #[Test]
    public function it_hides_recommendations_when_disabled(): void
    {
        config(['shieldci.report.show_recommendations' => false]);

        $result = new AnalysisResult(
            analyzerId: 'test-analyzer',
            status: Status::Failed,
            message: 'Found issues',
            issues: [
                new Issue(
                    message: 'Issue found',
                    location: new Location('/app/Test.php', 10),
                    severity: Severity::High,
                    recommendation: 'This should not appear',
                ),
            ],
            executionTime: 0.1,
            metadata: ['name' => 'Test Analyzer'],
        );

        $output = $this->reporter->streamResult($result, 1, 1, 'Security');

        $this->assertStringNotContainsString('This should not appear', $output);
    }

    /** @test */
    #[Test]
    public function console_output_handles_issues_without_location(): void
    {
        $result = new AnalysisResult(
            analyzerId: 'test-analyzer',
            status: Status::Failed,
            message: 'Found issues',
            issues: [
                new Issue(
                    message: 'Application-wide security issue',
                    location: null,
                    severity: Severity::High,
                    recommendation: 'Fix the application config',
                ),
            ],
            executionTime: 0.1,
            metadata: ['name' => 'Test Analyzer'],
        );

        $output = $this->reporter->streamResult($result, 1, 1, 'Security');

        $this->assertStringContainsString('Application-wide security issue', $output);
    }

    /** @test */
    #[Test]
    public function console_output_handles_skipped_analyzers_in_report(): void
    {
        $results = $this->resultsOf(
            AnalysisResult::passed('pass-1', 'OK'),
            AnalysisResult::skipped('skip-1', 'Skipped'),
        );

        $report = $this->reporter->generate($results);
        $output = $this->reporter->toConsole($report);

        $this->assertStringContainsString('Not Applicable', $output);
    }

    /** @test */
    #[Test]
    public function console_output_shows_time_to_fix_in_report(): void
    {
        $results = $this->resultsOf(
            new AnalysisResult(
                analyzerId: 'test-analyzer',
                status: Status::Failed,
                message: 'Found issues',
                issues: [
                    new Issue(
                        message: 'Issue',
                        location: new Location('/app/Test.php', 1),
                        severity: Severity::Medium,
                        recommendation: 'Fix it',
                    ),
                ],
                executionTime: 0.1,
                metadata: [
                    'name' => 'Test Analyzer',
                    'category' => Category::Security,
                    'timeToFix' => 5,
                ],
            ),
        );

        $report = $this->reporter->generate($results);
        $output = $this->reporter->toConsole($report);

        $this->assertStringContainsString('5 mins', $output);
    }

    /** @test */
    #[Test]
    public function console_output_shows_docs_url_in_report(): void
    {
        $results = $this->resultsOf(
            new AnalysisResult(
                analyzerId: 'test-analyzer',
                status: Status::Failed,
                message: 'Found issues',
                issues: [
                    new Issue(
                        message: 'Issue',
                        location: new Location('/app/Test.php', 1),
                        severity: Severity::Medium,
                        recommendation: 'Fix it',
                    ),
                ],
                executionTime: 0.1,
                metadata: [
                    'name' => 'Test Analyzer',
                    'category' => Category::Security,
                    'docsUrl' => 'https://docs.shieldci.com/test-analyzer',
                ],
            ),
        );

        $report = $this->reporter->generate($results);
        $output = $this->reporter->toConsole($report);

        $this->assertStringContainsString('Documentation URL', $output);
        $this->assertStringContainsString('https://docs.shieldci.com/test-analyzer', $output);
    }

    /** @test */
    #[Test]
    public function stream_result_shows_message_for_single_issue_without_line_number(): void
    {
        // File-only locations (e.g. package-lock.json) are not self-descriptive —
        // the message must be shown so the user knows which package is affected
        $result = new AnalysisResult(
            analyzerId: 'test-analyzer',
            status: Status::Failed,
            message: 'Found 1 frontend dependency security issue',
            issues: [
                new Issue(
                    message: 'Frontend package "ip-address" has a known vulnerability: ip-address has XSS in Address6 HTML-emitting methods',
                    location: new Location('package-lock.json'),
                    severity: Severity::Medium,
                    recommendation: 'Update package "ip-address" to a patched version',
                ),
            ],
            executionTime: 0.1,
            metadata: ['name' => 'Frontend Vulnerable Dependencies Analyzer'],
        );

        $output = $this->reporter->streamResult($result, 1, 1, 'Security');

        $this->assertStringContainsString('ip-address has XSS in Address6 HTML-emitting methods', $output);
        $this->assertStringContainsString('Update package "ip-address" to a patched version', $output);
    }

    /** @test */
    #[Test]
    public function stream_result_does_not_show_message_for_single_issue_with_line_number(): void
    {
        // File:line locations are already specific — no need to repeat the message for a single issue
        $result = new AnalysisResult(
            analyzerId: 'test-analyzer',
            status: Status::Failed,
            message: 'Found 1 silent failure',
            issues: [
                new Issue(
                    message: 'Catching Exception is overly broad',
                    location: new Location('app/Http/Controllers/UserController.php', 42),
                    severity: Severity::Medium,
                    recommendation: 'Catch specific exception types',
                ),
            ],
            executionTime: 0.1,
            metadata: ['name' => 'Silent Failure Analyzer'],
        );

        $output = $this->reporter->streamResult($result, 1, 1, 'Security');

        $this->assertStringContainsString('app/Http/Controllers/UserController.php', $output);
        $this->assertStringNotContainsString('→ Catching Exception is overly broad', $output);
    }

    /** @test */
    #[Test]
    public function stream_result_groups_issues_at_same_location(): void
    {
        $result = new AnalysisResult(
            analyzerId: 'test-analyzer',
            status: Status::Failed,
            message: 'Found 2 issues',
            issues: [
                new Issue(
                    message: 'First issue at same location',
                    location: new Location('/app/Controller.php', 42),
                    severity: Severity::High,
                    recommendation: 'Fix first',
                ),
                new Issue(
                    message: 'Second issue at same location',
                    location: new Location('/app/Controller.php', 42),
                    severity: Severity::High,
                    recommendation: 'Fix second',
                ),
            ],
            executionTime: 0.1,
            metadata: ['name' => 'Test Analyzer'],
        );

        $output = $this->reporter->streamResult($result, 1, 1, 'Security');

        // Grouped issues at same location show individual messages indented with →
        $this->assertStringContainsString('First issue at same location', $output);
        $this->assertStringContainsString('Second issue at same location', $output);
    }

    /** @test */
    #[Test]
    public function it_normalizes_string_integer_config_values(): void
    {
        config(['shieldci.report.max_issues_per_check' => '3']);

        $result = new AnalysisResult(
            analyzerId: 'test-analyzer',
            status: Status::Failed,
            message: 'Found 5 issues',
            issues: array_map(fn ($i) => new Issue(
                message: "Issue {$i}",
                location: new Location("/app/File{$i}.php", $i),
                severity: Severity::Medium,
                recommendation: 'Fix it',
            ), range(1, 5)),
            executionTime: 0.1,
            metadata: ['name' => 'Test Analyzer'],
        );

        $output = $this->reporter->streamResult($result, 1, 1, 'Security');

        $this->assertStringContainsString('more issue(s)', $output);
    }

    /** @test */
    #[Test]
    public function it_handles_non_numeric_string_config_value(): void
    {
        config(['shieldci.report.max_issues_per_check' => 'invalid']);

        $result = new AnalysisResult(
            analyzerId: 'test-analyzer',
            status: Status::Failed,
            message: 'Found 3 issues',
            issues: array_map(fn ($i) => new Issue(
                message: "Issue {$i}",
                location: new Location("/app/File{$i}.php", $i),
                severity: Severity::Medium,
                recommendation: 'Fix it',
            ), range(1, 3)),
            executionTime: 0.1,
            metadata: ['name' => 'Test Analyzer'],
        );

        // Non-numeric string defaults to configured default; should not crash
        $output = $this->reporter->streamResult($result, 1, 1, 'Security');
        $this->assertIsString($output);
    }

    /** @test */
    #[Test]
    public function console_output_only_shows_categories_with_non_skipped_analyzers(): void
    {
        $results = $this->resultsOf(
            new AnalysisResult(
                analyzerId: 'pass-1',
                status: Status::Passed,
                message: 'OK',
                issues: [],
                executionTime: 0.1,
                metadata: ['category' => Category::Security, 'name' => 'Sec Test'],
            ),
            AnalysisResult::skipped('skip-1', 'Skipped', 0.0, [
                'category' => Category::Performance,
                'name' => 'Perf Test',
            ]),
        );

        $report = $this->reporter->generate($results);
        $output = $this->reporter->toConsole($report);

        // Security should be shown
        $this->assertStringContainsString('Security', $output);
    }

    /** @test */
    #[Test]
    public function console_output_handles_null_location_issues_in_to_console(): void
    {
        // Exercises line 128 (null location in toConsole issue display)
        $results = $this->resultsOf(
            new AnalysisResult(
                analyzerId: 'test-analyzer',
                status: Status::Failed,
                message: 'Found issues',
                issues: [
                    new Issue(
                        message: 'Application-wide config problem',
                        location: null,
                        severity: Severity::High,
                        recommendation: 'Fix config',
                    ),
                ],
                executionTime: 0.1,
                metadata: [
                    'name' => 'Config Analyzer',
                    'category' => Category::Security,
                ],
            ),
        );

        $report = $this->reporter->generate($results);
        $output = $this->reporter->toConsole($report);

        $this->assertStringContainsString('Application-wide config problem', $output);
    }

    /** @test */
    #[Test]
    public function console_output_truncates_many_issues_in_to_console(): void
    {
        // Exercises lines 140-141 (truncated issues in toConsole)
        config(['shieldci.report.max_issues_per_check' => 1]);

        $results = $this->resultsOf(
            new AnalysisResult(
                analyzerId: 'test-analyzer',
                status: Status::Failed,
                message: 'Found 3 issues',
                issues: [
                    new Issue(message: 'Issue 1', location: new Location('/a.php', 1), severity: Severity::Medium, recommendation: 'Fix'),
                    new Issue(message: 'Issue 2', location: new Location('/b.php', 2), severity: Severity::Medium, recommendation: 'Fix'),
                    new Issue(message: 'Issue 3', location: new Location('/c.php', 3), severity: Severity::Medium, recommendation: 'Fix'),
                ],
                executionTime: 0.1,
                metadata: [
                    'name' => 'Test Analyzer',
                    'category' => Category::Security,
                ],
            ),
        );

        $report = $this->reporter->generate($results);
        $output = $this->reporter->toConsole($report);

        $this->assertStringContainsString('more issue(s)', $output);
    }

    /** @test */
    #[Test]
    public function console_output_shows_recommendations_in_to_console(): void
    {
        // Exercises line 216 (italic recommendation in toConsole)
        config(['shieldci.report.show_recommendations' => true]);

        $results = $this->resultsOf(
            new AnalysisResult(
                analyzerId: 'test-analyzer',
                status: Status::Failed,
                message: 'Found issues',
                issues: [
                    new Issue(
                        message: 'SQL issue',
                        location: new Location('/app/Model.php', 10),
                        severity: Severity::High,
                        recommendation: 'Use parameterized queries',
                    ),
                ],
                executionTime: 0.1,
                metadata: [
                    'name' => 'SQL Analyzer',
                    'category' => Category::Security,
                ],
            ),
        );

        $report = $this->reporter->generate($results);
        $output = $this->reporter->toConsole($report);

        $this->assertStringContainsString('Use parameterized queries', $output);
    }

    /** @test */
    #[Test]
    public function console_output_shows_docs_url_in_to_console(): void
    {
        // Exercises line 239 (documentation URL in toConsole)
        $results = $this->resultsOf(
            new AnalysisResult(
                analyzerId: 'test-analyzer',
                status: Status::Failed,
                message: 'Issue found',
                issues: [
                    new Issue(
                        message: 'Problem',
                        location: new Location('/app/Test.php', 1),
                        severity: Severity::Medium,
                        recommendation: 'Fix it',
                    ),
                ],
                executionTime: 0.1,
                metadata: [
                    'name' => 'Test Analyzer',
                    'category' => Category::Security,
                    'docsUrl' => 'https://docs.shieldci.com/test',
                ],
            ),
        );

        $report = $this->reporter->generate($results);
        $output = $this->reporter->toConsole($report);

        $this->assertStringContainsString('Documentation URL', $output);
    }

    /** @test */
    #[Test]
    public function console_report_card_falls_back_when_all_skipped(): void
    {
        // Exercises line 377 (all categories only have skipped analyzers)
        $results = $this->resultsOf(
            AnalysisResult::skipped('skip-1', 'Not applicable', 0.0, [
                'category' => Category::Security,
                'name' => 'Skipped Analyzer',
            ]),
        );

        $report = $this->reporter->generate($results);
        $output = $this->reporter->toConsole($report);

        // Should still render report card (fallback to showing all categories)
        $this->assertStringContainsString('Report Card', $output);
    }

    /** @test */
    #[Test]
    public function json_output_contains_all_required_fields(): void
    {
        $results = $this->resultsOf(
            new AnalysisResult(
                analyzerId: 'test-analyzer',
                status: Status::Failed,
                message: 'Found 1 issue',
                issues: [
                    new Issue(
                        message: 'Test issue',
                        location: new Location('/app/Test.php', 10),
                        severity: Severity::High,
                        recommendation: 'Fix it',
                    ),
                ],
                executionTime: 0.5,
                metadata: ['name' => 'Test Analyzer', 'category' => Category::Security],
            ),
        );

        $report = $this->reporter->generate($results);
        $json = $this->reporter->toJson($report);
        $decoded = json_decode($json, true);
        $this->assertIsArray($decoded);

        $this->assertArrayHasKey('summary', $decoded);
        $this->assertIsArray($decoded['summary']);
        $this->assertArrayHasKey('total', $decoded['summary']);
        $this->assertArrayHasKey('passed', $decoded['summary']);
        $this->assertArrayHasKey('failed', $decoded['summary']);
        $this->assertArrayHasKey('results', $decoded);
        $this->assertArrayHasKey('analyzed_at', $decoded);
    }

    /** @test */
    #[Test]
    public function console_output_shows_error_status_label(): void
    {
        $results = $this->resultsOf(
            new AnalysisResult(
                analyzerId: 'test-error-analyzer',
                status: Status::Error,
                message: 'Analyzer encountered an error',
                issues: [],
                executionTime: 0.1,
                metadata: [
                    'name' => 'Test Error Analyzer',
                    'category' => Category::Security,
                ],
            ),
        );

        $report = $this->reporter->generate($results);
        $output = $this->reporter->toConsole($report);

        $this->assertStringContainsString('Error', $output);
    }

    /** @test */
    #[Test]
    public function console_output_shows_the_reason_an_analyzer_errored(): void
    {
        $results = $this->resultsOf(
            new AnalysisResult(
                analyzerId: 'phpstan',
                status: Status::Error,
                message: 'PHPStan reported 1 analysis error(s): Ignored error pattern #Never matched# was not matched.',
                issues: [],
                executionTime: 0.1,
                metadata: [
                    'name' => 'PHPStan Static Analyzer',
                    'category' => Category::Reliability,
                ],
            ),
        );

        $report = $this->reporter->generate($results);
        $output = $this->reporter->toConsole($report);

        // An errored analyzer carries no issues, so the message is the only place the
        // reason can appear. Printing the status label alone leaves the user with nothing.
        $this->assertStringContainsString('PHPStan reported 1 analysis error(s)', $output);
        $this->assertStringContainsString('#Never matched#', $output);
    }

    /** @test */
    #[Test]
    public function it_streams_error_result_with_its_message(): void
    {
        $result = AnalysisResult::error(
            'phpstan',
            'PHPStan produced no analysable output (exit code 1): Allowed memory size exhausted',
        );

        $output = $this->reporter->streamResult($result, 1, 1, 'Reliability');

        $this->assertStringContainsString('Error', $output);
        $this->assertStringContainsString('PHPStan produced no analysable output', $output);
        $this->assertStringContainsString('Allowed memory size exhausted', $output);
    }

    /** @test */
    #[Test]
    public function it_does_not_print_the_message_for_a_passed_result(): void
    {
        // Guards the shortcut of widening the failed/warning branch to cover error:
        // passed results must stay a single status line.
        $result = AnalysisResult::passed('test-analyzer', 'Nothing to report here');

        $output = $this->reporter->streamResult($result, 1, 1, 'Security');

        $this->assertStringContainsString('Passed', $output);
        $this->assertStringNotContainsString('Nothing to report here', $output);
    }

    /** @test */
    #[Test]
    public function color_returns_text_for_unknown_color(): void
    {
        $reflection = new \ReflectionMethod($this->reporter, 'color');
        $reflection->setAccessible(true);

        $result = $reflection->invoke($this->reporter, 'hello', 'unknown_color');

        $this->assertEquals('hello', $result);
    }

    /** @test */
    #[Test]
    public function visible_width_handles_null_preg_result(): void
    {
        $reflection = new \ReflectionMethod($this->reporter, 'visibleWidth');
        $reflection->setAccessible(true);

        // Test with plain text (no ANSI codes)
        $result = $reflection->invoke($this->reporter, 'Hello World');
        $this->assertEquals(11, $result);

        // Test with ANSI color codes
        $result = $reflection->invoke($this->reporter, "\033[0;32mHello\033[0m");
        $this->assertEquals(5, $result);
    }

    /** @test */
    #[Test]
    public function pad_visible_pads_left_and_center(): void
    {
        $reflection = new \ReflectionMethod($this->reporter, 'padVisible');
        $reflection->setAccessible(true);

        // PAD_LEFT
        $result = $reflection->invoke($this->reporter, 'Hi', 10, ' ', STR_PAD_LEFT);
        $this->assertIsString($result);
        $this->assertEquals('        Hi', $result);
        $this->assertEquals(10, strlen($result));

        // PAD_BOTH
        $result = $reflection->invoke($this->reporter, 'Hi', 10, ' ', STR_PAD_BOTH);
        $this->assertIsString($result);
        $this->assertEquals(10, strlen($result));
        $this->assertStringContainsString('Hi', $result);
    }

    /** @test */
    #[Test]
    public function get_package_version_returns_dev_when_file_missing(): void
    {
        $reflection = new \ReflectionMethod($this->reporter, 'getPackageVersion');
        $reflection->setAccessible(true);

        // The method looks at __DIR__.'/../../composer.json' which exists
        // So we just confirm it returns a string
        $version = $reflection->invoke($this->reporter);
        $this->assertIsString($version);
    }

    /** @test */
    #[Test]
    public function console_output_shows_unknown_category_for_non_string_category(): void
    {
        $results = $this->resultsOf(
            new AnalysisResult(
                analyzerId: 'test-analyzer',
                status: Status::Passed,
                message: 'All checks passed',
                issues: [],
                executionTime: 0.1,
                metadata: ['name' => 'Test Analyzer', 'category' => 42],
            ),
        );

        $report = $this->reporter->generate($results);
        $output = $this->reporter->toConsole($report);

        $this->assertStringContainsString('Unknown', $output);
    }

    /** @test */
    #[Test]
    public function it_generates_analyzed_at_in_utc(): void
    {
        $results = $this->resultsOf(
            AnalysisResult::passed('analyzer-1', 'Passed'),
        );

        $report = $this->reporter->generate($results);

        $this->assertEquals('UTC', $report->analyzedAt->getTimezone()->getName());
        $this->assertStringContainsString('+00:00', $report->analyzedAt->format('c'));
    }

    /** @test */
    #[Test]
    public function it_populates_auto_collected_metadata(): void
    {
        $results = $this->resultsOf(
            AnalysisResult::passed('analyzer-1', 'Passed'),
        );

        $report = $this->reporter->generate($results);

        $this->assertArrayHasKey('php_version', $report->metadata);
        $this->assertArrayHasKey('environment', $report->metadata);
        $this->assertArrayHasKey('app_name', $report->metadata);
        $this->assertArrayHasKey('app_url', $report->metadata);
        $this->assertArrayHasKey('os', $report->metadata);

        $this->assertEquals(PHP_VERSION, $report->metadata['php_version']);
        $this->assertEquals(PHP_OS_FAMILY, $report->metadata['os']);
    }

    /** @test */
    #[Test]
    public function it_includes_git_context_in_metadata_when_provided(): void
    {
        $results = $this->resultsOf(
            AnalysisResult::passed('analyzer-1', 'Passed'),
        );

        $report = $this->reporter->generate($results, TriggerSource::Manual, [
            'branch' => 'feature/test',
            'commit' => 'abc1234',
        ]);

        $this->assertEquals('feature/test', $report->metadata['git_branch']);
        $this->assertEquals('abc1234', $report->metadata['git_commit']);
    }

    /** @test */
    #[Test]
    public function it_excludes_git_context_from_metadata_when_empty(): void
    {
        $results = $this->resultsOf(
            AnalysisResult::passed('analyzer-1', 'Passed'),
        );

        $report = $this->reporter->generate($results, TriggerSource::Manual, []);

        $this->assertArrayNotHasKey('git_branch', $report->metadata);
        $this->assertArrayNotHasKey('git_commit', $report->metadata);
    }

    /** @test */
    #[Test]
    public function it_excludes_git_context_when_values_are_empty_strings(): void
    {
        $results = $this->resultsOf(
            AnalysisResult::passed('analyzer-1', 'Passed'),
        );

        $report = $this->reporter->generate($results, TriggerSource::Manual, [
            'branch' => '',
            'commit' => '',
        ]);

        $this->assertArrayNotHasKey('git_branch', $report->metadata);
        $this->assertArrayNotHasKey('git_commit', $report->metadata);
    }

    /** @test */
    #[Test]
    public function metadata_appears_in_json_output(): void
    {
        $results = $this->resultsOf(
            AnalysisResult::passed('analyzer-1', 'Passed'),
        );

        $report = $this->reporter->generate($results, TriggerSource::Manual, [
            'branch' => 'main',
        ]);

        $json = $this->reporter->toJson($report);
        $decoded = json_decode($json, true);
        $this->assertIsArray($decoded);

        $this->assertArrayHasKey('metadata', $decoded);
        $this->assertIsArray($decoded['metadata']);
        $this->assertEquals(PHP_VERSION, $decoded['metadata']['php_version']);
        $this->assertEquals('main', $decoded['metadata']['git_branch']);
    }

    /** @test */
    #[Test]
    public function metadata_appears_in_api_payload(): void
    {
        $results = $this->resultsOf(
            AnalysisResult::passed('analyzer-1', 'Passed'),
        );

        $report = $this->reporter->generate($results, TriggerSource::CiCd, [
            'branch' => 'develop',
            'commit' => 'def5678',
        ]);

        $payload = $this->reporter->toApi($report);

        $this->assertArrayHasKey('metadata', $payload);
        $this->assertEquals(PHP_VERSION, $payload['metadata']['php_version']);
        $this->assertEquals('develop', $payload['metadata']['git_branch']);
        $this->assertEquals('def5678', $payload['metadata']['git_commit']);
    }

    /** @test */
    #[Test]
    public function it_applies_environment_mapping_to_metadata(): void
    {
        config(['app.env' => 'production-us']);
        config(['shieldci.environment_mapping' => [
            'production-us' => 'production',
            'staging-preview' => 'staging',
        ]]);

        $results = $this->resultsOf(
            AnalysisResult::passed('analyzer-1', 'Passed'),
        );

        $report = $this->reporter->generate($results);

        $this->assertEquals('production', $report->metadata['environment']);
    }

    /** @test */
    #[Test]
    public function it_uses_raw_environment_when_no_mapping_configured(): void
    {
        config(['app.env' => 'staging']);
        config(['shieldci.environment_mapping' => []]);

        $results = $this->resultsOf(
            AnalysisResult::passed('analyzer-1', 'Passed'),
        );

        $report = $this->reporter->generate($results);

        $this->assertEquals('staging', $report->metadata['environment']);
    }

    /** @test */
    #[Test]
    public function it_defaults_environment_to_production_when_not_set(): void
    {
        config(['app.env' => null]);

        $results = $this->resultsOf(
            AnalysisResult::passed('analyzer-1', 'Passed'),
        );

        $report = $this->reporter->generate($results);

        $this->assertEquals('production', $report->metadata['environment']);
    }

    /** @test */
    #[Test]
    public function it_includes_ci_provider_in_metadata_when_provided(): void
    {
        $results = $this->resultsOf(
            AnalysisResult::passed('analyzer-1', 'Passed'),
        );

        $report = $this->reporter->generate($results, TriggerSource::CiCd, [
            'branch' => 'main',
            'commit' => 'abc1234',
            'ci_provider' => 'github_actions',
        ]);

        $this->assertEquals('github_actions', $report->metadata['ci_provider']);
    }

    /** @test */
    #[Test]
    public function it_excludes_ci_provider_from_metadata_when_not_in_context(): void
    {
        $results = $this->resultsOf(
            AnalysisResult::passed('analyzer-1', 'Passed'),
        );

        $report = $this->reporter->generate($results, TriggerSource::Manual, [
            'branch' => 'main',
            'commit' => 'abc1234',
        ]);

        $this->assertArrayNotHasKey('ci_provider', $report->metadata);
    }

    /** @test */
    #[Test]
    public function ci_provider_appears_in_json_output(): void
    {
        $results = $this->resultsOf(
            AnalysisResult::passed('analyzer-1', 'Passed'),
        );

        $report = $this->reporter->generate($results, TriggerSource::CiCd, [
            'ci_provider' => 'gitlab_ci',
        ]);

        $json = $this->reporter->toJson($report);
        $decoded = json_decode($json, true);

        $this->assertEquals('gitlab_ci', $decoded['metadata']['ci_provider']);
    }

    /** @test */
    #[Test]
    public function ci_provider_appears_in_api_payload(): void
    {
        $results = $this->resultsOf(
            AnalysisResult::passed('analyzer-1', 'Passed'),
        );

        $report = $this->reporter->generate($results, TriggerSource::CiCd, [
            'branch' => 'develop',
            'commit' => 'def5678',
            'ci_provider' => 'circleci',
        ]);

        $payload = $this->reporter->toApi($report);

        $this->assertEquals('circleci', $payload['metadata']['ci_provider']);
    }

    // ─── PR metadata tests ────────────────────────────────────────────────

    /** @test */
    #[Test]
    public function it_includes_pr_number_in_metadata_when_provided(): void
    {
        $results = $this->resultsOf(AnalysisResult::passed('analyzer-1', 'Passed'));

        $report = $this->reporter->generate($results, TriggerSource::Manual, [
            'pr_number' => '42',
        ]);

        $this->assertEquals('42', $report->metadata['pr_number']);
    }

    /** @test */
    #[Test]
    public function it_includes_repository_in_metadata_when_provided(): void
    {
        $results = $this->resultsOf(AnalysisResult::passed('analyzer-1', 'Passed'));

        $report = $this->reporter->generate($results, TriggerSource::Manual, [
            'repository' => 'owner/repo',
        ]);

        $this->assertEquals('owner/repo', $report->metadata['repository']);
    }

    /** @test */
    #[Test]
    public function it_includes_base_branch_in_metadata_when_provided(): void
    {
        $results = $this->resultsOf(AnalysisResult::passed('analyzer-1', 'Passed'));

        $report = $this->reporter->generate($results, TriggerSource::Manual, [
            'base_branch' => 'main',
        ]);

        $this->assertEquals('main', $report->metadata['base_branch']);
    }

    /** @test */
    #[Test]
    public function it_excludes_pr_fields_from_metadata_when_not_in_context(): void
    {
        $results = $this->resultsOf(AnalysisResult::passed('analyzer-1', 'Passed'));

        $report = $this->reporter->generate($results, TriggerSource::Manual, []);

        $this->assertArrayNotHasKey('pr_number', $report->metadata);
        $this->assertArrayNotHasKey('repository', $report->metadata);
        $this->assertArrayNotHasKey('base_branch', $report->metadata);
    }

    /** @test */
    #[Test]
    public function pr_fields_appear_in_json_output(): void
    {
        $results = $this->resultsOf(AnalysisResult::passed('analyzer-1', 'Passed'));

        $report = $this->reporter->generate($results, TriggerSource::Manual, [
            'pr_number' => '7',
            'repository' => 'org/proj',
            'base_branch' => 'develop',
        ]);

        $decoded = json_decode($this->reporter->toJson($report), true);

        $this->assertEquals('7', $decoded['metadata']['pr_number']);
        $this->assertEquals('org/proj', $decoded['metadata']['repository']);
        $this->assertEquals('develop', $decoded['metadata']['base_branch']);
    }

    /** @test */
    #[Test]
    public function pr_fields_appear_in_api_payload(): void
    {
        $results = $this->resultsOf(AnalysisResult::passed('analyzer-1', 'Passed'));

        $report = $this->reporter->generate($results, TriggerSource::CiCd, [
            'pr_number' => '15',
            'repository' => 'acme/app',
            'base_branch' => 'main',
        ]);

        $payload = $this->reporter->toApi($report);

        $this->assertEquals('15', $payload['metadata']['pr_number']);
        $this->assertEquals('acme/app', $payload['metadata']['repository']);
        $this->assertEquals('main', $payload['metadata']['base_branch']);
    }

    /** @test */
    #[Test]
    public function get_package_version_returns_actual_version_when_found_in_installed_versions(): void
    {
        [$installedProp, $byVendorProp, $isLocalDirProp] = $this->reflectInstalledVersionsProps();
        $savedInstalled = $installedProp->getValue(null);
        $savedIsLocalDir = $isLocalDirProp->getValue(null);

        $this->injectInstalledVersions($installedProp, $byVendorProp, $isLocalDirProp, [
            'versions' => [
                'shieldci/laravel' => [
                    'pretty_version' => '1.5.0',
                    'version' => '1.5.0.0',
                    'reference' => null,
                    'type' => 'library',
                    'install_path' => '/vendor/shieldci/laravel/',
                    'aliases' => [],
                    'dev_requirement' => false,
                ],
            ],
        ]);

        try {
            $reflection = new \ReflectionMethod($this->reporter, 'getPackageVersion');
            $reflection->setAccessible(true);
            $this->assertEquals('1.5.0', $reflection->invoke($this->reporter));
        } finally {
            $installedProp->setValue(null, $savedInstalled);
            $isLocalDirProp->setValue(null, $savedIsLocalDir);
            $byVendorProp->setValue(null, []);
        }
    }

    /** @test */
    #[Test]
    public function get_pro_package_version_returns_version_when_pro_is_installed(): void
    {
        [$installedProp, $byVendorProp, $isLocalDirProp] = $this->reflectInstalledVersionsProps();
        $savedInstalled = $installedProp->getValue(null);
        $savedIsLocalDir = $isLocalDirProp->getValue(null);

        $this->injectInstalledVersions($installedProp, $byVendorProp, $isLocalDirProp, [
            'versions' => [
                'shieldci/laravel-pro' => [
                    'pretty_version' => '2.0.0',
                    'version' => '2.0.0.0',
                    'reference' => null,
                    'type' => 'library',
                    'install_path' => '/vendor/shieldci/laravel-pro/',
                    'aliases' => [],
                    'dev_requirement' => false,
                ],
            ],
        ]);

        try {
            $reflection = new \ReflectionMethod($this->reporter, 'getProPackageVersion');
            $reflection->setAccessible(true);
            $this->assertEquals('2.0.0', $reflection->invoke($this->reporter));
        } finally {
            $installedProp->setValue(null, $savedInstalled);
            $isLocalDirProp->setValue(null, $savedIsLocalDir);
            $byVendorProp->setValue(null, []);
        }
    }

    /**
     * @return array{\ReflectionProperty, \ReflectionProperty, \ReflectionProperty}
     */
    private function reflectInstalledVersionsProps(): array
    {
        $make = static function (string $name): \ReflectionProperty {
            $prop = new \ReflectionProperty(InstalledVersions::class, $name);
            $prop->setAccessible(true);

            return $prop;
        };

        return [$make('installed'), $make('installedByVendor'), $make('installedIsLocalDir')];
    }

    /**
     * @param  array{versions: array<string, mixed>}  $testVersions
     */
    private function injectInstalledVersions(
        \ReflectionProperty $installedProp,
        \ReflectionProperty $byVendorProp,
        \ReflectionProperty $isLocalDirProp,
        array $testVersions
    ): void {
        // Set test data as the primary installed dataset
        $installedProp->setValue(null, array_merge([
            'root' => ['name' => 'test/project', 'pretty_version' => '1.0.0', 'version' => '1.0.0.0', 'reference' => null, 'type' => 'project', 'install_path' => '/', 'aliases' => [], 'dev' => true],
        ], $testVersions));

        // Mark $installed as NOT from the local vendor dir so getInstalled() appends it
        // at the end of the dataset list (after the vendor cache entries)
        $isLocalDirProp->setValue(null, false);

        // Pre-fill $installedByVendor with an empty entry for the local vendor dir,
        // preventing the real installed.php from being re-read and shadowing our test data
        $installedFile = (new \ReflectionClass(InstalledVersions::class))->getFileName();
        $vendorDir = is_string($installedFile) ? strtr(dirname(dirname($installedFile)), '\\', '/') : '';
        $byVendorProp->setValue(null, [$vendorDir => [
            'root' => ['name' => 'empty', 'pretty_version' => '1.0.0', 'version' => '1.0.0.0', 'reference' => null, 'type' => 'project', 'install_path' => '/', 'aliases' => [], 'dev' => false],
            'versions' => [],
        ]]);
    }

    /** @test */
    #[Test]
    public function hyperlink_returns_plain_text_in_ci_environment(): void
    {
        $method = new \ReflectionMethod($this->reporter, 'hyperlink');
        $method->setAccessible(true);

        $prevCi = getenv('CI');
        putenv('CI=true');

        try {
            $result = $method->invoke($this->reporter, 'https://example.com', 'Click here');
            $this->assertEquals('Click here', $result);

            $resultNoText = $method->invoke($this->reporter, 'https://example.com');
            $this->assertEquals('https://example.com', $resultNoText);
        } finally {
            $prevCi === false ? putenv('CI') : putenv("CI={$prevCi}");
        }
    }

    /** @test */
    #[Test]
    public function hyperlink_returns_plain_text_for_unsupported_terminal(): void
    {
        $method = new \ReflectionMethod($this->reporter, 'hyperlink');
        $method->setAccessible(true);

        $envVars = ['CI', 'TERM_PROGRAM', 'VTE_VERSION', 'WT_SESSION'];
        $prev = [];
        foreach ($envVars as $var) {
            $prev[$var] = getenv($var);
            putenv($var);
        }

        try {
            $result = $method->invoke($this->reporter, 'https://example.com', 'Click here');
            $this->assertEquals('Click here', $result);
        } finally {
            foreach ($envVars as $var) {
                $prev[$var] === false ? putenv($var) : putenv("{$var}={$prev[$var]}");
            }
        }
    }

    /** @test */
    #[Test]
    public function hyperlink_returns_osc8_sequence_for_iterm(): void
    {
        $method = new \ReflectionMethod($this->reporter, 'hyperlink');
        $method->setAccessible(true);

        $prevCi = getenv('CI');
        $prevTermProgram = getenv('TERM_PROGRAM');

        putenv('CI');
        putenv('TERM_PROGRAM=iTerm.app');

        try {
            $result = $method->invoke($this->reporter, 'https://example.com', 'Click here');
            $this->assertIsString($result);
            $this->assertStringContainsString("\033]8;;https://example.com\033\\", $result);
            $this->assertStringContainsString('Click here', $result);
        } finally {
            $prevCi === false ? putenv('CI') : putenv("CI={$prevCi}");
            $prevTermProgram === false ? putenv('TERM_PROGRAM') : putenv("TERM_PROGRAM={$prevTermProgram}");
        }
    }

    /** @test */
    #[Test]
    public function hyperlink_returns_osc8_for_vte_terminal(): void
    {
        $method = new \ReflectionMethod($this->reporter, 'hyperlink');
        $method->setAccessible(true);

        $envVars = ['CI', 'TERM_PROGRAM', 'WT_SESSION'];
        $prev = [];
        foreach ($envVars as $var) {
            $prev[$var] = getenv($var);
            putenv($var);
        }

        $prevVte = getenv('VTE_VERSION');
        putenv('VTE_VERSION=6800');

        try {
            $result = $method->invoke($this->reporter, 'https://example.com', 'Link');
            $this->assertIsString($result);
            $this->assertStringContainsString("\033]8;;", $result);
        } finally {
            foreach ($envVars as $var) {
                $prev[$var] === false ? putenv($var) : putenv("{$var}={$prev[$var]}");
            }
            $prevVte === false ? putenv('VTE_VERSION') : putenv("VTE_VERSION={$prevVte}");
        }
    }

    /** @test */
    #[Test]
    public function hyperlink_returns_osc8_for_windows_terminal(): void
    {
        $method = new \ReflectionMethod($this->reporter, 'hyperlink');
        $method->setAccessible(true);

        $envVars = ['CI', 'TERM_PROGRAM', 'VTE_VERSION'];
        $prev = [];
        foreach ($envVars as $var) {
            $prev[$var] = getenv($var);
            putenv($var);
        }

        $prevWt = getenv('WT_SESSION');
        putenv('WT_SESSION=some-session-id');

        try {
            $result = $method->invoke($this->reporter, 'https://example.com', 'Link');
            $this->assertIsString($result);
            $this->assertStringContainsString("\033]8;;", $result);
        } finally {
            foreach ($envVars as $var) {
                $prev[$var] === false ? putenv($var) : putenv("{$var}={$prev[$var]}");
            }
            $prevWt === false ? putenv('WT_SESSION') : putenv("WT_SESSION={$prevWt}");
        }
    }

    // ─── Configuration snapshot tests ────────────────────────────────────────

    /** @test */
    #[Test]
    public function it_includes_configuration_in_generated_report(): void
    {
        $results = $this->resultsOf(AnalysisResult::passed('analyzer-1', 'Passed'));

        $report = $this->reporter->generate($results);

        $this->assertIsArray($report->configuration);
        foreach ([
            'paths', 'excluded_paths', 'categories', 'disabled_analyzers',
            'dont_report', 'ignore_errors', 'environment_mapping',
            'ci_mode', 'ci_mode_analyzers', 'ci_mode_exclude_analyzers',
            'timeout', 'memory_limit', 'fail_on', 'fail_threshold',
        ] as $key) {
            $this->assertArrayHasKey($key, $report->configuration);
        }
    }

    /** @test */
    #[Test]
    public function api_payload_includes_configuration(): void
    {
        config([
            'shieldci.paths.analyze' => ['app', 'routes'],
            'shieldci.excluded_paths' => ['vendor/*'],
            'shieldci.analyzers' => [
                'security' => ['enabled' => true],
                'performance' => ['enabled' => false],
            ],
            'shieldci.disabled_analyzers' => ['sql-injection'],
            'shieldci.dont_report' => ['missing-error-tracking'],
            'shieldci.ignore_errors' => [],
            'shieldci.environment_mapping' => ['prod' => 'production'],
            'shieldci.ci_mode' => false,
            'shieldci.ci_mode_analyzers' => [],
            'shieldci.ci_mode_exclude_analyzers' => ['collection-call-analyzer'],
            'shieldci.timeout' => 300,
            'shieldci.memory_limit' => '512M',
            'shieldci.fail_on' => 'high',
            'shieldci.fail_threshold' => null,
        ]);

        $results = $this->resultsOf(AnalysisResult::passed('analyzer-1', 'Passed'));
        $report = $this->reporter->generate($results);
        $payload = $this->reporter->toApi($report);

        $this->assertArrayHasKey('configuration', $payload);
        $c = $payload['configuration'];
        $this->assertEquals(['app', 'routes'], $c['paths']);
        $this->assertEquals(['vendor/*'], $c['excluded_paths']);
        $this->assertEquals(['security' => true, 'performance' => false], $c['categories']);
        $this->assertEquals(['sql-injection'], $c['disabled_analyzers']);
        $this->assertEquals(['missing-error-tracking'], $c['dont_report']);
        $this->assertEquals([], $c['ignore_errors']);
        $this->assertEquals(['prod' => 'production'], $c['environment_mapping']);
        $this->assertFalse($c['ci_mode']);
        $this->assertEquals([], $c['ci_mode_analyzers']);
        $this->assertEquals(['collection-call-analyzer'], $c['ci_mode_exclude_analyzers']);
        $this->assertEquals(300, $c['timeout']);
        $this->assertEquals('512M', $c['memory_limit']);
        $this->assertEquals('high', $c['fail_on']);
        $this->assertNull($c['fail_threshold']);
    }

    /** @test */
    #[Test]
    public function api_payload_reports_the_paths_an_unusable_config_falls_back_to(): void
    {
        // The snapshot is the effective configuration, not the written one. AnalyzerManager
        // substitutes the shipped defaults for an unusable paths.analyze, so a payload
        // repeating the raw [] would name none of the directories the run walked.
        config(['shieldci.paths.analyze' => []]);

        $results = $this->resultsOf(AnalysisResult::passed('analyzer-1', 'Passed'));
        $payload = $this->reporter->toApi($this->reporter->generate($results));

        $this->assertSame(
            AnalyzerManager::DEFAULT_ANALYZE_PATHS,
            $payload['configuration']['paths']
        );
    }

    /** @test */
    #[Test]
    public function json_output_includes_configuration(): void
    {
        $results = $this->resultsOf(AnalysisResult::passed('analyzer-1', 'Passed'));
        $report = $this->reporter->generate($results);

        $decoded = json_decode($this->reporter->toJson($report), true);
        $this->assertIsArray($decoded);

        $this->assertArrayHasKey('configuration', $decoded);
        $this->assertIsArray($decoded['configuration']);
        foreach ([
            'paths', 'excluded_paths', 'categories', 'disabled_analyzers',
            'dont_report', 'ignore_errors', 'environment_mapping',
            'ci_mode', 'ci_mode_analyzers', 'ci_mode_exclude_analyzers',
            'timeout', 'memory_limit', 'fail_on', 'fail_threshold',
        ] as $key) {
            $this->assertArrayHasKey($key, $decoded['configuration']);
        }
    }

    /** @test */
    #[Test]
    public function json_output_survives_invalid_utf8_in_a_result_message(): void
    {
        $results = $this->resultsOf(
            AnalysisResult::passed('latin1-analyzer', "Scanned caf\xE9.php"),
            AnalysisResult::passed('clean-analyzer', 'No issues detected'),
        );

        $decoded = json_decode($this->reporter->toJson($this->reporter->generate($results)), true);

        $this->assertIsArray($decoded);
        $this->assertSame("Scanned caf\u{FFFD}.php", $decoded['results'][0]['message']);
        $this->assertSame('clean-analyzer', $decoded['results'][1]['analyzer_id']);
        $this->assertSame('No issues detected', $decoded['results'][1]['message']);
    }

    /** @test */
    #[Test]
    public function json_output_survives_invalid_utf8_in_an_issue_message_and_code_snippet(): void
    {
        $issue = new Issue(
            message: "Hardcoded label 'r\xE9sum\xE9' found",
            location: new Location('app/Legacy.php', 2),
            severity: Severity::High,
            recommendation: 'Store the file as UTF-8',
            codeSnippet: new CodeSnippet('app/Legacy.php', 2, [
                1 => '<?php',
                2 => "\$label = 'r\xE9sum\xE9';",
                3 => 'return $label;',
            ]),
        );

        $results = $this->resultsOf(
            AnalysisResult::failed('latin1-analyzer', 'Found 1 issue', [$issue]),
        );

        $decoded = json_decode($this->reporter->toJson($this->reporter->generate($results)), true);

        $this->assertIsArray($decoded);
        $decodedIssue = $decoded['results'][0]['issues'][0];
        $this->assertSame("Hardcoded label 'r\u{FFFD}sum\u{FFFD}' found", $decodedIssue['message']);
        $this->assertSame('Store the file as UTF-8', $decodedIssue['recommendation']);
        $this->assertSame("\$label = 'r\u{FFFD}sum\u{FFFD}';", $decodedIssue['code_snippet']['lines'][2]);
        $this->assertSame('return $label;', $decodedIssue['code_snippet']['lines'][3]);
        $this->assertSame('Found 1 issue', $decoded['results'][0]['message']);
    }

    /** @test */
    #[Test]
    public function json_output_throws_rather_than_returning_an_empty_report_when_encoding_fails(): void
    {
        $results = $this->resultsOf(
            AnalysisResult::passed('nan-analyzer', 'Passed', 0.0, ['ratio' => NAN]),
        );

        $this->expectException(\JsonException::class);

        $this->reporter->toJson($this->reporter->generate($results));
    }

    /** @test */
    #[Test]
    public function generate_carries_the_shared_parsers_failures_relative_to_the_base_path(): void
    {
        app(AstParser::class)->parseCode("<?php\n\$x = ;", base_path('app/Broken.php'));

        $report = $this->reporter->generate($this->resultsOf(AnalysisResult::passed('analyzer-1', 'Passed')));

        $this->assertCount(1, $report->parseFailures);
        $this->assertSame('app/Broken.php', $report->parseFailures[0]->path);
        $this->assertSame(2, $report->parseFailures[0]->line);
        $this->assertSame(ParseFailureCause::SyntaxError, $report->parseFailures[0]->cause);
        $this->assertSame([], $report->parseRecoveries);
    }

    /** @test */
    #[Test]
    public function generate_carries_recoveries_relative_to_the_base_path(): void
    {
        $parser = app(AstParser::class);
        $parser->parseCode('<?php $x = ;', base_path('app/Recovered.php'));
        $parser->recordRecovery(base_path('app/Recovered.php'));

        $report = $this->reporter->generate($this->resultsOf(AnalysisResult::passed('analyzer-1', 'Passed')));

        $this->assertSame(['app/Recovered.php'], $report->parseRecoveries);
        $this->assertTrue($report->toArray()['parse_failures'][0]['recovered']);
    }

    /** @test */
    #[Test]
    public function generate_reports_no_failures_when_the_bound_parser_keeps_no_log(): void
    {
        app(AstParser::class)->parseCode('<?php $x = ;', base_path('app/Broken.php'));
        $this->assertNotNull($this->app);
        $this->app->instance(ParserInterface::class, Mockery::mock(ParserInterface::class));

        $report = $this->reporter->generate($this->resultsOf(AnalysisResult::passed('analyzer-1', 'Passed')));

        $this->assertSame([], $report->parseFailures);
        $this->assertSame([], $report->parseRecoveries);
    }

    /** @test */
    #[Test]
    public function generate_records_the_parser_compatibility(): void
    {
        $report = $this->reporter->generate($this->resultsOf(AnalysisResult::passed('analyzer-1', 'Passed')));

        $this->assertNotNull($report->parserCompatibility);
        $this->assertSame(AstParser::compatibility()->toArray(), $report->parserCompatibility->toArray());
    }

    /** @test */
    #[Test]
    public function parse_failure_notice_is_empty_for_a_clean_run_on_a_supported_parser(): void
    {
        $report = $this->reportWithParserState(new ParserCompatibility(80500, 80500), []);

        $this->assertSame('', $this->reporter->parseFailureNotice($report));
    }

    /** @test */
    #[Test]
    public function parse_failure_notice_lists_each_file_with_its_line_cause_and_recovery(): void
    {
        $this->reporter->setDecorated(false);
        $report = $this->reportWithParserState(new ParserCompatibility(80500, 80500), [
            new ParseFailure('app/Broken.php', 12, 'Syntax error, unexpected T_VARIABLE', ParseFailureCause::SyntaxError),
            new ParseFailure('app/Modern.php', null, 'Syntax error, unexpected T_STRING', ParseFailureCause::UnsupportedSyntax),
        ], ['app/Modern.php']);

        $notice = $this->reporter->parseFailureNotice($report);

        $this->assertStringContainsString('2 files could not be parsed, so no analyzer read them', $notice);
        $this->assertStringContainsString('app/Broken.php:12  Syntax error, unexpected T_VARIABLE (syntax-error)', $notice);
        $this->assertStringContainsString('app/Modern.php  Syntax error, unexpected T_STRING (unsupported-syntax, partially recovered)', $notice);
        $this->assertStringNotContainsString('nikic/php-parser understands', $notice);
    }

    /** @test */
    #[Test]
    public function parse_failure_notice_uses_the_singular_for_one_file(): void
    {
        $this->reporter->setDecorated(false);
        $report = $this->reportWithParserState(null, [
            new ParseFailure(null, 1, 'Syntax error, unexpected EOF', ParseFailureCause::SyntaxError),
        ]);

        $notice = $this->reporter->parseFailureNotice($report);

        $this->assertStringContainsString('1 file could not be parsed', $notice);
        $this->assertStringContainsString('(unnamed source):1  Syntax error, unexpected EOF', $notice);
    }

    /** @test */
    #[Test]
    public function parse_failure_notice_caps_the_list_and_points_at_the_json_report(): void
    {
        $this->reporter->setDecorated(false);
        $failures = [];
        for ($i = 1; $i <= 13; $i++) {
            $failures[] = new ParseFailure("app/File{$i}.php", 1, 'Syntax error', ParseFailureCause::SyntaxError);
        }

        $notice = $this->reporter->parseFailureNotice($this->reportWithParserState(null, $failures));

        $this->assertStringContainsString('app/File10.php:1', $notice);
        $this->assertStringNotContainsString('app/File11.php', $notice);
        $this->assertStringContainsString('and 3 more; --format=json lists every file', $notice);
    }

    /** @test */
    #[Test]
    public function parse_failure_notice_names_a_parser_older_than_the_runtime(): void
    {
        $this->reporter->setDecorated(false);
        $report = $this->reportWithParserState(new ParserCompatibility(80400, 80500), []);

        $notice = $this->reporter->parseFailureNotice($report);

        $this->assertStringContainsString(
            'nikic/php-parser understands PHP 8.4, but this is PHP 8.5, so files using newer syntax could not be read',
            $notice,
        );
        $this->assertStringContainsString('Update nikic/php-parser to a release that supports PHP 8.5', $notice);
    }

    /** @test */
    #[Test]
    public function generate_takes_the_compatibility_from_the_overridable_hook(): void
    {
        $reporter = new class extends Reporter
        {
            protected function parserCompatibility(): ParserCompatibility
            {
                return new ParserCompatibility(80400, 80500);
            }
        };
        $reporter->setDecorated(false);

        $report = $reporter->generate($this->resultsOf(AnalysisResult::passed('analyzer-1', 'Passed')));

        $this->assertStringContainsString('nikic/php-parser understands PHP 8.4', $reporter->toConsole($report));
    }

    /** @test */
    #[Test]
    public function console_report_includes_the_parse_failure_notice(): void
    {
        $this->reporter->setDecorated(false);
        app(AstParser::class)->parseCode('<?php $x = ;', base_path('app/Broken.php'));

        $report = $this->reporter->generate($this->resultsOf(AnalysisResult::passed('analyzer-1', 'Passed')));

        $this->assertStringContainsString('app/Broken.php:1', $this->reporter->toConsole($report));
    }

    /** @test */
    #[Test]
    public function json_output_carries_project_relative_paths_in_issue_metadata_from_real_analyzers(): void
    {
        $base = $this->makeTempDirectory();
        mkdir($base.'/app/Services', 0755, true);
        file_put_contents($base.'/app/Services/DataProcessor.php', "<?php\n\nnamespace App\\Services;\n\nclass DataProcessor\n{\n    public function processData(\$input)\n    {\n"
            .str_repeat("        \$var = 'value';\n", 60)
            ."        return \$var;\n    }\n}\n");
        $this->app?->setBasePath($base);

        $methodLength = new MethodLengthAnalyzer(app(AstParser::class), new ConfigRepository(['shieldci' => ['analyzers' => ['code-quality' => []]]]));
        $methodLength->setBasePath($base);
        $methodLength->setPaths(['app']);

        $envFile = new EnvFileAnalyzer;
        $envFile->setBasePath($base);

        $outside = AnalysisResult::failed('php-ini', 'Found 1 issue', [
            new Issue('display_errors is on', new Location('/etc/php.ini', 4), Severity::High, 'Turn it off', ['php_ini_path' => '/etc/php.ini']),
        ]);

        $decoded = json_decode($this->reporter->toJson($this->reporter->generate(
            $this->resultsOf($methodLength->analyze(), $envFile->analyze(), $outside),
        )), true);

        $this->assertIsArray($decoded);
        $this->assertIsArray($decoded['results']);
        [$methodResult, $envResult, $outsideResult] = $decoded['results'];

        $methodIssue = $methodResult['issues'][0];
        $this->assertSame('method-length', $methodResult['analyzer_id']);
        $this->assertSame('app/Services/DataProcessor.php', $methodIssue['metadata']['file']);
        $this->assertSame('app/Services/DataProcessor.php', $methodIssue['code_snippet']['file']);
        $this->assertSame('app/Services/DataProcessor.php', $methodIssue['location']['file']);

        $envIssue = $envResult['issues'][0];
        $this->assertSame('env-file-exists', $envResult['analyzer_id']);
        $this->assertSame('.env', $envIssue['metadata']['env_path']);

        $this->assertSame('/etc/php.ini', $outsideResult['issues'][0]['metadata']['php_ini_path']);
        $this->assertSame('/etc/php.ini', $outsideResult['issues'][0]['location']['file']);

        $this->assertStringNotContainsString($base, (string) json_encode([$methodResult, $envResult]));
    }

    /**
     * @param  list<ParseFailure>  $failures
     * @param  list<string>  $recoveries
     */
    private function reportWithParserState(?ParserCompatibility $compatibility, array $failures, array $recoveries = []): AnalysisReport
    {
        return new AnalysisReport(
            projectId: 'test-project-id',
            laravelVersion: '11.0.0',
            packageVersion: '1.0.0',
            results: $this->resultsOf(AnalysisResult::passed('analyzer-1', 'Passed')),
            totalExecutionTime: 1.0,
            analyzedAt: new \DateTimeImmutable,
            parserCompatibility: $compatibility,
            parseFailures: $failures,
            parseRecoveries: $recoveries,
        );
    }
}
