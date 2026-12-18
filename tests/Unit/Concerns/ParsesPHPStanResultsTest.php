<?php

declare(strict_types=1);

namespace ShieldCI\Tests\Unit\Concerns;

use Illuminate\Support\Collection;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use ShieldCI\AnalyzersCore\Enums\Severity;
use ShieldCI\AnalyzersCore\ValueObjects\Issue;
use ShieldCI\AnalyzersCore\ValueObjects\Location;
use ShieldCI\Concerns\ParsesPHPStanResults;
use ShieldCI\Tests\TestCase;

class ParsesPHPStanResultsTest extends TestCase
{
    /** @test */
    #[Test]
    public function it_creates_issues_from_phpstan_results(): void
    {
        $class = $this->createParsesPHPStanResultsClass();

        $issues = collect([
            ['file' => '/app/Test.php', 'line' => 10, 'message' => 'Unused method call'],
            ['file' => '/app/Service.php', 'line' => 25, 'message' => 'Undefined variable'],
        ]);

        $result = $class->publicCreateIssuesFromPHPStanResults(
            $issues,
            'PHPStan issue detected',
            Severity::High,
            fn (string $msg) => "Fix: {$msg}"
        );

        $this->assertCount(2, $result);
        $this->assertInstanceOf(Issue::class, $result[0]);
        $this->assertEquals('PHPStan issue detected', $result[0]->message);
        $this->assertEquals(Severity::High, $result[0]->severity);
    }

    /** @test */
    #[Test]
    public function it_includes_identifier_and_tip_in_issue_metadata(): void
    {
        $class = $this->createParsesPHPStanResultsClass();

        $issues = collect([
            [
                'file' => '/app/Test.php',
                'line' => 10,
                'message' => 'Instantiated class App\Nope not found.',
                'identifier' => 'class.notFound',
                'tip' => 'Learn more at https://phpstan.org/user-guide/discovering-symbols',
            ],
        ]);

        $result = $class->publicCreateIssuesFromPHPStanResults(
            $issues,
            'PHPStan issue detected',
            Severity::High,
            fn (string $msg) => "Fix: {$msg}"
        );

        $this->assertCount(1, $result);
        $this->assertEquals('class.notFound', $result[0]->metadata['phpstan_identifier']);
        $this->assertEquals(
            'Learn more at https://phpstan.org/user-guide/discovering-symbols',
            $result[0]->metadata['phpstan_tip']
        );
    }

    /** @test */
    #[Test]
    public function it_tolerates_issues_without_identifier_or_tip(): void
    {
        $class = $this->createParsesPHPStanResultsClass();

        $issues = collect([
            ['file' => '/app/Test.php', 'line' => 10, 'message' => 'Undefined variable'],
        ]);

        $result = $class->publicCreateIssuesFromPHPStanResults(
            $issues,
            'PHPStan issue detected',
            Severity::High,
            fn (string $msg) => "Fix: {$msg}"
        );

        $this->assertCount(1, $result);
        $this->assertNull($result[0]->metadata['phpstan_identifier']);
        $this->assertNull($result[0]->metadata['phpstan_tip']);
        $this->assertEquals('Fix: Undefined variable', $result[0]->recommendation);
    }

    /** @test */
    #[Test]
    public function it_appends_the_tip_to_the_recommendation_only_when_present(): void
    {
        $class = $this->createParsesPHPStanResultsClass();

        $issues = collect([
            ['file' => '/app/A.php', 'line' => 10, 'message' => 'With tip', 'tip' => 'Try this instead'],
            ['file' => '/app/B.php', 'line' => 11, 'message' => 'Without tip'],
        ]);

        $result = $class->publicCreateIssuesFromPHPStanResults(
            $issues,
            'PHPStan issue detected',
            Severity::High,
            fn (string $msg) => "Fix: {$msg}"
        );

        $this->assertCount(2, $result);
        $this->assertEquals('Fix: With tip PHPStan tip: Try this instead', $result[0]->recommendation);
        $this->assertEquals('Fix: Without tip', $result[1]->recommendation);
    }

    /** @test */
    #[Test]
    public function it_limits_issues_to_50(): void
    {
        $class = $this->createParsesPHPStanResultsClass();

        // Create 60 issues
        $issues = collect(array_map(fn ($i) => [
            'file' => "/app/Test{$i}.php",
            'line' => $i,
            'message' => "Issue {$i}",
        ], range(1, 60)));

        $result = $class->publicCreateIssuesFromPHPStanResults(
            $issues,
            'PHPStan issue',
            Severity::Medium,
            fn (string $msg) => 'Fix it'
        );

        $this->assertCount(50, $result);
    }

    /** @test */
    #[Test]
    public function it_skips_issues_with_missing_fields(): void
    {
        $class = $this->createParsesPHPStanResultsClass();

        $issues = collect([
            ['file' => '/app/Test.php', 'line' => 10], // Missing message
            ['file' => '/app/Test.php', 'message' => 'Error'], // Missing line
            ['line' => 10, 'message' => 'Error'], // Missing file
            ['file' => '/app/Valid.php', 'line' => 5, 'message' => 'Valid issue'],
        ]);

        $result = $class->publicCreateIssuesFromPHPStanResults(
            $issues,
            'PHPStan issue',
            Severity::High,
            fn (string $msg) => 'Fix it'
        );

        $this->assertCount(1, $result);
    }

    /** @test */
    #[Test]
    public function it_handles_non_string_file_or_message(): void
    {
        $class = $this->createParsesPHPStanResultsClass();

        $issues = collect([
            ['file' => 123, 'line' => 10, 'message' => 'Error'], // Non-string file
            ['file' => '/app/Test.php', 'line' => 10, 'message' => ['array']], // Non-string message
            ['file' => '/app/Valid.php', 'line' => 5, 'message' => 'Valid'],
        ]);

        $result = $class->publicCreateIssuesFromPHPStanResults(
            $issues,
            'PHPStan issue',
            Severity::High,
            fn (string $msg) => 'Fix it'
        );

        $this->assertCount(1, $result);
    }

    /** @test */
    #[Test]
    public function it_normalizes_invalid_line_numbers(): void
    {
        $class = $this->createParsesPHPStanResultsClass();

        $issues = collect([
            ['file' => '/app/Test1.php', 'line' => 0, 'message' => 'Issue 1'],
            ['file' => '/app/Test2.php', 'line' => -5, 'message' => 'Issue 2'],
            ['file' => '/app/Test3.php', 'line' => 10, 'message' => 'Issue 3'],
        ]);

        $result = $class->publicCreateIssuesFromPHPStanResults(
            $issues,
            'PHPStan issue',
            Severity::Medium,
            fn (string $msg) => 'Fix it'
        );

        // Invalid line numbers should be normalized to 1
        $this->assertCount(3, $result);
        $this->assertEquals(1, $result[0]->location->line);
        $this->assertEquals(1, $result[1]->location->line);
        $this->assertEquals(10, $result[2]->location->line);
    }

    /** @test */
    #[Test]
    public function it_formats_issue_count_message_when_truncated(): void
    {
        $class = $this->createParsesPHPStanResultsClass();

        $message = $class->publicFormatIssueCountMessage(100, 50, 'dead code issues');

        $this->assertEquals('Found 100 dead code issues (showing first 50)', $message);
    }

    /** @test */
    #[Test]
    public function it_formats_issue_count_message_when_not_truncated(): void
    {
        $class = $this->createParsesPHPStanResultsClass();

        $message = $class->publicFormatIssueCountMessage(25, 25, 'deprecated code usages');

        $this->assertEquals('Found 25 deprecated code usages', $message);
    }

    /** @test */
    #[Test]
    public function it_formats_issue_count_message_for_zero_issues(): void
    {
        $class = $this->createParsesPHPStanResultsClass();

        $message = $class->publicFormatIssueCountMessage(0, 0, 'issues');

        $this->assertEquals('Found 0 issues', $message);
    }

    /** @test */
    #[Test]
    public function it_calls_recommendation_callback_with_message(): void
    {
        $class = $this->createParsesPHPStanResultsClass();
        $callbackMessages = [];

        $issues = collect([
            ['file' => '/app/Test.php', 'line' => 10, 'message' => 'First error message'],
            ['file' => '/app/Test2.php', 'line' => 20, 'message' => 'Second error message'],
        ]);

        $class->publicCreateIssuesFromPHPStanResults(
            $issues,
            'PHPStan issue',
            Severity::High,
            function (string $msg) use (&$callbackMessages) {
                $callbackMessages[] = $msg;

                return "Recommendation for: {$msg}";
            }
        );

        $this->assertCount(2, $callbackMessages);
        $this->assertEquals('First error message', $callbackMessages[0]);
        $this->assertEquals('Second error message', $callbackMessages[1]);
    }

    public function test_summarize_analysis_errors_quotes_every_error_under_the_cap(): void
    {
        $parser = $this->createParsesPHPStanResultsClass();

        $summary = $parser->publicSummarizeAnalysisErrors(['First error', 'Second error']);

        $this->assertSame('First error | Second error', $summary);
        $this->assertStringNotContainsString('more', $summary);
    }

    public function test_summarize_analysis_errors_counts_the_rest_beyond_the_cap(): void
    {
        $parser = $this->createParsesPHPStanResultsClass();

        $summary = $parser->publicSummarizeAnalysisErrors([
            'Pattern1', 'Pattern2', 'Pattern3', 'Pattern4', 'Pattern5',
        ]);

        $this->assertStringContainsString('Pattern3', $summary);
        $this->assertStringNotContainsString('Pattern4', $summary);
        $this->assertStringContainsString('(and 2 more)', $summary);
    }

    public function test_describe_analysis_errors_names_the_count(): void
    {
        $parser = $this->createParsesPHPStanResultsClass();

        $description = $parser->publicDescribeAnalysisErrors(['Internal error: child process died.']);

        $this->assertSame(
            'PHPStan reported 1 analysis error(s): Internal error: child process died.',
            $description
        );
    }

    public function test_append_analysis_error_notice_leaves_a_clean_run_untouched(): void
    {
        $parser = $this->createParsesPHPStanResultsClass();

        $this->assertSame('Found 2 issue(s)', $parser->publicAppendAnalysisErrorNotice('Found 2 issue(s)', []));
    }

    public function test_append_analysis_error_notice_marks_findings_as_partial(): void
    {
        $parser = $this->createParsesPHPStanResultsClass();

        $message = $parser->publicAppendAnalysisErrorNotice(
            'Found 2 issue(s)',
            ['Internal error: child process ran out of memory.']
        );

        $this->assertStringStartsWith('Found 2 issue(s). ', $message);
        $this->assertStringContainsString('1 analysis error(s)', $message);
        $this->assertStringContainsString('these findings may be incomplete', $message);
        $this->assertStringContainsString('ran out of memory', $message);
    }

    /** @test */
    #[Test]
    public function it_names_each_stopped_at_file_once_relative_to_the_project(): void
    {
        $class = $this->createParsesPHPStanResultsClass();

        $files = $class->publicStoppedAtFiles(collect([
            ['file' => '/project/app/Broken.php', 'line' => 4, 'message' => 'Syntax error, unexpected EOF', 'identifier' => 'phpstan.parse'],
            ['file' => '/project/app/Broken.php', 'line' => 9, 'message' => 'Syntax error, unexpected EOF', 'identifier' => 'phpstan.parse'],
            ['file' => '/project/routes/web.php', 'line' => 12, 'message' => 'Syntax error, unexpected EOF', 'identifier' => 'phpstan.parse'],
            ['file' => '/project/app/Cycle.php', 'line' => 0, 'message' => 'Reflection error: Circular reference', 'identifier' => 'phpstan.reflection'],
        ]));

        $this->assertSame(['app/Broken.php:4', 'routes/web.php:12', 'app/Cycle.php'], $files);
    }

    /** @test */
    #[Test]
    public function it_caps_the_quoted_stopped_at_files(): void
    {
        $class = $this->createParsesPHPStanResultsClass();

        $message = $class->publicAppendIncompleteRunNotice('Found 5 issue(s)', ['a.php:1', 'b.php:1', 'c.php:1', 'd.php:1', 'e.php:1']);

        $this->assertStringContainsString('PHPStan stopped at file(s)', $message);
        $this->assertStringEndsWith('c.php:1 (and 2 more)', $message);
    }

    /** @test */
    #[Test]
    public function it_leaves_a_findings_message_alone_when_every_file_parsed(): void
    {
        $class = $this->createParsesPHPStanResultsClass();

        $this->assertSame('Found 2 issue(s)', $class->publicAppendIncompleteRunNotice('Found 2 issue(s)', []));
    }

    /** @test */
    #[Test]
    public function it_notes_that_the_rest_of_the_project_was_not_analysed(): void
    {
        $class = $this->createParsesPHPStanResultsClass();

        $this->assertSame(
            'Found 1 issue(s). PHPStan stopped at file(s) it could not process, so the rest of the project was not analysed: app/Broken.php:4',
            $class->publicAppendIncompleteRunNotice('Found 1 issue(s)', ['app/Broken.php:4'])
        );
    }

    /** @test */
    #[Test]
    public function it_describes_each_reason_a_run_without_findings_did_not_complete(): void
    {
        $class = $this->createParsesPHPStanResultsClass();

        $this->assertSame(
            'PHPStan stopped at file(s) it could not process, so the rest of the project was not analysed: app/Broken.php:4',
            $class->publicDescribeIncompleteRunWithoutFindings([], ['app/Broken.php:4'])
        );

        $this->assertSame(
            'PHPStan reported 1 analysis error(s): Internal error: child died.',
            $class->publicDescribeIncompleteRunWithoutFindings(['Internal error: child died.'], [])
        );

        $both = $class->publicDescribeIncompleteRunWithoutFindings(['Internal error: child died.'], ['app/Broken.php:4']);

        $this->assertStringStartsWith('PHPStan stopped at file(s)', $both);
        $this->assertStringEndsWith('. PHPStan reported 1 analysis error(s): Internal error: child died.', $both);
    }

    /** @test */
    #[Test]
    public function it_only_sets_incomplete_run_metadata_keys_that_have_entries(): void
    {
        $class = $this->createParsesPHPStanResultsClass();

        $this->assertSame([], $class->publicIncompleteRunMetadata([], []));
        $this->assertSame(['stopped_at' => ['app/Broken.php:4']], $class->publicIncompleteRunMetadata([], ['app/Broken.php:4']));
        $this->assertSame(
            ['analysis_errors' => ['Internal error: child died.'], 'stopped_at' => ['app/Broken.php:4']],
            $class->publicIncompleteRunMetadata(['Internal error: child died.'], ['app/Broken.php:4'])
        );
    }

    /** @test */
    #[Test]
    public function it_passes_the_identifier_to_the_recommendation_callback(): void
    {
        $class = $this->createParsesPHPStanResultsClass();

        $issues = $class->publicCreateIssuesFromPHPStanResults(
            collect([
                ['file' => '/app/Test.php', 'line' => 3, 'message' => 'Syntax error', 'identifier' => 'phpstan.parse'],
                ['file' => '/app/Test.php', 'line' => 4, 'message' => 'Undefined variable'],
            ]),
            'Issue',
            Severity::High,
            fn (string $message, ?string $identifier): string => $identifier ?? 'none'
        );

        $this->assertSame('phpstan.parse', $issues[0]->recommendation);
        $this->assertSame('none', $issues[1]->recommendation);
    }

    /**
     * @return object
     */
    private function createParsesPHPStanResultsClass()
    {
        return new class
        {
            use ParsesPHPStanResults;

            /**
             * @param  Collection<int, array{file: string, line: int, message: string, identifier?: string|null, tip?: string|null}>  $issues
             * @return array<int, Issue>
             */
            public function publicCreateIssuesFromPHPStanResults(
                Collection $issues,
                string $issueMessage,
                Severity $severity,
                callable $recommendationCallback
            ): array {
                return $this->createIssuesFromPHPStanResults($issues, $issueMessage, $severity, $recommendationCallback);
            }

            public function publicFormatIssueCountMessage(int $totalCount, int $displayedCount, string $issueType): string
            {
                return $this->formatIssueCountMessage($totalCount, $displayedCount, $issueType);
            }

            /**
             * @param  list<string>  $analysisErrors
             */
            public function publicSummarizeAnalysisErrors(array $analysisErrors, int $limit = 3): string
            {
                return $this->summarizeAnalysisErrors($analysisErrors, $limit);
            }

            /**
             * @param  list<string>  $analysisErrors
             */
            public function publicDescribeAnalysisErrors(array $analysisErrors): string
            {
                return $this->describeAnalysisErrors($analysisErrors);
            }

            /**
             * @param  list<string>  $analysisErrors
             */
            public function publicAppendAnalysisErrorNotice(string $message, array $analysisErrors): string
            {
                return $this->appendAnalysisErrorNotice($message, $analysisErrors);
            }

            /**
             * @param  Collection<int, array{file: string, line: int, message: string, identifier?: string|null, tip?: string|null}>  $parseErrors
             * @return list<string>
             */
            public function publicStoppedAtFiles(Collection $parseErrors): array
            {
                return $this->stoppedAtFiles($parseErrors);
            }

            /**
             * @param  list<string>  $stoppedAt
             */
            public function publicAppendIncompleteRunNotice(string $message, array $stoppedAt): string
            {
                return $this->appendIncompleteRunNotice($message, $stoppedAt);
            }

            /**
             * @param  list<string>  $analysisErrors
             * @param  list<string>  $stoppedAt
             */
            public function publicDescribeIncompleteRunWithoutFindings(array $analysisErrors, array $stoppedAt): string
            {
                return $this->describeIncompleteRunWithoutFindings($analysisErrors, $stoppedAt);
            }

            /**
             * @param  list<string>  $analysisErrors
             * @param  list<string>  $stoppedAt
             * @return array{analysis_errors?: list<string>, stopped_at?: list<string>}
             */
            public function publicIncompleteRunMetadata(array $analysisErrors, array $stoppedAt): array
            {
                return $this->incompleteRunMetadata($analysisErrors, $stoppedAt);
            }

            protected function getRelativePath(string $file): string
            {
                return ltrim(str_replace('/project', '', $file), '/');
            }

            private string $basePath = '/project';

            protected function getBasePath(): string
            {
                return $this->basePath;
            }

            /**
             * @param  list<string>  $analysisErrors
             * @return list<string>
             */
            public function publicRelativeAnalysisErrors(array $analysisErrors, string $basePath = '/project'): array
            {
                $this->basePath = $basePath;

                return $this->relativeAnalysisErrors($analysisErrors);
            }

            /**
             * @param  array<string, mixed>  $metadata
             */
            protected function createIssueWithSnippet(
                string $message,
                string $filePath,
                ?int $lineNumber,
                Severity $severity,
                string $recommendation,
                ?int $column = null,
                ?int $contextLines = null,
                array $metadata = [],
            ): Issue {
                return new Issue(
                    message: $message,
                    location: new Location($filePath, $lineNumber),
                    severity: $severity,
                    recommendation: $recommendation,
                    metadata: $metadata,
                );
            }
        };
    }

    /**
     * @return iterable<string, array{string, string, string}>
     */
    public static function analysisErrorProvider(): iterable
    {
        yield 'file under the base' => ['/project', 'Error in /project/app/A.php: Syntax error', 'Error in app/A.php: Syntax error'];
        yield 'base with a trailing slash' => ['/project/', 'Error in /project/app/A.php', 'Error in app/A.php'];
        yield 'two files' => ['/project', '/project/a.php and /project/b.php', 'a.php and b.php'];
        yield 'windows separators' => ['C:\\project', 'Error in C:\\project\\app\\A.php: bad \\n escape', 'Error in app/A.php: bad \\n escape'];
        yield 'windows base, forward-slash path' => ['C:\\project', 'Error in C:/project/app/A.php', 'Error in app/A.php'];
        yield 'forward-slash base, windows path' => ['C:/project', 'Error in C:\\project\\app\\A.php', 'Error in app/A.php'];
        yield 'windows path ending a quoted token' => ['C:\\project', "Read 'C:\\project\\app\\A.php', then C:\\project\\b.php.", "Read 'app/A.php', then b.php."];
        yield 'windows sibling directory' => ['C:\\project', 'Error in C:\\project2\\a.php', 'Error in C:\\project2\\a.php'];
        yield 'sibling directory' => ['/project', 'Error in /project2/a.php', 'Error in /project2/a.php'];
        yield 'base inside a longer path' => ['/project', 'Error in /backup/project/a.php', 'Error in /backup/project/a.php'];
        yield 'outside the project' => ['/project', 'Cannot read /etc/php.ini', 'Cannot read /etc/php.ini'];
        yield 'no usable base' => ['.', 'Error in ./app/A.php', 'Error in ./app/A.php'];
        yield 'phar path under the base' => [
            '/project',
            'Fatal error: Allowed memory size exhausted in phar:///project/vendor/phpstan/phpstan/phpstan.phar/src/X.php on line 3',
            'Fatal error: Allowed memory size exhausted in phar://vendor/phpstan/phpstan/phpstan.phar/src/X.php on line 3',
        ];
        yield 'phar path outside the base' => ['/project', 'Error in phar:///other/project/x.phar/a.php', 'Error in phar:///other/project/x.phar/a.php'];
        yield 'phar path under a sibling' => ['/project', 'Error in phar:///project2/x.phar/a.php', 'Error in phar:///project2/x.phar/a.php'];
        yield 'colon-separated list' => ['/app', 'include_path=/app/a:/app/b', 'include_path=a:b'];
        yield 'line suffix' => ['/project', 'Error in /project/app/A.php:12 near here', 'Error in app/A.php:12 near here'];
        yield 'windows line suffix' => ['C:\\project', 'Error in C:\\project\\app\\A.php:12', 'Error in app/A.php:12'];
        yield 'windows lower-case drive letter' => ['C:\\project', 'Error in c:\\project\\app\\A.php', 'Error in app/A.php'];
        yield 'windows lower-case drive letter in the base' => ['c:\\project', 'Error in C:\\project\\app\\A.php', 'Error in app/A.php'];
        yield 'directory name cased differently' => ['C:\\project', 'Error in C:\\Project\\app\\A.php', 'Error in C:\\Project\\app\\A.php'];
    }

    /**
     * @test
     *
     * @dataProvider analysisErrorProvider
     */
    #[Test]
    #[DataProvider('analysisErrorProvider')]
    public function it_takes_the_base_path_off_files_quoted_in_analysis_errors(string $basePath, string $error, string $expected): void
    {
        $class = $this->createParsesPHPStanResultsClass();

        $this->assertSame([$expected], $class->publicRelativeAnalysisErrors([$error], $basePath));

        // The runner strips the base before it bounds the text and the analyzer strips it again
        $this->assertSame([$expected], $class->publicRelativeAnalysisErrors([$expected], $basePath));
    }

    /** @test */
    #[Test]
    public function it_keeps_an_analysis_error_as_written_when_the_regex_fails(): void
    {
        $class = $this->createParsesPHPStanResultsClass();
        $limit = ini_get('pcre.backtrack_limit');
        ini_set('pcre.backtrack_limit', '0');

        try {
            $relative = $class->publicRelativeAnalysisErrors(['Error in /project/app/A.php']);
        } finally {
            ini_set('pcre.backtrack_limit', $limit === false ? '1000000' : $limit);
        }

        $this->assertSame(['Error in /project/app/A.php'], $relative);
    }
}
