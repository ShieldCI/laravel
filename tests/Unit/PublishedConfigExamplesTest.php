<?php

declare(strict_types=1);

namespace ShieldCI\Tests\Unit;

use Illuminate\Console\OutputStyle;
use PHPUnit\Framework\Attributes\Test;
use ShieldCI\AnalyzerManager;
use ShieldCI\AnalyzersCore\Abstracts\AbstractFileAnalyzer;
use ShieldCI\AnalyzersCore\Contracts\AnalyzerInterface;
use ShieldCI\AnalyzersCore\ValueObjects\Issue;
use ShieldCI\Commands\AnalyzeCommand;
use ShieldCI\Tests\TestCase;
use Symfony\Component\Console\Input\ArrayInput;
use Symfony\Component\Console\Output\BufferedOutput;

/**
 * The published config's comments are copied into real configs, so every example they give
 * has to do what it says when it is copied: name an analyzer that exists, and match the
 * issues that analyzer reports.
 */
class PublishedConfigExamplesTest extends TestCase
{
    /** @test */
    #[Test]
    public function every_ci_mode_whitelist_example_runs_in_ci_mode(): void
    {
        $examples = $this->exampleIds('ci_mode_analyzers');

        config(['shieldci.ci_mode' => true, 'shieldci.ci_mode_analyzers' => $examples]);

        $running = $this->runningAnalyzerIds();

        foreach ($examples as $id) {
            $this->assertContains($id, $running, "Example id '{$id}' names no analyzer, so whitelisting it runs nothing.");
        }
    }

    /** @test */
    #[Test]
    public function every_ci_mode_exclude_example_stops_an_analyzer_that_runs_in_ci(): void
    {
        $examples = $this->exampleIds('ci_mode_exclude_analyzers');

        config(['shieldci.ci_mode' => true]);
        $runningByDefault = $this->runningAnalyzerIds();

        config(['shieldci.ci_mode_exclude_analyzers' => $examples]);
        $runningWithExclusions = $this->runningAnalyzerIds();

        foreach ($examples as $id) {
            // An id that names no analyzer, or one whose $runInCI is already false, leaves
            // the CI run unchanged, so copying it demonstrates nothing.
            $this->assertContains($id, $runningByDefault, "Example id '{$id}' does not run in CI mode, so excluding it changes nothing.");
            $this->assertNotContains($id, $runningWithExclusions);
        }
    }

    /** @test */
    #[Test]
    public function every_ignore_errors_example_rule_matches_an_issue_its_analyzer_reports(): void
    {
        $examples = $this->ignoreErrorsExample();
        $matcher = new \ReflectionMethod(AnalyzeCommand::class, 'findMatchingIgnoreRule');
        $command = new AnalyzeCommand;

        foreach ($examples as $analyzerId => $rules) {
            $issues = $this->issuesReportedBy($analyzerId);

            foreach ($rules as $rule) {
                $matched = array_filter(
                    $issues,
                    static fn (Issue $issue): bool => $matcher->invoke($command, $issue, [$rule]) !== null,
                );

                $this->assertNotEmpty($matched, "Example rule for '{$analyzerId}' matches none of its issues: ".json_encode($rule));
            }
        }
    }

    /** @test */
    #[Test]
    public function the_ignore_errors_example_passes_validation_without_a_warning(): void
    {
        $app = $this->app;
        $this->assertNotNull($app);

        config(['shieldci.ignore_errors' => $this->ignoreErrorsExample()]);

        $command = new AnalyzeCommand;
        $command->setLaravel($app);
        $buffer = new BufferedOutput;
        $command->setOutput(new OutputStyle(new ArrayInput([]), $buffer));

        (new \ReflectionMethod(AnalyzeCommand::class, 'validateIgnoreErrorsConfig'))->invoke($command, $this->freshManager());

        $this->assertSame('', $buffer->fetch());
    }

    /** @test */
    #[Test]
    public function the_baseline_pattern_example_matches_an_issue_its_analyzer_reports(): void
    {
        // The comment names the analyzer list the entry belongs to on the line above it.
        $matched = preg_match('/for the ([a-z0-9-]+) list:\n    \| (\{"type": "pattern".*\})$/m', $this->publishedSource(), $example);
        $this->assertSame(1, $matched, 'No baseline pattern example in the published config.');
        [, $analyzerId, $json] = $example;

        $entry = json_decode($json, true, 512, JSON_THROW_ON_ERROR);
        $this->assertIsArray($entry);

        // The matcher ignores keys it does not know, so a misspelled key would silently
        // drop its condition and the broader entry would still match something.
        $this->assertSame([], array_diff(array_keys($entry), ['type', 'path', 'path_pattern', 'message', 'message_pattern']));
        $this->assertArrayHasKey('path_pattern', $entry);
        $this->assertArrayHasKey('message_pattern', $entry);

        $matcher = new \ReflectionMethod(AnalyzeCommand::class, 'matchesBaselineIssue');
        $command = new AnalyzeCommand;

        $matches = array_filter(
            $this->issuesReportedBy($analyzerId),
            static fn (Issue $issue): bool => $matcher->invoke($command, $issue, $entry) === true,
        );

        $this->assertNotEmpty($matches, "The baseline pattern example matches no {$analyzerId} issue: {$json}");
    }

    /**
     * Run one analyzer over fixtures at the paths the examples name.
     *
     * @return array<int, Issue>
     */
    private function issuesReportedBy(string $analyzerId): array
    {
        $basePath = $this->makeTempDirectory();
        $fixtures = [
            'resources/views/legacy/report.blade.php' => "<div>{!! request('q') !!}</div>\n",
            'app/Legacy/Search.php' => "<?php\n\necho \$_GET['q'];\necho request('q');\n",
            'app/Services/Probe.php' => "<?php\n\nfunction probe(\$value)\n{\n    ray(\$value);\n}\n",
        ];
        foreach ($fixtures as $path => $contents) {
            @mkdir(dirname($basePath.'/'.$path), 0755, true);
            file_put_contents($basePath.'/'.$path, $contents);
        }

        $analyzer = $this->freshManager()->getAnalyzers()
            ->first(static fn (AnalyzerInterface $candidate): bool => $candidate->getId() === $analyzerId);
        $this->assertInstanceOf(AnalyzerInterface::class, $analyzer, "Example id '{$analyzerId}' names no analyzer.");
        $this->assertInstanceOf(AbstractFileAnalyzer::class, $analyzer);

        $analyzer->setBasePath($basePath);
        $analyzer->setPaths(['app', 'resources']);

        return $analyzer->analyze()->getIssues();
    }

    /**
     * The analyzer ids the comment inside a config list gives as its example.
     *
     * @return list<string>
     */
    private function exampleIds(string $key): array
    {
        $matched = preg_match("/'".preg_quote($key, '/')."' => \\[(.*?)\\n    \\],/s", $this->publishedSource(), $block);
        $this->assertSame(1, $matched, "No '{$key}' list in the published config.");

        $matched = preg_match('/Example: (.+)$/m', $block[1], $line);
        $this->assertSame(1, $matched, "No example comment in the '{$key}' list.");

        // Any quoted token, so a malformed id such as 'csrf_protection' fails rather than
        // being skipped.
        preg_match_all("/'([^']+)'/", $line[1], $ids);
        $this->assertNotEmpty($ids[1]);

        return $ids[1];
    }

    /**
     * The ignore_errors array the docblock above the key gives as its example, evaluated.
     *
     * @return array<string, list<array<string, string>>>
     */
    private function ignoreErrorsExample(): array
    {
        $matched = preg_match("/^    \\| 'ignore_errors' => (\\[.*?^    \\| \\]),$/ms", $this->publishedSource(), $block);
        $this->assertSame(1, $matched, 'No ignore_errors example in the published config.');

        $code = (string) preg_replace('/^    \| ?/m', '', $block[1]);
        $example = eval('return '.$code.';');

        $this->assertIsArray($example);
        $this->assertNotEmpty($example);

        /** @var array<string, list<array<string, string>>> $example */
        return $example;
    }

    private function publishedSource(): string
    {
        $source = file_get_contents(__DIR__.'/../../config/shieldci.php');
        $this->assertIsString($source);

        return $source;
    }

    /**
     * @return list<string>
     */
    private function runningAnalyzerIds(): array
    {
        return array_values($this->freshManager()->getAnalyzers()
            ->map(static fn (AnalyzerInterface $analyzer): string => $analyzer->getId())
            ->all());
    }

    private function freshManager(): AnalyzerManager
    {
        $app = $this->app;
        $this->assertNotNull($app);

        $app->forgetInstance(AnalyzerManager::class);
        $manager = $app->make(AnalyzerManager::class);
        $this->assertInstanceOf(AnalyzerManager::class, $manager);

        return $manager;
    }
}
