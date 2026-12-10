<?php

declare(strict_types=1);

namespace ShieldCI\Commands;

use Illuminate\Console\Command;
use Illuminate\Contracts\Config\Repository as Config;
use ShieldCI\AnalyzerManager;
use ShieldCI\AnalyzersCore\Enums\Status;
use ShieldCI\AnalyzersCore\Support\FileParser;
use ShieldCI\AnalyzersCore\ValueObjects\Issue;

class BaselineCommand extends Command
{
    /**
     * The name and signature of the console command.
     *
     * @var string
     */
    protected $signature = 'shield:baseline
                            {--merge : Merge with existing baseline instead of overwriting}
                            {--ci : Generate baseline for CI mode (only CI-compatible analyzers)}';

    /**
     * The console command description.
     *
     * @var string
     */
    protected $description = 'Generate a baseline file to suppress existing issues';

    /**
     * Execute the console command.
     */
    public function handle(AnalyzerManager $manager, Config $config): int
    {
        // Get output path
        $outputPathRaw = $config->get('shieldci.baseline_file');
        $outputPath = is_string($outputPathRaw) ? $outputPathRaw : base_path('.shieldci-baseline.json');

        // Load existing baseline if merging. This happens before the analysis so a baseline
        // that cannot be merged is refused before a slow run whose result would be discarded.
        $existingBaseline = [];
        $existingDontReport = [];
        $merging = $this->option('merge') && file_exists($outputPath);
        if ($merging) {
            $existing = $this->loadBaselineForMerge($outputPath);

            if ($existing === null) {
                return self::FAILURE;
            }

            [$existingBaseline, $existingDontReport] = $existing;
        }

        // If --ci flag is used, enable CI mode for baseline generation
        if ($this->option('ci')) {
            $config->set('shieldci.ci_mode', true);
            $this->info('🔍 Running analysis to generate baseline (CI mode)...');
        } else {
            $this->info('🔍 Running analysis to generate baseline...');
        }
        $this->newLine();

        // Run all analyzers (respects CI mode set above or via --ci flag)
        $results = $manager->runAll();

        if ($merging) {
            $this->info("📋 Merging with existing baseline at: {$outputPath}");
        }

        // Extract all issues and detect analyzers with no specific issues
        $baseline = $existingBaseline;
        $dontReport = $existingDontReport;
        $newIssuesCount = 0;
        $erroredAnalyzers = [];
        $incompleteAnalyzers = [];

        foreach ($results as $result) {
            $analyzerId = $result->getAnalyzerId();

            // Skip if analyzer passed or was skipped
            if (in_array($result->getStatus(), [Status::Passed, Status::Skipped])) {
                continue;
            }

            // Get metadata for display
            $metadata = $result->getMetadata();
            $analyzerName = isset($metadata['name']) && is_string($metadata['name'])
                ? $metadata['name']
                : $analyzerId;

            // An analyzer that could not run carries no issues by construction, so it would
            // otherwise land in the dont_report branch below and be waived for good. A single
            // baseline taken while an analyzer was broken would write a permanent, invisible
            // hole into the exit code that outlives the analyzer being fixed. dont_report is
            // a deliberate choice about a verdict, and an errored analyzer produced none.
            if ($result->getStatus() === Status::Error) {
                $erroredAnalyzers[] = $analyzerId;
                $this->line("  ⚡ {$analyzerName}: could not run, so nothing was recorded for it");

                continue;
            }

            $issues = $result->getIssues();

            // An issue-less warning says part of the check could not be completed, such as a
            // header request that timed out. Like an errored analyzer it produced no verdict
            // to waive, and adding it to dont_report would hide every later finding of that
            // analyzer from the exit code under --baseline.
            if (count($issues) === 0 && $result->getStatus() === Status::Warning) {
                $incompleteAnalyzers[] = $analyzerId;
                $this->line("  ⚡ {$analyzerName}: its check was not completed, so nothing was recorded for it");

                continue;
            }

            // If analyzer failed but has no specific issues, add to dont_report
            if (count($issues) === 0) {
                if (! in_array($analyzerId, $dontReport, true)) {
                    $dontReport[] = $analyzerId;
                    $this->line("  ⚠️  {$analyzerName}: No specific issues (added to dont_report)");
                }

                continue;
            }

            $this->line("  📌 {$analyzerName}: ".count($issues).' issue(s)');

            // Initialize analyzer entry if not exists
            if (! isset($baseline[$analyzerId])) {
                $baseline[$analyzerId] = [];
            }

            foreach ($issues as $issue) {
                $issueData = [
                    'type' => 'hash',
                    'path' => $issue->location !== null ? $issue->location->file : 'unknown',
                    'line' => $issue->location !== null ? $issue->location->line : 0,
                    'message' => $issue->message,
                    'hash' => $this->generateHash($issue),
                ];

                // Check if this exact issue already exists
                $exists = false;
                foreach ($baseline[$analyzerId] as $existingIssue) {
                    if (is_array($existingIssue) && isset($existingIssue['hash']) && $existingIssue['hash'] === $issueData['hash']) {
                        $exists = true;
                        break;
                    }
                }

                if (! $exists) {
                    $baseline[$analyzerId][] = $issueData;
                    $newIssuesCount++;
                }
            }
        }

        // Prepare final baseline data
        $baselineData = [
            'generated_at' => date('c'),
            'generator' => 'ShieldCI Baseline Command',
            'version' => '1.0.0',
            'total_issues' => array_sum(array_map(fn (array $issues): int => count($issues), $baseline)),
            'dont_report' => array_values(array_unique(array_values(array_filter($dontReport, 'is_string')))),
            'errors' => $baseline,
        ];

        // Save baseline file
        // Issue messages quote source text that is not always UTF-8; one invalid byte used to
        // fail the encode and write an empty baseline while reporting success.
        $json = json_encode(
            $baselineData,
            JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR
        );

        // Same handling as AnalyzeCommand::saveReport(): a failed write must not report success.
        $directory = dirname($outputPath);

        if (! is_dir($directory) && ! @mkdir($directory, 0755, true) && ! is_dir($directory)) {
            $this->error("❌ Could not create the baseline directory: {$directory}");

            return self::FAILURE;
        }

        if (@file_put_contents($outputPath, $json) === false) {
            $this->error("❌ Could not write the baseline to: {$outputPath}");

            return self::FAILURE;
        }

        $this->newLine();
        $this->info('✅ Baseline file generated successfully!');
        $this->line("   📁 Location: {$outputPath}");
        $this->line("   📊 Total issues: {$baselineData['total_issues']}");
        if (count($baselineData['dont_report']) > 0) {
            $this->line('   ⚠️  Analyzers in dont_report: '.count($baselineData['dont_report']));
        }

        if ($this->option('merge')) {
            $this->line("   🆕 New issues added: {$newIssuesCount}");
        }

        // Said plainly rather than left to the per-analyzer lines above, because a baseline
        // taken while an analyzer was broken is incomplete in a way the file cannot record.
        if ($erroredAnalyzers !== []) {
            $count = count($erroredAnalyzers);
            $noun = $count === 1 ? 'analyzer' : 'analyzers';

            $this->newLine();
            $this->warn(sprintf(
                '⚠️  %d %s could not run (%s). The baseline does not cover %s, and %s will keep '
                .'failing the build until %s run cleanly.',
                $count,
                $noun,
                implode(', ', $erroredAnalyzers),
                $count === 1 ? 'it' : 'them',
                $count === 1 ? 'it' : 'they',
                $count === 1 ? 'it does' : 'they do'
            ));
        }

        if ($incompleteAnalyzers !== []) {
            $count = count($incompleteAnalyzers);
            $noun = $count === 1 ? 'analyzer' : 'analyzers';

            $this->newLine();
            $this->warn(sprintf(
                '⚠️  %d %s did not complete %s check (%s). Nothing was recorded for %s, so '
                .'unless dont_report lists %s, a recurring warning fails the build at fail_on medium or low '
                .'and counts against fail_threshold.',
                $count,
                $noun,
                $count === 1 ? 'its' : 'their',
                implode(', ', $incompleteAnalyzers),
                $count === 1 ? 'it' : 'them',
                $count === 1 ? 'it' : 'them'
            ));
        }

        $this->newLine();
        $this->comment('💡 These issues will be ignored in future analyses when using --baseline flag.');
        $this->comment('💡 To analyze against baseline: php artisan shield:analyze --baseline');

        return self::SUCCESS;
    }

    /**
     * Read the baseline that --merge adds to, or explain why it cannot be merged.
     *
     * Reading an unreadable or undecodable file as empty used to report a merge and then
     * overwrite the file with only the current run, so every earlier entry and dont_report
     * waiver was lost while the command exited 0. Refusing leaves the file as it was.
     *
     * @return array{0: array<string, array<array-key, mixed>>, 1: list<string>}|null
     */
    private function loadBaselineForMerge(string $path): ?array
    {
        $remedy = 'Fix or delete it, or run without --merge to replace it.';

        $content = FileParser::readFile($path);

        if ($content === null) {
            $this->error("❌ The baseline at {$path} could not be read, so it was not merged. {$remedy}");

            return null;
        }

        $decoded = json_decode($content, true);

        if (! is_array($decoded)) {
            $this->error("❌ The baseline at {$path} is not valid JSON or does not hold a JSON object, so it was not merged. {$remedy}");

            return null;
        }

        // A file with content but neither baseline field, such as a JSON list or another
        // tool's config, is not a baseline, and merging would overwrite it with one. An empty
        // object or list holds nothing to lose, so it still merges as an empty baseline.
        if ($decoded !== [] && ! array_key_exists('errors', $decoded) && ! array_key_exists('dont_report', $decoded)) {
            $this->error("❌ The file at {$path} is not a ShieldCI baseline: it has neither an 'errors' nor a 'dont_report' field, so it was not merged. {$remedy}");

            return null;
        }

        foreach (['errors', 'dont_report'] as $key) {
            if (array_key_exists($key, $decoded) && ! is_array($decoded[$key])) {
                $this->error("❌ The baseline at {$path} has a field '{$key}' that is not a list or object, so it was not merged. {$remedy}");

                return null;
            }
        }

        /** @var array<array-key, mixed> $errors */
        $errors = $decoded['errors'] ?? [];
        $baseline = [];

        foreach ($errors as $analyzerId => $entries) {
            // One malformed entry carries no suppressions, so dropping it loses nothing and
            // is safer than refusing a file whose other entries are intact. It used to reach
            // the total_issues count and crash the command after the analysis had run.
            if (! is_array($entries)) {
                $this->warn("⚠️  Dropped the baseline entry for {$analyzerId}: it is not a list of issues, so its old value is discarded. It suppressed nothing.");

                continue;
            }

            $baseline[(string) $analyzerId] = $entries;
        }

        /** @var array<array-key, mixed> $dontReport */
        $dontReport = $decoded['dont_report'] ?? [];

        return [$baseline, array_values(array_filter($dontReport, 'is_string'))];
    }

    /**
     * Generate a unique hash for an issue.
     */
    private function generateHash(Issue $issue): string
    {
        $data = [
            'file' => $issue->location !== null ? $issue->location->file : 'unknown',
            'line' => $issue->location !== null ? $issue->location->line : 0,
            'message' => $issue->message,
        ];

        // Must match AnalyzeCommand::generateIssueHash(). Without the substitute flag a message
        // holding invalid UTF-8 failed to encode and every such issue hashed to the same
        // value, so one baselined issue suppressed all of them. Valid UTF-8 hashes as before.
        return hash('sha256', json_encode($data, JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR));
    }
}
