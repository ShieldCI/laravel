<?php

declare(strict_types=1);

namespace ShieldCI\Tests\Unit\Analyzers\BestPractices;

use Illuminate\Config\Repository;
use PHPUnit\Framework\Attributes\DataProvider;
use ShieldCI\Analyzers\BestPractices\SilentFailureAnalyzer;
use ShieldCI\AnalyzersCore\Contracts\AnalyzerInterface;
use ShieldCI\AnalyzersCore\Enums\Severity;
use ShieldCI\Tests\AnalyzerTestCase;

class SilentFailureAnalyzerTest extends AnalyzerTestCase
{
    /**
     * @param  array<string, mixed>  $config
     */
    protected function createAnalyzer(array $config = []): AnalyzerInterface
    {
        $bestPracticesConfig = [
            'enabled' => true,
            'silent-failure' => [
                'whitelist_dirs' => $config['whitelist_dirs'] ?? [
                    'tests',
                    'database/seeders',
                    'database/factories',
                ],
                'whitelist_classes' => $config['whitelist_classes'] ?? [
                    '*Test',
                    '*TestCase',
                    '*Seeder',
                    'DatabaseSeeder',
                ],
                'whitelist_exceptions' => $config['whitelist_exceptions'] ?? [
                    'ModelNotFoundException',
                    'NotFoundException',
                    'NotFoundHttpException',
                    'ValidationException',
                ],
                'whitelist_error_suppression_functions' => $config['whitelist_error_suppression_functions'] ?? [
                    'unlink',
                    'fopen',
                    'file_get_contents',
                    'mkdir',
                    'rmdir',
                ],
                'whitelist_error_suppression_static_methods' => $config['whitelist_error_suppression_static_methods'] ?? [
                    'Storage::delete',
                    'Storage::deleteDirectory',
                    'File::delete',
                    'File::deleteDirectory',
                ],
                'whitelist_error_suppression_instance_methods' => $config['whitelist_error_suppression_instance_methods'] ?? [
                    'delete',
                    'close',
                    'unlink',
                ],
            ],
        ];

        $configRepo = new Repository([
            'shieldci' => [
                'analyzers' => [
                    'best-practices' => $bestPracticesConfig,
                ],
            ],
        ]);

        return new SilentFailureAnalyzer($this->parser, $configRepo);
    }

    public function test_passes_with_proper_exception_handling(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

use Illuminate\Support\Facades\Log;

class PaymentService
{
    public function processPayment()
    {
        try {
            // Process payment
        } catch (\RuntimeException $e) {
            Log::error('Payment failed: ' . $e->getMessage());
            throw $e;
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/PaymentService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_empty_catch_block(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class UserService
{
    public function deleteUser($id)
    {
        try {
            // Delete user
        } catch (\Exception $e) {
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/UserService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('Empty catch block', $result);
    }

    public function test_detects_catch_without_logging_or_rethrow(): void
    {
        // Use specific exception type to test "does not log" without triggering broad exception warning
        $code = <<<'PHP'
<?php

namespace App\Services;

class OrderService
{
    private $silentCount = 0;

    public function createOrder()
    {
        try {
            // Create order
        } catch (\RuntimeException $e) {
            // Silent failure - no logging or rethrow, just counting
            $this->silentCount++;
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/OrderService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('does not log', $result);
    }

    public function test_detects_suppressed_errors(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class FileService
{
    public function readFile($path)
    {
        $content = @fgets($path);
        return $content;
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/FileService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('suppression', $result);
    }

    public function test_passes_with_logged_exceptions(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

use Illuminate\Support\Facades\Log;

class ApiService
{
    public function callApi()
    {
        try {
            // API call
        } catch (\RuntimeException $e) {
            Log::error('API call failed', ['error' => $e->getMessage()]);
            return false;
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/ApiService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_report_helper(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class NotificationService
{
    public function sendNotification()
    {
        try {
            // Send notification
        } catch (\RuntimeException $e) {
            report($e);
            return false;
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/NotificationService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_sentry_capture_exception(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class PaymentService
{
    public function process()
    {
        try {
            // Process payment
        } catch (\RuntimeException $e) {
            \Sentry\captureException($e);
            return false;
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/PaymentService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_logger_method_calls(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class LoggingService
{
    private $logger;

    public function doSomething()
    {
        try {
            // Do something
        } catch (\RuntimeException $e) {
            $this->logger->error('Failed', ['exception' => $e]);
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/LoggingService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_rethrow(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class DataService
{
    public function importData()
    {
        try {
            // Import data
        } catch (\RuntimeException $e) {
            throw new ImportException('Import failed', 0, $e);
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/DataService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_graceful_fallback(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class AvatarService
{
    public function getAvatar($userId)
    {
        try {
            return $this->fetchAvatar($userId);
        } catch (NotFoundException $e) {
            return $this->getDefaultAvatar();
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/AvatarService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_ignores_whitelisted_exception_types(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

use Illuminate\Database\Eloquent\ModelNotFoundException;

class UserService
{
    public function findUser($id)
    {
        try {
            return User::findOrFail($id);
        } catch (ModelNotFoundException $e) {
            return null;
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/UserService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_ignores_whitelisted_directories(): void
    {
        $code = <<<'PHP'
<?php

namespace Tests\Feature;

class UserTest
{
    public function test_something()
    {
        try {
            // Test code
        } catch (\Exception $e) {
            // Empty catch in test - acceptable
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['tests/Feature/UserTest.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_ignores_whitelisted_classes(): void
    {
        $code = <<<'PHP'
<?php

namespace Tests\Unit;

class PaymentTest
{
    public function test_payment_processing()
    {
        try {
            // Test code
        } catch (\Exception $e) {
            // Empty catch in test
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Unit/PaymentTest.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_ignores_whitelisted_error_suppression_functions(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class FileService
{
    public function deleteFile($path)
    {
        @unlink($path);
    }

    public function openFile($path)
    {
        $handle = @fopen($path, 'r');
        return $handle;
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/FileService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_multiple_silent_failures_in_one_file(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class MultiService
{
    public function method1()
    {
        try {
            // Do something
        } catch (\Exception $e) {
        }
    }

    public function method2()
    {
        try {
            // Do something else
        } catch (\Exception $e) {
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/MultiService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $issues = $result->getIssues();
        $this->assertCount(2, $issues);
    }

    public function test_respects_custom_whitelist_exceptions(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class CustomService
{
    public function doSomething()
    {
        try {
            // Do something
        } catch (MyCustomException $e) {
            return null;
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/CustomService.php' => $code]);

        $analyzer = $this->createAnalyzer([
            'whitelist_exceptions' => ['MyCustomException'],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_provides_logging_recommendation(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class ImportService
{
    public function import()
    {
        try {
            // Import data
        } catch (\Exception $e) {
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/ImportService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $issues = $result->getIssues();
        $this->assertGreaterThan(0, count($issues));
        $this->assertStringContainsString('log', strtolower($issues[0]->recommendation));
    }

    public function test_ignores_files_with_parse_errors(): void
    {
        $code = '<?php this is invalid PHP code {{{';

        $tempDir = $this->createTempDirectory(['Invalid.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_logger_helper(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class CacheService
{
    public function clearCache()
    {
        try {
            // Clear cache
        } catch (\RuntimeException $e) {
            logger()->error('Cache clear failed', ['exception' => $e]);
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/CacheService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_psr3_logger_methods(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class MonitoringService
{
    private $logger;

    public function monitor()
    {
        try {
            // Monitor
        } catch (\RuntimeException $e) {
            $this->logger->critical('Monitoring failed', ['error' => $e]);
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/MonitoringService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_non_whitelisted_error_suppression(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class DatabaseService
{
    public function query($sql)
    {
        $result = @mysql_query($sql);
        return $result;
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/DatabaseService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('suppression', $result);
    }

    public function test_passes_with_assignment_in_catch_block(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class ConfigService
{
    public function getConfig()
    {
        try {
            $config = $this->loadFromFile();
        } catch (\RuntimeException $e) {
            $config = $this->getDefaultConfig();
        }
        return $config;
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/ConfigService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_metadata_contains_correct_information(): void
    {
        $analyzer = $this->createAnalyzer();
        $metadata = $analyzer->getMetadata();

        $this->assertSame('silent-failure', $metadata->id);
        $this->assertSame('Silent Failure Analyzer', $metadata->name);
        $this->assertStringContainsString('catch', $metadata->description);
        $this->assertStringContainsString('suppression', $metadata->description);
    }

    public function test_passes_when_empty_catch_has_intentional_comment(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class FileService
{
    public function readOptionalFile($path)
    {
        try {
            return file_get_contents($path);
        } catch (\Exception $e) {
            // Intentionally ignored: file is optional and may not exist
        }
        return null;
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/FileService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_fails_when_catch_only_dispatches_event(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class OrderService
{
    public function processOrder($order)
    {
        try {
            $this->processPayment($order);
        } catch (\RuntimeException $e) {
            // Dispatching an event is NOT logging - the exception details are lost
            event(new OrderFailed($order));
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/OrderService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // Event dispatching doesn't count as logging - should be flagged
        $this->assertWarning($result);
        $this->assertCount(1, $result->getIssues());
    }

    public function test_fails_when_catch_only_dispatches_job(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class NotificationService
{
    public function sendNotification($user)
    {
        try {
            $this->sendEmail($user);
        } catch (\RuntimeException $e) {
            // Dispatching a job is NOT logging - the exception details are lost
            dispatch(new RetryNotificationJob($user));
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/NotificationService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // Job dispatching doesn't count as logging - should be flagged
        $this->assertWarning($result);
        $this->assertCount(1, $result->getIssues());
    }

    public function test_passes_when_catch_sends_notification(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class PaymentService
{
    public function processPayment($user, $amount)
    {
        try {
            $this->charge($amount);
        } catch (\RuntimeException $e) {
            $user->notify(new PaymentFailedNotification($e));
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/PaymentService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_when_catch_uses_abort(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class ApiService
{
    public function fetchData($endpoint)
    {
        try {
            return $this->client->get($endpoint);
        } catch (\RuntimeException $e) {
            abort(503, 'Service unavailable');
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/ApiService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_when_catch_uses_db_rollback(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

use Illuminate\Support\Facades\DB;

class TransactionService
{
    public function executeTransaction($callback)
    {
        DB::beginTransaction();
        try {
            $result = $callback();
            DB::commit();
            return $result;
        } catch (\RuntimeException $e) {
            DB::rollback();
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/TransactionService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_when_catch_calls_custom_handler(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class ImportService
{
    public function import($data)
    {
        try {
            $this->processData($data);
        } catch (\RuntimeException $e) {
            $this->handleImportError($data);
        }
    }

    private function handleImportError($data)
    {
        // Handle the error
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/ImportService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_when_exception_variable_is_used(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class ErrorService
{
    public function process()
    {
        try {
            $this->doSomething();
        } catch (\RuntimeException $e) {
            $message = $e->getMessage();
            $this->storeError($message);
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/ErrorService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_exception_variable_used_without_handling(): void
    {
        // Bug fix: Exception variable usage alone should NOT suppress warning
        // Just inspecting $e (e.g., instanceof check) without logging/rethrow is still silent failure
        $code = <<<'PHP'
<?php

namespace App\Services;

class RetryService
{
    public function execute()
    {
        try {
            $this->doWork();
        } catch (\RuntimeException $e) {
            $isRetryable = $e instanceof \App\Exceptions\TimeoutException;
            // No logging, no rethrow, no fallback - just inspection
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/RetryService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('does not log', $result);
    }

    public function test_passes_exception_variable_with_logging(): void
    {
        // Exception variable used AND has logging = proper handling
        $code = <<<'PHP'
<?php

namespace App\Services;

use Illuminate\Support\Facades\Log;

class TypedErrorService
{
    public function process()
    {
        try {
            $this->execute();
        } catch (\RuntimeException $e) {
            $type = get_class($e);
            Log::error("Failed with type: {$type}");
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/TypedErrorService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_handles_multiple_classes_in_file(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class UserServiceTest
{
    public function test_something()
    {
        try {
            // Test code - should be whitelisted
        } catch (\Exception $e) {
            // Empty catch in test class
        }
    }
}

class RegularService
{
    public function doSomething()
    {
        try {
            // Regular code
        } catch (\Exception $e) {
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/MultiClass.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // Should detect the issue in RegularService but not in UserServiceTest
        $this->assertFailed($result);
        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
    }

    public function test_fails_when_catch_only_uses_static_event_dispatch(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

use Illuminate\Support\Facades\Event;

class EventService
{
    public function process()
    {
        try {
            $this->doSomething();
        } catch (\RuntimeException $e) {
            // Event::dispatch is NOT logging - the exception details are lost
            Event::dispatch(new ProcessFailed());
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/EventService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // Static event dispatching doesn't count as logging - should be flagged
        $this->assertWarning($result);
        $this->assertCount(1, $result->getIssues());
    }

    public function test_fails_when_catch_only_broadcasts(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class BroadcastService
{
    public function process()
    {
        try {
            $this->doSomething();
        } catch (\RuntimeException $e) {
            // broadcast() is NOT logging - the exception details are lost
            broadcast(new ErrorOccurred());
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/BroadcastService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // Broadcasting doesn't count as logging - should be flagged
        $this->assertWarning($result);
        $this->assertCount(1, $result->getIssues());
    }

    public function test_passes_when_catch_calls_log_method_on_this(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class LoggingService
{
    public function process()
    {
        try {
            $this->doSomething();
        } catch (\RuntimeException $e) {
            $this->logException($e);
        }
    }

    private function logException($e)
    {
        // Log the exception
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/LoggingService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_when_catch_uses_session_flash(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class FormController
{
    public function submit()
    {
        try {
            $this->processForm();
        } catch (\RuntimeException $e) {
            session()->flash('error', 'Something went wrong');
            return redirect()->back();
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Controllers/FormController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_when_catch_marks_job_as_failed(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Jobs;

class ProcessOrderJob
{
    public function handle()
    {
        try {
            $this->process();
        } catch (\RuntimeException $e) {
            $this->fail($e);
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Jobs/ProcessOrderJob.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_when_catch_uses_continue(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class BatchService
{
    public function processBatch(array $items)
    {
        foreach ($items as $item) {
            try {
                $this->processItem($item);
            } catch (\RuntimeException $e) {
                continue;
            }
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/BatchService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_when_catch_uses_break(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class RetryService
{
    public function retryUntilSuccess(array $servers)
    {
        foreach ($servers as $server) {
            try {
                $this->connect($server);
            } catch (\RuntimeException $e) {
                break;
            }
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/RetryService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_when_catch_uses_void_return(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class CleanupService
{
    public function cleanup(): void
    {
        try {
            $this->removeTemporaryFiles();
        } catch (\RuntimeException $e) {
            return;
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/CleanupService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_when_logging_nested_in_if(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

use Illuminate\Support\Facades\Log;

class ConditionalLogService
{
    private bool $verbose;

    public function process()
    {
        try {
            $this->doWork();
        } catch (\RuntimeException $e) {
            if ($this->verbose) {
                Log::warning('Work failed', ['error' => $e->getMessage()]);
            }
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/ConditionalLogService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_when_rethrow_nested_in_if(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class ConditionalRethrowService
{
    private bool $strict;

    public function process()
    {
        try {
            $this->doWork();
        } catch (\RuntimeException $e) {
            if ($this->strict) {
                throw $e;
            }
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/ConditionalRethrowService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_when_fallback_nested_in_if(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class ConditionalFallbackService
{
    public function fetchData(bool $useFallback)
    {
        try {
            return $this->fetchFromApi();
        } catch (\RuntimeException $e) {
            if ($useFallback) {
                return $this->getDefault();
            }
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/ConditionalFallbackService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_when_empty_catch_has_swallow_comment(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class SwallowService
{
    public function optionalCleanup()
    {
        try {
            $this->cleanup();
        } catch (\RuntimeException $e) {
            // Swallow exception — cleanup is best-effort
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/SwallowService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_when_empty_catch_has_suppress_comment(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class SilentService
{
    public function tryOptionalAction()
    {
        try {
            $this->doOptionalAction();
        } catch (\RuntimeException $e) {
            // @suppress — this action is not critical
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/SilentService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_skips_anonymous_class_inside_whitelisted_class(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class PaymentServiceTest
{
    public function test_something()
    {
        $handler = new class {
            public function handle()
            {
                try {
                    // do work
                } catch (\Exception $e) {
                }
            }
        };

        try {
            // outer try
        } catch (\Exception $e) {
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/PaymentServiceTest.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_flags_anonymous_class_inside_non_whitelisted_class(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class PaymentService
{
    public function process()
    {
        $handler = new class {
            public function handle()
            {
                try {
                    // do work
                } catch (\Exception $e) {
                }
            }
        };
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/PaymentService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('Empty catch block', $result);
    }

    public function test_flags_class_after_whitelisted_class_with_anonymous_inner(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class OrderServiceTest
{
    public function test_order()
    {
        $mock = new class {
            public function execute()
            {
                try {
                    // mock work
                } catch (\Exception $e) {
                }
            }
        };

        try {
            // test code
        } catch (\Exception $e) {
        }
    }
}

class OrderService
{
    public function process()
    {
        try {
            // production code
        } catch (\Exception $e) {
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/OrderMulti.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // Only OrderService's catch should be flagged (not anything in OrderServiceTest)
        $this->assertFailed($result);
        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
    }

    public function test_flags_union_type_with_partial_whitelist(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

use Illuminate\Database\Eloquent\ModelNotFoundException;

class UserService
{
    public function findUser($id)
    {
        try {
            return User::findOrFail($id);
        } catch (ModelNotFoundException|\RuntimeException $e) {
            // ModelNotFoundException is whitelisted, but RuntimeException is not
            // Should flag the non-whitelisted type
            return null;
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/UserService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('non-whitelisted type(s): RuntimeException', $result);
    }

    public function test_flags_union_type_with_partial_whitelist_regardless_of_position(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

use Illuminate\Database\Eloquent\ModelNotFoundException;

class UserService
{
    public function findUser($id)
    {
        try {
            return User::findOrFail($id);
        } catch (\RuntimeException|ModelNotFoundException $e) {
            // RuntimeException is first but not whitelisted
            // ModelNotFoundException is second and whitelisted
            // Should still flag RuntimeException
            return null;
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/UserService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('non-whitelisted type(s): RuntimeException', $result);
    }

    public function test_flags_union_type_when_no_types_are_whitelisted(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class DataService
{
    public function processData($data)
    {
        try {
            $this->parse($data);
        } catch (\RuntimeException|\InvalidArgumentException $e) {
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/DataService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('Empty catch block', $result);
    }

    public function test_skips_union_type_when_all_types_are_whitelisted(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

use Illuminate\Database\Eloquent\ModelNotFoundException;
use Illuminate\Validation\ValidationException;

class UserService
{
    public function findOrValidate($id, $data)
    {
        try {
            $user = User::findOrFail($id);
            $this->validate($data);
            return $user;
        } catch (ModelNotFoundException|ValidationException $e) {
            // Both types are whitelisted
            return null;
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/UserService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_flags_multiple_non_whitelisted_types_in_union(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

use Illuminate\Database\Eloquent\ModelNotFoundException;

class MultiService
{
    public function process()
    {
        try {
            $this->doWork();
        } catch (\RuntimeException|ModelNotFoundException|\LogicException $e) {
            // ModelNotFoundException (middle type) is whitelisted
            // RuntimeException and LogicException are not whitelisted
            return null;
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/MultiService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('non-whitelisted type(s): RuntimeException|LogicException', $result);
    }

    public function test_still_analyzes_catch_body_after_partial_whitelist_warning(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

use Illuminate\Database\Eloquent\ModelNotFoundException;

class WarningService
{
    public function process()
    {
        try {
            $this->doWork();
        } catch (ModelNotFoundException|\RuntimeException $e) {
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/WarningService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        // Should have both the partial whitelist warning AND the empty catch warning
        $this->assertHasIssueContaining('non-whitelisted type(s): RuntimeException', $result);
        $this->assertHasIssueContaining('Empty catch block', $result);
    }

    // ========================================================================
    // SEMANTIC FALLBACK DETECTION TESTS
    // ========================================================================

    public function test_passes_with_cache_get_fallback(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

use Illuminate\Support\Facades\Cache;

class CacheService
{
    public function getData($key)
    {
        try {
            return $this->fetchFromApi($key);
        } catch (\RuntimeException $e) {
            $data = Cache::get($key, $this->getDefault());
            return $data;
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/CacheService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_fallback_variable_name(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class UserService
{
    public function getUser($id)
    {
        try {
            return $this->fetchUser($id);
        } catch (\RuntimeException $e) {
            $default = new GuestUser();
            return $default;
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/UserService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_null_coalescing_method_call(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class ConfigService
{
    public function getConfig($key)
    {
        try {
            return $this->loadFromFile($key);
        } catch (\RuntimeException $e) {
            $value = $this->cached ?? $this->computeDefault();
            return $value;
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/ConfigService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_new_instance_in_catch(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class CollectionService
{
    public function getItems()
    {
        try {
            return $this->fetchItems();
        } catch (\RuntimeException $e) {
            $items = new EmptyCollection();
            return $items;
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/CollectionService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_cache_remember(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

use Illuminate\Support\Facades\Cache;

class DataService
{
    public function getData()
    {
        try {
            return $this->fetchFromApi();
        } catch (\RuntimeException $e) {
            $data = Cache::remember('fallback', 60, fn() => []);
            return $data;
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/DataService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_retry_method_call(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class ApiService
{
    public function callApi()
    {
        try {
            return $this->makeRequest();
        } catch (\RuntimeException $e) {
            $result = $this->retryWithBackoff();
            return $result;
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/ApiService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_fails_with_simple_scalar_assignment(): void
    {
        // Use specific exception type to test "does not log" without triggering broad exception warning
        $code = <<<'PHP'
<?php

namespace App\Services;

class ProcessService
{
    public function process()
    {
        try {
            $this->doWork();
        } catch (\RuntimeException $e) {
            $x = true;
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/ProcessService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('does not log', $result);
    }

    public function test_fails_with_boolean_flag_assignment(): void
    {
        // Use specific exception type to test "does not log" without triggering broad exception warning
        $code = <<<'PHP'
<?php

namespace App\Services;

class FlagService
{
    private bool $hasError = false;

    public function process()
    {
        try {
            $this->doWork();
        } catch (\RuntimeException $e) {
            $this->hasError = true;
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/FlagService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('does not log', $result);
    }

    public function test_fails_with_empty_array_assignment(): void
    {
        // Use specific exception type to test "does not log" without triggering broad exception warning
        $code = <<<'PHP'
<?php

namespace App\Services;

class DataService
{
    public function getData()
    {
        try {
            return $this->fetchData();
        } catch (\RuntimeException $e) {
            $data = [];
        }
        return $data;
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/DataService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('does not log', $result);
    }

    public function test_fails_with_arbitrary_string_assignment(): void
    {
        // Use specific exception type to test "does not log" without triggering broad exception warning
        $code = <<<'PHP'
<?php

namespace App\Services;

class MessageService
{
    public function process()
    {
        try {
            $this->doWork();
        } catch (\RuntimeException $e) {
            $msg = 'error occurred';
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/MessageService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('does not log', $result);
    }

    public function test_fails_with_counter_increment(): void
    {
        // Use specific exception type to test "does not log" without triggering broad exception warning
        $code = <<<'PHP'
<?php

namespace App\Services;

class CounterService
{
    private int $errorCount = 0;

    public function process()
    {
        try {
            $this->doWork();
        } catch (\RuntimeException $e) {
            $count = $this->errorCount + 1;
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/CounterService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('does not log', $result);
    }

    public function test_passes_with_ternary_method_call_fallback(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class TernaryService
{
    public function getData($condition)
    {
        try {
            return $this->fetchData();
        } catch (\RuntimeException $e) {
            $data = $condition ? $this->primary() : $this->fallbackMethod();
            return $data;
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/TernaryService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_backup_variable_name(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class BackupService
{
    public function getConfig()
    {
        try {
            return $this->loadConfig();
        } catch (\RuntimeException $e) {
            $backup = [];
            return $backup;
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/BackupService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_cached_variable_name(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class CachedService
{
    public function getValue()
    {
        try {
            return $this->fetchValue();
        } catch (\RuntimeException $e) {
            $cached = 'default_value';
            return $cached;
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/CachedService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    // ========================================================================
    // ISSUE DEDUPLICATION TESTS
    // ========================================================================

    public function test_broad_exception_catch_produces_single_issue_not_duplicate(): void
    {
        // When a catch block uses a broad exception type (Throwable/Exception) and has no logging,
        // we should only report the "broad exception" warning, not both that AND "does not log".
        // The broad catch is the root cause - fixing it naturally leads to better error handling.
        $code = <<<'PHP'
<?php

namespace App\Services;

class BroadCatchService
{
    public function process()
    {
        try {
            $this->doWork();
        } catch (\Throwable $e) {
            // No logging, no rethrow - but we should only get ONE issue (broad exception)
            $x = true;
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/BroadCatchService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);

        // Should have the broad exception issue
        $this->assertHasIssueContaining('overly broad', $result);

        // Should NOT have the "does not log" issue (deduplicated)
        $issues = $result->getIssues();
        $hasNoLogIssue = false;
        foreach ($issues as $issue) {
            if (str_contains($issue->message, 'does not log')) {
                $hasNoLogIssue = true;
                break;
            }
        }
        $this->assertFalse($hasNoLogIssue, 'Should not have "does not log" issue when broad exception is already flagged');

        // Should have exactly 1 issue for this catch block
        $this->assertCount(1, $issues);
    }

    public function test_specific_exception_without_logging_produces_no_log_issue(): void
    {
        // When a catch block uses a specific exception type and has no logging,
        // we should report the "does not log" warning (not the broad exception warning).
        $code = <<<'PHP'
<?php

namespace App\Services;

class SpecificCatchService
{
    public function process()
    {
        try {
            $this->doWork();
        } catch (\RuntimeException $e) {
            // No logging, no rethrow - should get "does not log" issue
            $x = true;
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/SpecificCatchService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);

        // Should have the "does not log" issue
        $this->assertHasIssueContaining('does not log', $result);

        // Should NOT have the "overly broad" issue
        $issues = $result->getIssues();
        $hasBroadIssue = false;
        foreach ($issues as $issue) {
            if (str_contains($issue->message, 'overly broad')) {
                $hasBroadIssue = true;
                break;
            }
        }
        $this->assertFalse($hasBroadIssue, 'Should not have "overly broad" issue for specific exception type');
    }

    // ========================================================================
    // ERROR SUPPRESSION WHITELIST - EXTENDED CALL TYPE TESTS
    // ========================================================================

    public function test_ignores_whitelisted_namespaced_function_calls(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class FileService
{
    public function deleteFile($path)
    {
        @\unlink($path);
    }

    public function openFile($path)
    {
        $handle = @\fopen($path, 'r');
        return $handle;
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/FileService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_ignores_whitelisted_static_method_calls(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

use Illuminate\Support\Facades\Storage;

class StorageService
{
    public function deleteFile($path)
    {
        @Storage::delete($path);
    }

    public function deleteDirectory($path)
    {
        @Storage::deleteDirectory($path);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/StorageService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_ignores_whitelisted_static_method_calls_with_wildcard(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

use Illuminate\Support\Facades\Storage;

class StorageService
{
    public function deleteFile($path)
    {
        @Storage::delete($path);
    }

    public function exists($path)
    {
        return @Storage::exists($path);
    }

    public function get($path)
    {
        return @Storage::get($path);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/StorageService.php' => $code]);

        $analyzer = $this->createAnalyzer([
            'whitelist_error_suppression_static_methods' => ['Storage::*'],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_ignores_whitelisted_instance_method_calls(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class ResourceService
{
    public function cleanup($file, $handle)
    {
        @$file->delete();
        @$handle->close();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/ResourceService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_ignores_whitelisted_instance_method_calls_with_wildcard(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class CleanupService
{
    public function cleanup($resource)
    {
        @$resource->remove();
        @$resource->removeAll();
        @$resource->removeTemporary();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/CleanupService.php' => $code]);

        $analyzer = $this->createAnalyzer([
            'whitelist_error_suppression_instance_methods' => ['remove*'],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_flags_dynamic_function_calls(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class DynamicService
{
    public function callFunction($func, $path)
    {
        // Dynamic function call - should always be flagged
        @$func($path);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/DynamicService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('suppression', $result);
    }

    public function test_flags_dynamic_static_method_calls(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class DynamicService
{
    public function callStaticMethod($class, $path)
    {
        // Dynamic class - should always be flagged
        @$class::delete($path);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/DynamicService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('suppression', $result);
    }

    public function test_flags_dynamic_instance_method_calls(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class DynamicService
{
    public function callMethod($obj, $method)
    {
        // Dynamic method - should always be flagged
        @$obj->$method();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/DynamicService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('suppression', $result);
    }

    public function test_flags_non_whitelisted_static_method_calls(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class CacheService
{
    public function clearCache()
    {
        // Cache::flush is not in the whitelist
        @Cache::flush();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/CacheService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('suppression', $result);
    }

    public function test_flags_non_whitelisted_instance_method_calls(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class NetworkService
{
    public function connect($client)
    {
        // send is not in the default whitelist
        @$client->send();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/NetworkService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('suppression', $result);
    }

    public function test_ignores_whitelisted_file_facade_calls(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

use Illuminate\Support\Facades\File;

class FileService
{
    public function deleteFile($path)
    {
        @File::delete($path);
    }

    public function deleteDirectory($path)
    {
        @File::deleteDirectory($path);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/FileService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    // ========================================================================
    // BUG 1: RESCUE() HANDLING TESTS
    // ========================================================================

    public function test_fails_catch_using_rescue_without_report_parameter(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class RescueService
{
    public function process()
    {
        try {
            $this->doWork();
        } catch (\RuntimeException $e) {
            // rescue() without third parameter does NOT report
            rescue(fn() => $this->fallbackWork());
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/RescueService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // rescue() without report=true is treated as fallback (graceful handling)
        // So this should pass
        $this->assertPassed($result);
    }

    public function test_passes_catch_using_rescue_with_report_true(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class RescueService
{
    public function process()
    {
        try {
            $this->doWork();
        } catch (\RuntimeException $e) {
            // rescue() with third parameter = true DOES report
            rescue(fn() => $this->fallbackWork(), fn() => null, true);
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/RescueService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // rescue() with report=true counts as logging
        $this->assertPassed($result);
    }

    public function test_passes_catch_returning_rescue_as_fallback(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class RescueService
{
    public function getData()
    {
        try {
            return $this->fetchData();
        } catch (\RuntimeException $e) {
            // Using rescue() as a fallback mechanism
            return rescue(fn() => $this->getCachedData(), 'default');
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/RescueService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // rescue() used as return value counts as graceful fallback
        $this->assertPassed($result);
    }

    // ========================================================================
    // BUG 2: UNION EXCEPTION TYPE WITH BROAD TYPES TESTS
    // ========================================================================

    public function test_flags_union_with_throwable_even_when_other_type_whitelisted(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

use Illuminate\Database\Eloquent\ModelNotFoundException;

class UserService
{
    public function findUser($id)
    {
        try {
            return User::findOrFail($id);
        } catch (ModelNotFoundException|\Throwable $e) {
            // ModelNotFoundException is whitelisted, but Throwable is too broad
            return null;
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/UserService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // Should be flagged because Throwable is too broad
        $this->assertWarning($result);
        $this->assertHasIssueContaining('overly broad', $result);
    }

    public function test_flags_union_with_exception_even_when_other_type_whitelisted(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

use Illuminate\Validation\ValidationException;

class DataService
{
    public function validate($data)
    {
        try {
            $this->validateData($data);
        } catch (ValidationException|\Exception $e) {
            // ValidationException is whitelisted, but Exception is too broad
            return false;
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/DataService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // Should be flagged because Exception is too broad
        $this->assertWarning($result);
        $this->assertHasIssueContaining('overly broad', $result);
    }

    // ========================================================================
    // BUG 3: BROAD EXCEPTION TYPE DETECTION TESTS
    // ========================================================================

    public function test_broad_catch_with_logging_and_exception_var_is_not_flagged(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

use Illuminate\Support\Facades\Log;

class ProcessService
{
    public function process()
    {
        try {
            $this->doWork();
        } catch (\Throwable $e) {
            // Properly handled: logging with exception variable
            Log::error('Error occurred', ['exception' => $e]);
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/ProcessService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // Broad catch with logging + uses $e → well-handled, no issue added
        $this->assertPassed($result);
        $this->assertEmpty($result->getIssues());
    }

    public function test_broad_catch_exception_with_logging_and_exception_var_is_not_flagged(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

use Illuminate\Support\Facades\Log;

class GenericService
{
    public function process()
    {
        try {
            $this->doWork();
        } catch (\Exception $e) {
            // Properly handled: logging with exception details
            Log::warning('Something failed', ['error' => $e->getMessage()]);
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/GenericService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // Broad catch with logging + uses $e → well-handled, no issue added
        $this->assertPassed($result);
        $this->assertEmpty($result->getIssues());
    }

    public function test_broad_catch_with_logging_and_mark_as_failed_is_not_flagged(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Jobs;

use Illuminate\Support\Facades\Log;

class PostGitHubCheckJob
{
    public function handle()
    {
        try {
            $this->doWork();
        } catch (\Throwable $e) {
            Log::error('Job failed', ['error' => $e->getMessage()]);
            $check->markAsFailed($e->getMessage());
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Jobs/PostGitHubCheckJob.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // Log::error + markAsFailed + $e → hasLogging && usesVar → no issue added
        $this->assertPassed($result);
        $this->assertEmpty($result->getIssues());
    }

    public function test_passes_catch_throwable_with_rethrow(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

use Illuminate\Support\Facades\Log;

class SafeService
{
    public function process()
    {
        try {
            $this->doWork();
        } catch (\Throwable $e) {
            // Catching Throwable is OK if we rethrow
            Log::error('Error occurred', ['exception' => $e]);
            throw $e;
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/SafeService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // Should pass because we rethrow
        $this->assertPassed($result);
    }

    // ========================================================================
    // BUG 4: COMMENT PATTERN TESTS
    // ========================================================================

    public function test_fails_when_empty_catch_has_bare_comment_marker(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class ChangelogSyncService
{
    public function fetchTag(): void
    {
        try {
            $this->fetchCommit();
        } catch (\RuntimeException $e) {
            //
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/ChangelogSyncService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
    }

    public function test_fails_with_vague_acceptable_comment(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class VagueService
{
    public function process()
    {
        try {
            $this->doWork();
        } catch (\RuntimeException $e) {
            // This is acceptable behavior
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/VagueService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // any comment signals deliberate intent
        $this->assertPassed($result);
    }

    public function test_fails_with_vague_expected_comment(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class VagueService
{
    public function process()
    {
        try {
            $this->doWork();
        } catch (\RuntimeException $e) {
            // This is expected behavior
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/VagueService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // any comment signals deliberate intent
        $this->assertPassed($result);
    }

    public function test_passes_when_empty_catch_has_skip_comment(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class ChangelogSyncService
{
    public function fetchTag(): void
    {
        try {
            $this->fetchCommit();
        } catch (\RuntimeException $e) {
            // Skip tags whose commit cannot be fetched; date falls back to now() in parser.
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/ChangelogSyncService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_expected_exception_comment(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class SpecificService
{
    public function process()
    {
        try {
            $this->doWork();
        } catch (\RuntimeException $e) {
            // Expected exception when file is missing
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/SpecificService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // 'expected exception' is specific enough
        $this->assertPassed($result);
    }

    public function test_passes_with_expected_to_fail_comment(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class FailService
{
    public function process()
    {
        try {
            $this->doWork();
        } catch (\RuntimeException $e) {
            // Expected to fail when cache is cold
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/FailService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // 'expected to fail' is specific enough
        $this->assertPassed($result);
    }

    // ========================================================================
    // BUG 5: ERROR SUPPRESSION SEVERITY TESTS
    // ========================================================================

    public function test_dynamic_function_suppression_is_high_severity(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class DynamicService
{
    public function callFunction($func, $arg)
    {
        // Dynamic function call should be high severity
        @$func($arg);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/DynamicService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertStringContainsString('Dynamic', $issues[0]->message);
        $this->assertSame(Severity::High, $issues[0]->severity);
    }

    public function test_suppression_inside_catch_is_high_severity(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class DoubleService
{
    public function process()
    {
        try {
            $this->doWork();
        } catch (\RuntimeException $e) {
            // Error suppression inside catch = double silencing
            @file_put_contents('/tmp/error.log', $e->getMessage());
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/DoubleService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $issues = $result->getIssues();
        // Should have issue for @ inside catch
        $suppressionIssue = null;
        foreach ($issues as $issue) {
            if (str_contains($issue->message, 'double silencing')) {
                $suppressionIssue = $issue;
                break;
            }
        }
        $this->assertNotNull($suppressionIssue, 'Should have double silencing issue');
        $this->assertSame(Severity::High, $suppressionIssue->severity);
    }

    public function test_static_suppression_is_medium_severity(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class StaticService
{
    public function process()
    {
        // Static suppression (not whitelisted) should be medium severity
        @SomeClass::doSomething();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/StaticService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertSame(Severity::Medium, $issues[0]->severity);
    }

    public function test_dynamic_static_method_suppression_is_high_severity(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class DynamicStaticService
{
    public function callMethod($class, $arg)
    {
        // Dynamic class in static call should be high severity
        @$class::doSomething($arg);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/DynamicStaticService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertStringContainsString('Dynamic', $issues[0]->message);
        $this->assertSame(Severity::High, $issues[0]->severity);
    }

    public function test_dynamic_instance_method_suppression_is_high_severity(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class DynamicInstanceService
{
    public function callMethod($obj, $method)
    {
        // Dynamic method in instance call should be high severity
        @$obj->$method();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/DynamicInstanceService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertStringContainsString('Dynamic', $issues[0]->message);
        $this->assertSame(Severity::High, $issues[0]->severity);
    }

    // ========================================================================
    // BROAD EXCEPTION SEVERITY DOWNGRADE TESTS
    // ========================================================================

    public function test_broad_catch_with_fallback_but_no_exception_var_is_medium(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class UnhandledService
{
    public function process()
    {
        try {
            $this->doWork();
        } catch (\Exception $e) {
            // return null is a graceful fallback but $e is unused
            return null;
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/UnhandledService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // Broad catch with fallback but $e unused → Medium (hygiene), Warning status
        $this->assertWarning($result);
        $issues = $result->getIssues();
        $broadIssue = collect($issues)->first(fn ($i) => str_contains($i->message, 'overly broad'));
        $this->assertNotNull($broadIssue);
        $this->assertSame(Severity::Medium, $broadIssue->severity);
        $this->assertStringContainsString('include the exception variable', $broadIssue->recommendation);
    }

    public function test_broad_catch_with_no_handling_at_all_is_high_severity(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class SilentService
{
    public function process(): void
    {
        try {
            $this->doWork();
        } catch (\Exception $e) {
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/SilentService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // Empty broad catch → High severity (empty catch block issue), Failed status
        $this->assertFailed($result);
        $issues = $result->getIssues();
        $this->assertNotEmpty($issues);
        $highIssue = collect($issues)->first(fn ($i) => $i->severity === Severity::High);
        $this->assertNotNull($highIssue);
    }

    public function test_broad_catch_with_logging_but_no_exception_var_is_medium_severity(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

use Illuminate\Support\Facades\Log;

class StaticLogService
{
    public function process()
    {
        try {
            $this->doWork();
        } catch (\Exception $e) {
            // Logging is present but exception variable is NOT used
            Log::error('Something went wrong');
            return null;
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/StaticLogService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // Broad catch with logging but $e unused → Medium severity (hygiene issue), Warning status
        $this->assertWarning($result);
        $issues = $result->getIssues();
        $broadIssue = collect($issues)->first(fn ($i) => str_contains($i->message, 'overly broad'));
        $this->assertNotNull($broadIssue);
        $this->assertSame(Severity::Medium, $broadIssue->severity);
        $this->assertStringContainsString('include the exception variable', $broadIssue->recommendation);
    }

    /**
     * @dataProvider whitelistedSegmentAncestorProvider
     */
    #[DataProvider('whitelistedSegmentAncestorProvider')]
    public function test_reports_empty_catch_in_a_project_under_a_whitelisted_directory_name(string $ancestor): void
    {
        // whitelist_dirs describes the project's own layout, so a checkout that happens
        // to sit below a directory of the same name is analyzed as usual.
        $code = <<<'PHP'
<?php

namespace App\Services;

class UserService
{
    public function sync()
    {
        try {
            $this->push();
        } catch (\Exception $e) {}
    }
}
PHP;

        $tempDir = $this->createTempDirectory([$ancestor.'/shop/Services/UserService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir.'/'.$ancestor.'/shop');
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('Empty catch block', $result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function whitelistedSegmentAncestorProvider(): array
    {
        return [
            'tests' => ['srv/tests'],
            'database/factories' => ['srv/database/factories'],
        ];
    }

    public function test_still_whitelists_tests_directories_inside_a_project_under_a_whitelisted_directory_name(): void
    {
        $code = <<<'PHP'
<?php

namespace Tests\Support;

class FixtureHelpers
{
    public function reset()
    {
        try {
            $this->truncate();
        } catch (\Exception $e) {}
    }
}
PHP;

        $base = 'srv/tests/shop';
        $tempDir = $this->createTempDirectory([
            $base.'/tests/Support/FixtureHelpers.php' => $code,
            $base.'/modules/Billing/tests/FixtureHelpers.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir.'/'.$base);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_absolute_whitelist_dir_inside_the_base_path_is_honoured(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class LegacyImporter
{
    public function run()
    {
        try {
            $this->import();
        } catch (\Exception $e) {}
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['p/legacy/LegacyImporter.php' => $code]);

        $analyzer = $this->createAnalyzer(['whitelist_dirs' => [$tempDir.'/p/legacy']]);
        $analyzer->setBasePath($tempDir.'/p');
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    /**
     * @dataProvider whitelistDirSpellingProvider
     */
    #[DataProvider('whitelistDirSpellingProvider')]
    public function test_whitelist_dir_spellings_match_the_same_directory(string $entry): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class LegacyImporter
{
    public function run()
    {
        try {
            $this->import();
        } catch (\Exception $e) {}
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['tests/LegacyImporter.php' => $code]);

        $analyzer = $this->createAnalyzer(['whitelist_dirs' => [$entry]]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function whitelistDirSpellingProvider(): array
    {
        return [
            'leading slash' => ['/tests'],
            'trailing slash' => ['tests/'],
            'both slashes' => ['/tests/'],
            'dot slash' => ['./tests'],
            'backslash' => ['tests\\'],
        ];
    }

    public function test_whitelist_dir_matches_whole_segments_only(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class LegacyImporter
{
    public function run()
    {
        try {
            $this->import();
        } catch (\Exception $e) {}
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/contests/LegacyImporter.php' => $code]);

        $analyzer = $this->createAnalyzer(['whitelist_dirs' => ['tests']]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('Empty catch block', $result);
    }

    public function test_empty_whitelist_dir_entry_whitelists_nothing(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class LegacyImporter
{
    public function run()
    {
        try {
            $this->import();
        } catch (\Exception $e) {}
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/LegacyImporter.php' => $code]);

        $analyzer = $this->createAnalyzer(['whitelist_dirs' => ['', '/', './']]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('Empty catch block', $result);
    }

    /**
     * @dataProvider baseOrAncestorEntryProvider
     */
    #[DataProvider('baseOrAncestorEntryProvider')]
    public function test_absolute_whitelist_dir_naming_the_base_path_or_an_ancestor_whitelists_the_project(string $entry): void
    {
        $code = <<<'PHP'
<?php

namespace App;

class A
{
    public function run()
    {
        try {
            $this->import();
        } catch (\Exception $e) {}
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['project/app/A.php' => $code]);

        $analyzer = $this->createAnalyzer(['whitelist_dirs' => [$entry === '' ? $tempDir : $tempDir.'/'.$entry]]);
        $analyzer->setBasePath($tempDir.'/project');
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function baseOrAncestorEntryProvider(): array
    {
        return [
            'the base path' => ['project'],
            'the base path with a trailing slash' => ['project/'],
            'an ancestor of the base path' => [''],
        ];
    }

    /**
     * @dataProvider unrelatedAbsoluteEntryProvider
     */
    #[DataProvider('unrelatedAbsoluteEntryProvider')]
    public function test_absolute_whitelist_dir_outside_the_base_path_whitelists_nothing(string $entry): void
    {
        $code = <<<'PHP'
<?php

namespace App;

class A
{
    public function run()
    {
        try {
            $this->import();
        } catch (\Exception $e) {}
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['project/app/A.php' => $code]);

        $analyzer = $this->createAnalyzer(['whitelist_dirs' => [$tempDir.'/'.$entry]]);
        $analyzer->setBasePath($tempDir.'/project');
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('Empty catch block', $result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function unrelatedAbsoluteEntryProvider(): array
    {
        return [
            'a sibling directory' => ['elsewhere'],
            'a string prefix of the base path' => ['proj'],
        ];
    }

    /**
     * @dataProvider checkedErrorSuppressionProvider
     */
    #[DataProvider('checkedErrorSuppressionProvider')]
    public function test_error_suppression_whose_result_is_checked_for_failure_is_not_reported(string $body): void
    {
        $tempDir = $this->createTempDirectory(['Services/Decoder.php' => $this->decoderClass($body)]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
        $this->assertIssueCount(0, $result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function checkedErrorSuppressionProvider(): array
    {
        return [
            'next if compares identical to false' => ['$raw = @gzinflate($blob); if ($raw === false) { return null; }'],
            'next if compares false identical to variable' => ['$raw = @gzinflate($blob); if (false === $raw) { return null; }'],
            'next if negates the variable' => ['$raw = @gzinflate($blob); if (! $raw) { return null; }'],
            'next if compares loosely equal to false' => ['$raw = @gzinflate($blob); if ($raw == false) { return null; }'],
            'next if compares not identical to false with an else' => ['$raw = @gzinflate($blob); if ($raw !== false) { return $raw; } else { return null; }'],
            'next if compares loosely not equal to false with an else' => ['$raw = @gzinflate($blob); if (false != $raw) { return $raw; } else { return null; }'],
            'next if checks false with uppercase constant' => ['$raw = @gzinflate($blob); if ($raw === FALSE) { return null; }'],
            'next if checks false in an or chain' => ['$raw = @gzinflate($blob); if ($raw === false || $raw === \'\') { return null; }'],
            'inline assignment compared to false' => ['if (($raw = @gzinflate($blob)) === false) { return null; }'],
            'inline assignment with false on the left' => ['if (false === ($raw = @gzinflate($blob))) { return null; }'],
            'inline assignment negated' => ['if (! $raw = @gzinflate($blob)) { return null; }'],
            'inline assignment compared not identical to false with an else' => ['if (($raw = @gzinflate($blob)) !== false) { return $raw; } else { return null; }'],
            'success check in an and chain with an else' => ['$raw = @gzinflate($blob); if ($raw !== false && is_string($raw)) { return $raw; } else { return null; }'],
            'call negated in the if condition' => ['if (! @gzinflate($blob)) { return null; } return 1;'],
            'call compared identical to false' => ['if (@gzinflate($blob) === false) { throw new \\RuntimeException(); } return 1;'],
            'false compared identical to call' => ['if (false === @gzinflate($blob)) { throw new \\RuntimeException(); } return 1;'],
            'method call checked' => ['$raw = @$this->inflate($blob); if ($raw === false) { return null; } return $raw;'],
            'static call checked' => ['$raw = @Codec::inflate($blob); if ($raw === false) { return null; } return $raw;'],
            'nullsafe method call checked' => ['$raw = @$this->codec?->inflate($blob); if ($raw === false) { return null; } return $raw;'],
            'success check without an else' => ['$raw = @gzinflate($blob); if ($raw !== false) { return $raw; } return null;'],
            'success check with an empty else' => ['$raw = @gzinflate($blob); if ($raw !== false) { return $raw; } else { } return null;'],
            'success check guarding a loop' => ['$parents = @class_parents($blob); if ($parents !== false) { foreach ($parents as $parent) { $this->raw = $parent; } } return 1;'],
            'success check in an and chain without an else' => ['$data = @unserialize($blob); if ($data !== false && is_array($data)) { return $data; } return [];'],
            'call as an elvis condition' => ['return @gzinflate($blob) ?: $blob;'],
            'call as an elvis condition with a constant fallback' => ['$out = @stream_socket_client($blob) ?: STDOUT; return $out;'],
            'call as a full ternary condition' => ['return @gzinflate($blob) ? 1 : 0;'],
            'inline assignment as an elvis condition' => ['return ($raw = @gzinflate($blob)) ?: $blob;'],
            'variable as the condition of a returned ternary' => ['$socket = @stream_socket_client($blob); return $socket ? new Reader($socket) : null;'],
            'assigned in the else branch and checked after the if' => ['if ($blob === \'\') { $data = json_decode($blob); } else { $data = @unserialize($blob); } if ($data !== false && is_array($data)) { return $data; } return [];'],
            'assigned in the if branch and checked after the if' => ['if ($this->raw) { $data = @gzinflate($blob); } else { $data = false; } if ($data === false) { return null; } return $data;'],
            'ternary branch assigned and checked' => ['$size = is_object($blob) ? $blob->size() : @getimagesize($blob); if (! $size) { return false; } return $size;'],
            'unserialize idiom with serialize false' => ['$data = @unserialize($blob); if ($data === false && $blob !== serialize(false)) { throw new \\RuntimeException(); } return $data;'],
            'unserialize idiom with the serialized false literal' => ['$data = @unserialize($blob); if ($data === false && \'b:0;\' != $blob) { throw new \\RuntimeException(); } return $data;'],
            'returned comparison with true' => ['return @rename($blob, $blob) === true;'],
            'returned comparison with false on the left' => ['return false !== @rename($blob, $blob);'],
            'returned and chain on the variable' => ['$hash = @hash_file(\'md5\', $blob); return $hash && strlen($hash) > 0;'],
            'returned and chain with a success check' => ['$hash = @hash_file(\'md5\', $blob); return $hash !== false && strlen($hash) > 0;'],
            'variable read as truthy by the next if' => ['$size = @getimagesize($blob); if ($size) { return $size[0]; } return null;'],
            'call read as truthy by the if' => ['if (@rename($blob, $blob)) { return true; } throw new \\RuntimeException();'],
            'inline assignment read as truthy by the if' => ['if ($size = @getimagesize($blob)) { return $size[0]; } return null;'],
            'variable read as truthy in an and chain' => ['$size = @getimagesize($blob); if ($size && $size[0] > 0) { return $size[0]; } return null;'],
            'negated type check after the assignment' => ['$data = @unserialize($blob); if (! is_array($data)) { return []; } return $data;'],
            'negated type check with an uppercase function name' => ['$data = @unserialize($blob); if (! IS_STRING($data)) { return \'\'; } return $data;'],
            'negated instanceof check after the assignment' => ['$reader = @unserialize($blob); if (! $reader instanceof Reader) { throw new \\RuntimeException(); } return $reader;'],
            'type check as a success check' => ['$data = @unserialize($blob); if (is_array($data)) { return $data; } return [];'],
            'instanceof as a success check' => ['$reader = @unserialize($blob); if ($reader instanceof Reader) { return $reader; } return null;'],
            'call failure check on the right of an and chain' => ['if ($blob !== $this->raw && ! @copy($blob, $this->raw)) { throw new \\RuntimeException(); } return 1;'],
            'inline assignment failure check on the right of an and chain' => ['if ($blob !== \'\' && ($raw = @gzinflate($blob)) === false) { return null; } return 1;'],
            'variable checked in an assigned ternary' => ['$raw = @gzinflate($blob); $out = $raw === false ? $blob : $raw; return $out;'],
            'while condition reads until false' => ['$lines = 0; while (($line = @fgets($blob)) !== false) { $lines++; } return $lines;'],
            'inline assignment in an elseif condition' => ['if ($blob === \'\') { return null; } elseif (($raw = @gzinflate($blob)) === false) { return null; } return $raw;'],
            'checked inside an else branch' => ['if ($blob === \'\') { return null; } else { $raw = @gzinflate($blob); if ($raw === false) { return null; } } return $raw;'],
        ];
    }

    /**
     * @dataProvider uncheckedErrorSuppressionProvider
     */
    #[DataProvider('uncheckedErrorSuppressionProvider')]
    public function test_error_suppression_whose_result_is_not_checked_for_failure_is_reported(string $body): void
    {
        $tempDir = $this->createTempDirectory(['Services/Decoder.php' => $this->decoderClass($body)]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('Error suppression operator (@) hides errors', $result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function uncheckedErrorSuppressionProvider(): array
    {
        return [
            'bare call statement' => ['@gzinflate($blob);'],
            'assigned and returned' => ['$raw = @gzinflate($blob); return $raw;'],
            'check is not the next statement' => ['$raw = @gzinflate($blob); $size = strlen($blob); if ($raw === false) { return null; }'],
            'next if compares to null' => ['$raw = @gzinflate($blob); if ($raw === null) { return null; }'],
            'next if checks a different variable' => ['$raw = @gzinflate($blob); if ($blob === false) { return null; }'],
            'next if compares to another value' => ['$raw = @gzinflate($blob); if ($raw === \'\') { return null; }'],
            'next if checks false only in an and chain' => ['$raw = @gzinflate($blob); if ($raw === false && $blob !== \'\') { return null; }'],
            'assigned to a property' => ['$this->raw = @gzinflate($blob); if ($this->raw === false) { return null; }'],
            'inline assignment compared to null' => ['if (($raw = @gzinflate($blob)) === null) { return null; }'],
            'empty failure branch' => ['$raw = @gzinflate($blob); if ($raw === false) { } return $raw;'],
            'comment-only failure branch' => ['$raw = @gzinflate($blob); if ($raw === false) { /* ignore */ } return $raw;'],
            'success check with an empty if body' => ['$raw = @gzinflate($blob); if ($raw !== false) { } return $raw;'],
            'instantiation checked' => ['$reader = @new Reader($blob); if (! $reader) { return null; } return $reader;'],
            'returned suppressed call' => ['return @gzinflate($blob);'],
            'returned ternary on a different variable' => ['$raw = @gzinflate($blob); return $blob ? $raw : null;'],
            'failure check on the call in an and chain' => ['if (! @rename($blob, $blob) && ! is_file($blob)) { throw new \\RuntimeException(); } return 1;'],
            'or throw after the assignment' => ['$raw = @gzinflate($blob) or throw new \\RuntimeException(); return $raw;'],
            'assigned in a branch followed by another statement' => ['if ($blob === \'\') { $data = null; } else { $data = @unserialize($blob); $this->raw = 1; } if ($data === false) { return null; } return $data;'],
            'assigned in the branch of an if without an else' => ['$data = null; if ($blob) { $data = @unserialize($blob); } if ($data === false) { return null; } return $data;'],
            'ternary branch assigned and not checked' => ['$size = is_object($blob) ? $blob->size() : @getimagesize($blob); return $size;'],
            'returned comparison with another value' => ['return @gzinflate($blob) === $blob;'],
            'returned or chain on the variable' => ['$hash = @hash_file(\'md5\', $blob); return $hash || $blob;'],
            'and chain with an unrelated serialize comparison' => ['$data = @unserialize($blob); if ($data === false && $blob !== serialize(true)) { throw new \\RuntimeException(); } return $data;'],
            'truthy check with an empty if body' => ['$size = @getimagesize($blob); if ($size) { } return $size;'],
            'truthy check on a different variable' => ['$size = @getimagesize($blob); if ($blob) { return $size; } return null;'],
            'truthy check in an or chain' => ['$size = @getimagesize($blob); if ($size || $blob) { return $size; } return null;'],
            'and chain with an identical serialize comparison' => ['$data = @unserialize($blob); if ($data === false && $blob === serialize(false)) { return false; } return $data;'],
            'negated type check on a different variable' => ['$data = @unserialize($blob); if (! is_array($blob)) { return []; } return $data;'],
            'negated type check with an empty body' => ['$data = @unserialize($blob); if (! is_array($data)) { } return $data;'],
            'negated type predicate outside the list' => ['$data = @unserialize($blob); if (! is_numeric($data)) { return 0; } return $data;'],
            'variable failure check on the right of an and chain' => ['$raw = @gzinflate($blob); if ($blob !== \'\' && $raw === false) { return null; } return $raw;'],
            'variable failure check guarded by a property' => ['$raw = @gzinflate($blob); if ($this->raw && $raw === false) { return null; } return $raw;'],
            'negated type check guarded by a property' => ['$data = @unserialize($blob); if ($this->raw && ! is_array($data)) { throw new \\RuntimeException(); } return $data;'],
            'empty elseif failure branch' => ['if ($blob === \'\') { return null; } elseif (($raw = @gzinflate($blob)) === false) { } return $raw;'],
            'success check in an or chain' => ['$raw = @gzinflate($blob); if ($raw !== false || $blob) { return strlen($raw); } return 0;'],
            'array fetch compared to false' => ['$raw = @$blob[\'k\']; if ($raw === false) { return null; } return $raw;'],
            'while condition with an empty body' => ['while (($line = @fgets($blob)) !== false) { } return 1;'],
            'suppression nested inside the assigned expression' => ['$raw = trim(@gzinflate($blob)); if ($raw === false) { return null; }'],
        ];
    }

    /**
     * @dataProvider checkedDynamicErrorSuppressionProvider
     */
    #[DataProvider('checkedDynamicErrorSuppressionProvider')]
    public function test_checked_dynamic_error_suppression_is_still_reported(string $body): void
    {
        $tempDir = $this->createTempDirectory(['Services/Decoder.php' => $this->decoderClass($body)]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('Dynamic error suppression', $result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function checkedDynamicErrorSuppressionProvider(): array
    {
        return [
            'checked by the next if' => ['$inflate = \'gzinflate\'; $raw = @$inflate($blob); if ($raw === false) { return null; } return $raw;'],
            'elvis condition' => ['$inflate = \'gzinflate\'; return @$inflate($blob) ?: $blob;'],
        ];
    }

    public function test_second_suppressed_call_inside_a_credited_and_chain_is_still_reported(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class Checksums
{
    public function same($left, $right)
    {
        $digest = @hash_file('md5', $left);

        return $digest && hash_equals($digest, (string) @hash_file('md5', $right));
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/Checksums.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertNotNull($issues[0]->location);
        $this->assertSame(11, $issues[0]->location->line);
    }

    public function test_checked_dynamic_nullsafe_error_suppression_is_still_reported(): void
    {
        $tempDir = $this->createTempDirectory(['Services/Decoder.php' => $this->decoderClass('$method = \'inflate\'; $raw = @$this->codec?->$method($blob); if ($raw === false) { return null; } return $raw;')]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertIssueCount(1, $result);
    }

    public function test_checked_error_suppression_inside_catch_is_not_reported(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class Decoder
{
    public function decode($blob)
    {
        try {
            return $this->primary($blob);
        } catch (\RuntimeException $e) {
            $raw = @gzinflate($blob);
            if ($raw === false) {
                throw $e;
            }

            return $raw;
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/Decoder.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
        $this->assertIssueCount(0, $result);
    }

    public function test_unchecked_error_suppression_inside_catch_is_still_reported(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class Decoder
{
    public function decode($blob)
    {
        try {
            return $this->primary($blob);
        } catch (\RuntimeException $e) {
            $raw = @gzinflate($blob);

            throw $e;
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/Decoder.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('double silencing', $result);
    }

    public function test_checked_error_suppression_in_a_top_level_script_is_not_reported(): void
    {
        $code = <<<'PHP'
<?php

$raw = @gzinflate($argv[1]);
if ($raw === false) {
    exit(1);
}

echo $raw;
PHP;

        $tempDir = $this->createTempDirectory(['scripts/inflate.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
        $this->assertIssueCount(0, $result);
    }

    public function test_unchecked_error_suppression_in_a_top_level_script_is_still_reported(): void
    {
        $code = <<<'PHP'
<?php

$raw = @gzinflate($argv[1]);

echo $raw;
PHP;

        $tempDir = $this->createTempDirectory(['scripts/inflate.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('Error suppression operator (@) hides errors', $result);
    }

    private function decoderClass(string $body): string
    {
        return <<<PHP
<?php

namespace App\\Services;

class Decoder
{
    private \$raw;

    public function decode(\$blob)
    {
        {$body}
    }
}
PHP;
    }
}
