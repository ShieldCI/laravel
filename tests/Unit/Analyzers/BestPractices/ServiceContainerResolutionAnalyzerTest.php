<?php

declare(strict_types=1);

namespace ShieldCI\Tests\Unit\Analyzers\BestPractices;

use Illuminate\Config\Repository;
use PhpParser\Node\ArgPlaceholder;
use ShieldCI\Analyzers\BestPractices\ServiceContainerResolutionAnalyzer;
use ShieldCI\AnalyzersCore\Contracts\AnalyzerInterface;
use ShieldCI\AnalyzersCore\Enums\Severity;
use ShieldCI\Tests\AnalyzerTestCase;

class ServiceContainerResolutionAnalyzerTest extends AnalyzerTestCase
{
    /**
     * @param  array<string, mixed>  $config
     */
    protected function createAnalyzer(array $config = []): AnalyzerInterface
    {
        // Build best-practices config with defaults
        $bestPracticesConfig = [
            'enabled' => true,
            'service-container-resolution' => [
                'whitelist_dirs' => $config['whitelist_dirs'] ?? [
                    'tests',
                    'database/seeders',
                    'database/factories',
                ],
                'whitelist_classes' => $config['whitelist_classes'] ?? [
                    '*Command',
                    '*Seeder',
                    'DatabaseSeeder',
                ],
                'whitelist_methods' => $config['whitelist_methods'] ?? [
                    'environment',
                    'isLocal',
                    'isProduction',
                    'runningInConsole',
                    'runningUnitTests',
                ],
                'whitelist_services' => $config['whitelist_services'] ?? [
                    'config',
                    'request',
                    'log',
                    'cache',
                    'session',
                ],
                'detect_psr_get' => $config['detect_psr_get'] ?? false,
                'detect_manual_instantiation' => $config['detect_manual_instantiation'] ?? false,
                'manual_instantiation_patterns' => $config['manual_instantiation_patterns'] ?? [
                    '*Service',
                    '*Repository',
                ],
                'manual_instantiation_exclude_patterns' => $config['manual_instantiation_exclude_patterns'] ?? [
                    '*DTO',
                    '*Data',
                    '*ValueObject',
                    '*Request',
                    '*Response',
                    '*Entity',
                    '*Model',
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

        return new ServiceContainerResolutionAnalyzer($this->parser, $configRepo);
    }

    public function test_detects_manual_service_resolution(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class OrderProcessor
{
    public function process($orderId)
    {
        $repository = app(OrderRepository::class);
        $payment = resolve(PaymentGateway::class);
        $mailer = App::make('mailer');

        $order = $repository->find($orderId);
        $result = $payment->charge($order);
        $mailer->send(new OrderConfirmation($order));

        return $result;
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/OrderProcessor.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('service resolution', $result);
        $this->assertHasIssueContaining('OrderProcessor::process', $result);
    }

    public function test_passes_with_constructor_injection(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class OrderProcessor
{
    public function __construct(
        private OrderRepository $repository,
        private PaymentGateway $payment,
        private Mailer $mailer
    ) {}

    public function process($orderId)
    {
        $order = $this->repository->find($orderId);
        $result = $this->payment->charge($order);
        $this->mailer->send(new OrderConfirmation($order));

        return $result;
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/OrderProcessor.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_app_make(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class UserService
{
    public function process()
    {
        $repo = app()->make(UserRepository::class);
        return $repo->all();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/UserService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('app()->make()', $result);
    }

    public function test_skips_make_with_runtime_parameters(): void
    {
        // makeWith() always carries a runtime parameters array, making it a
        // container-as-factory call. DI cannot supply per-request args, so it
        // is not a DI smell and must not be flagged.
        $code = <<<'PHP'
<?php

namespace App\Services;

class OrderService
{
    public function create($data)
    {
        $processor = app()->makeWith(OrderProcessor::class, ['data' => $data]);
        return $processor->process();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/OrderService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_app_static_make(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

use Illuminate\Support\Facades\App;

class ProductService
{
    public function fetch()
    {
        $repo = App::make(ProductRepository::class);
        return $repo->all();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/ProductService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('App::make()', $result);
    }

    public function test_detects_resolve_function(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class PaymentService
{
    public function charge()
    {
        $gateway = resolve(PaymentGateway::class);
        return $gateway->charge();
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

        $this->assertFailed($result);
        $this->assertHasIssueContaining('resolve()', $result);
    }

    public function test_detects_container_get_instance(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

use Illuminate\Container\Container;

class CacheService
{
    public function get($key)
    {
        $cache = Container::getInstance()->make(CacheInterface::class);
        return $cache->get($key);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/CacheService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('Container::getInstance()->make()', $result);
    }

    public function test_detects_bind_outside_service_provider(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class UserService
{
    public function setup()
    {
        app()->bind(UserInterface::class, UserRepository::class);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/UserService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('app()->bind()', $result);
        // Should be medium severity for binding
        $issues = $result->getIssues();
        $this->assertSame(Severity::Medium, $issues[0]->severity);
    }

    public function test_detects_singleton_outside_service_provider(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class ConfigService
{
    public function init()
    {
        app()->singleton(Config::class, FileConfig::class);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/ConfigService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('app()->singleton()', $result);
        $issues = $result->getIssues();
        $this->assertSame(Severity::Medium, $issues[0]->severity);
    }

    public function test_service_provider_skips_binding_and_resolution(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Providers;

use Illuminate\Support\ServiceProvider;

class AppServiceProvider extends ServiceProvider
{
    public function register()
    {
        $this->app->bind(UserInterface::class, UserRepository::class);
        $this->app->singleton(Config::class, FileConfig::class);
        $cache = app()->make(CacheInterface::class);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Providers/AppServiceProvider.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // All app() usage in service providers is suppressed — bindings and resolution alike
        $this->assertPassed($result);
    }

    public function test_skips_whitelisted_directory_tests(): void
    {
        $code = <<<'PHP'
<?php

namespace Tests\Feature;

use Tests\TestCase;

class UserTest extends TestCase
{
    public function test_user_creation()
    {
        $service = app(UserService::class);
        $service->createUser(['name' => 'John']);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'tests/Feature/UserTest.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['tests']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_skips_whitelisted_directory_seeders(): void
    {
        $code = <<<'PHP'
<?php

namespace Database\Seeders;

use Illuminate\Database\Seeder;

class UserSeeder extends Seeder
{
    public function run()
    {
        $factory = app(UserFactory::class);
        $factory->create(100);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'database/seeders/UserSeeder.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['database']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_skips_whitelisted_class_command(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Console\Commands;

use Illuminate\Console\Command;

class ProcessOrdersCommand extends Command
{
    public function handle()
    {
        $processor = app(OrderProcessor::class);
        $processor->processAll();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Console/Commands/ProcessOrdersCommand.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_skips_whitelisted_class_seeder(): void
    {
        $code = <<<'PHP'
<?php

namespace Database\Seeders;

use Illuminate\Database\Seeder;

class DatabaseSeeder extends Seeder
{
    public function run()
    {
        $userSeeder = resolve(UserSeeder::class);
        $userSeeder->run();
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

    public function test_skips_whitelisted_method_environment(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class ConfigService
{
    public function getMode()
    {
        return app()->environment();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/ConfigService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_skips_whitelisted_method_is_local(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class DebugService
{
    public function shouldDebug()
    {
        return app()->isLocal();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/DebugService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_severity_by_argument_type_class(): void
    {
        // Using a non-escalated namespace (App\Models) to test base severity
        $code = <<<'PHP'
<?php

namespace App\Models;

class User
{
    public function fetch()
    {
        $repo = app(UserRepository::class);
        return $repo->all();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $issues = $result->getIssues();
        $this->assertSame(Severity::Medium, $issues[0]->severity);
        $this->assertSame('class', $issues[0]->metadata['argument_type']);
    }

    public function test_severity_by_argument_type_string(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class CacheService
{
    public function get()
    {
        $cache = app('cache.store');
        return $cache->get('key');
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/CacheService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $issues = $result->getIssues();
        $this->assertSame(Severity::High, $issues[0]->severity);
        $this->assertSame('string', $issues[0]->metadata['argument_type']);
    }

    public function test_severity_by_argument_type_variable(): void
    {
        // Using a non-escalated namespace (App\Helpers) to test base severity
        $code = <<<'PHP'
<?php

namespace App\Helpers;

class DynamicHelper
{
    public function resolve($serviceName)
    {
        $service = app($serviceName);
        return $service->process();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Helpers/DynamicHelper.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $issues = $result->getIssues();
        $this->assertSame(Severity::Medium, $issues[0]->severity);
        $this->assertSame('variable', $issues[0]->metadata['argument_type']);
    }

    public function test_handles_parse_errors_gracefully(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class InvalidSyntax
{
    public function broken(
        // Missing closing paren - syntax error
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/InvalidSyntax.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Should pass because file is skipped due to parse error
        $this->assertPassed($result);
    }

    public function test_detects_in_anonymous_class(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class UserService
{
    public function createHandler()
    {
        return new class {
            public function handle()
            {
                $repo = app(UserRepository::class);
                return $repo->all();
            }
        };
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/UserService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('app()', $result);
    }

    public function test_detects_in_global_scope(): void
    {
        $code = <<<'PHP'
<?php

$service = app(GlobalService::class);
$service->init();
PHP;

        $tempDir = $this->createTempDirectory([
            'bootstrap/app.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['bootstrap']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('global scope', $result);
    }

    public function test_skips_app_resolution_in_global_helper_function(): void
    {
        // app() inside a free helper function is the canonical Laravel pattern,
        // mirroring the framework's own auth()/cache() helpers. Unlike top-level
        // script code, a function body has no constructor to inject into.
        $code = <<<'PHP'
<?php

use App\Services\EmployeeConfigService;

if (! function_exists('employeeConfig')) {
    function employeeConfig(): EmployeeConfigService
    {
        return app(EmployeeConfigService::class);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Helpers/Helpers.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_skips_container_factory_with_parameters(): void
    {
        // A runtime parameters array makes this a container-as-factory call.
        // DI cannot provide per-request args, so it is not a DI smell.
        $code = <<<'PHP'
<?php

namespace App\Services;

class PasswordResetService
{
    public function build(string $token)
    {
        return app(ResetPasswordNotification::class, ['token' => $token]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/PasswordResetService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_skips_app_resolution_in_filament_resource_closure(): void
    {
        // Static table()/form() builders and framework-evaluated action closures
        // expose no constructor or injectable method.
        $code = <<<'PHP'
<?php

namespace App\Filament\Resources\HR\Employees;

use Filament\Resources\Resource;

class EmployeeResource extends Resource
{
    public static function table($table)
    {
        return $table->actions([
            Action::make('download')
                ->action(function ($record) {
                    $qrService = app(QrCodeService::class);

                    return $qrService->generate($record);
                }),
        ]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Filament/Resources/HR/Employees/EmployeeResource.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_skips_app_resolution_in_filament_namespace_fallback(): void
    {
        // Class extends a project-local base (not a Filament\ class directly),
        // but the App\Filament\... namespace marks it as a Filament UI class.
        $code = <<<'PHP'
<?php

namespace App\Filament\Resources\HR\Employees\Pages;

use App\Filament\BasePage;

class ViewEmployee extends BasePage
{
    protected function getHeaderActions(): array
    {
        return [
            Action::make('view')
                ->action(function () {
                    $qrService = app(QrCodeService::class);

                    return $qrService->generate($this->record);
                }),
        ];
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Filament/Resources/HR/Employees/Pages/ViewEmployee.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_flags_bare_app_in_filament_regular_method(): void
    {
        // Suppression only applies inside static methods or closures. A regular
        // (non-static, non-closure) method does have an injectable surface, so
        // bare resolution there is still flagged.
        $code = <<<'PHP'
<?php

namespace App\Filament\Resources\HR\Employees\Pages;

use Filament\Resources\Pages\ViewRecord;

class ViewEmployee extends ViewRecord
{
    public function loadData()
    {
        $service = app(EmployeeConfigService::class);

        return $service->all();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Filament/Resources/HR/Employees/Pages/ViewEmployee.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('app()', $result);
    }

    public function test_detects_multiple_patterns_in_one_file(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class MultiService
{
    public function method1()
    {
        $repo = app(Repository::class);
        return $repo->all();
    }

    public function method2()
    {
        $cache = resolve(CacheInterface::class);
        return $cache->get('key');
    }

    public function method3()
    {
        $mailer = App::make('mailer');
        return $mailer->send();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/MultiService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $issues = $result->getIssues();
        $this->assertCount(3, $issues);
        $this->assertHasIssueContaining('app()', $result);
        $this->assertHasIssueContaining('resolve()', $result);
        $this->assertHasIssueContaining('App::make()', $result);
    }

    public function test_tracks_class_and_method_context(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class OrderService
{
    public function processOrder()
    {
        $repo = app(OrderRepository::class);
        return $repo->find(1);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/OrderService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $issues = $result->getIssues();
        // Location now includes FQN
        $this->assertSame('App\\Services\\OrderService::processOrder', $issues[0]->metadata['location']);
        $this->assertSame('OrderService', $issues[0]->metadata['class']);
    }

    public function test_provides_recommendation(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class UserService
{
    public function fetch()
    {
        $repo = app(UserRepository::class);
        return $repo->all();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/UserService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $issues = $result->getIssues();
        $this->assertStringContainsString('constructor injection', $issues[0]->recommendation);
    }

    public function test_detects_non_service_provider_in_providers_directory(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Providers;

class DataProvider
{
    public function getData()
    {
        $repo = app(DataRepository::class);
        return $repo->all();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Providers/DataProvider.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Should detect because it doesn't extend ServiceProvider
        $this->assertWarning($result);
        $this->assertHasIssueContaining('app()', $result);
    }

    public function test_custom_config_whitelist_dirs(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Middleware;

class CustomMiddleware
{
    public function handle($request, $next)
    {
        $handler = app(RequestHandler::class);
        return $handler->process($request);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Middleware/CustomMiddleware.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer([
            'whitelist_dirs' => ['app/Middleware'],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_custom_config_whitelist_classes(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Middleware;

class AuthMiddleware
{
    public function handle($request, $next)
    {
        $auth = app(AuthService::class);
        return $auth->check($request) ? $next($request) : abort(401);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Middleware/AuthMiddleware.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer([
            'whitelist_classes' => ['*Middleware'],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_custom_config_whitelist_methods(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class CustomService
{
    public function check()
    {
        return app()->customMethod();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/CustomService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer([
            'whitelist_methods' => ['customMethod'],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_metadata_contains_all_fields(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class UserService
{
    public function fetch()
    {
        $repo = app(UserRepository::class);
        return $repo->all();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/UserService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $issues = $result->getIssues();
        $metadata = $issues[0]->metadata;

        $this->assertArrayHasKey('pattern', $metadata);
        $this->assertArrayHasKey('location', $metadata);
        $this->assertArrayHasKey('class', $metadata);
        $this->assertArrayHasKey('file', $metadata);
        $this->assertArrayHasKey('argument_type', $metadata);
        $this->assertSame('app()', $metadata['pattern']);
        $this->assertSame('class', $metadata['argument_type']);
    }

    // ============================================================
    // NEW TESTS FOR IMPROVED FEATURES
    // ============================================================

    public function test_reports_resolution_in_closures_as_low_severity(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class EventService
{
    public function register()
    {
        Event::listen(function () {
            // Closures don't support constructor DI - reported at Low severity
            $handler = app(EventHandler::class);
            $handler->handle();
        });
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/EventService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertSame(Severity::Low, $issues[0]->severity);
        $this->assertHasIssueContaining('app()', $result);
    }

    public function test_detects_binding_in_closures(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class SetupService
{
    public function setup()
    {
        Route::get('/', function () {
            // Binding inside closures is ALWAYS problematic
            app()->bind(UserInterface::class, UserRepository::class);
        });
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/SetupService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Should detect binding even in closures
        $this->assertWarning($result);
        $this->assertHasIssueContaining('app()->bind()', $result);
    }

    public function test_skips_whitelisted_service_aliases(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class ConfigService
{
    public function getConfig()
    {
        // These are common Laravel service aliases - legitimate usage
        $config = app('config');
        $request = app('request');
        $log = app('log');
        $cache = app('cache');
        $session = app('session');

        return $config->get('app.name');
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/ConfigService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Should pass because these are whitelisted service aliases
        $this->assertPassed($result);
    }

    public function test_detects_non_whitelisted_service_aliases(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class CacheService
{
    public function get()
    {
        // 'cache.store' is NOT in whitelist
        $cache = app('cache.store');
        return $cache->get('key');
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/CacheService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('app()', $result);
    }

    public function test_deduplicates_issues_on_same_line(): void
    {
        // This tests that the same pattern on the same line is only reported once
        $code = <<<'PHP'
<?php

namespace App\Services;

class UserService
{
    public function fetch()
    {
        $repo = app(UserRepository::class);
        return $repo->all();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/UserService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $issues = $result->getIssues();
        // Should have exactly 1 issue, not duplicated
        $this->assertCount(1, $issues);
    }

    public function test_provides_binding_specific_recommendation(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class SetupService
{
    public function init()
    {
        app()->singleton(CacheInterface::class, RedisCache::class);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/SetupService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $issues = $result->getIssues();
        $this->assertStringContainsString('ServiceProvider', $issues[0]->recommendation);
        $this->assertStringContainsString('register()', $issues[0]->recommendation);
    }

    public function test_psr_get_not_detected_by_default(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class ContainerService
{
    public function resolve()
    {
        // PSR-11 get() method - not commonly used in Laravel
        $service = app()->get(SomeService::class);
        return $service;
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/ContainerService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer([
            'detect_psr_get' => false,
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Should pass because detect_psr_get is false
        $this->assertPassed($result);
    }

    public function test_psr_get_detected_when_enabled(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class ContainerService
{
    public function resolve()
    {
        $service = app()->get(SomeService::class);
        return $service;
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/ContainerService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer([
            'detect_psr_get' => true,
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('app()->get()', $result);
    }

    public function test_manual_instantiation_not_detected_by_default(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class OrderService
{
    public function process()
    {
        // Manual instantiation of service - DI violation
        $repo = new OrderRepository();
        return $repo->all();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/OrderService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer([
            'detect_manual_instantiation' => false,
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Should pass because detect_manual_instantiation is false
        $this->assertPassed($result);
    }

    public function test_manual_instantiation_detected_when_enabled(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class OrderService
{
    public function process()
    {
        // Using PaymentHandler which matches *Handler and is not excluded
        $handler = new PaymentHandler();
        return $handler->process();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/OrderService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer([
            'detect_manual_instantiation' => true,
            'manual_instantiation_patterns' => ['*Handler'],
            'manual_instantiation_exclude_patterns' => [], // Clear exclusions for this test
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('new PaymentHandler()', $result);
    }

    public function test_manual_instantiation_skips_non_matching_patterns(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class OrderService
{
    public function process()
    {
        // UserDTO doesn't match *Service or *Repository patterns
        $dto = new UserDTO(['name' => 'John']);
        return $dto;
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/OrderService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer([
            'detect_manual_instantiation' => true,
            'manual_instantiation_patterns' => ['*Service', '*Repository'],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Should pass because UserDTO doesn't match patterns
        $this->assertPassed($result);
    }

    public function test_namespace_aware_whitelist_matching(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Jobs;

class ProcessOrderJob
{
    public function handle()
    {
        $repo = app(OrderRepository::class);
        return $repo->process();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Jobs/ProcessOrderJob.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer([
            'whitelist_classes' => ['*Job'],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Should pass because ProcessOrderJob matches *Job pattern
        $this->assertPassed($result);
    }

    public function test_reports_resolution_in_arrow_functions_as_low_severity(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class CollectionService
{
    public function transform()
    {
        return collect([1, 2, 3])->map(fn($item) => app(Transformer::class)->transform($item));
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/CollectionService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertSame(Severity::Low, $issues[0]->severity);
        $this->assertHasIssueContaining('app()', $result);
    }

    public function test_route_service_provider_closure_resolution_suppressed(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Providers;

use Illuminate\Foundation\Support\Providers\RouteServiceProvider as ServiceProvider;

class RouteServiceProvider extends ServiceProvider
{
    public function boot()
    {
        $this->routes(function () {
            $router = app('router');
            $router->middleware('api');
        });
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Providers/RouteServiceProvider.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // All resolution in service providers (including closures) is suppressed
        $this->assertPassed($result);
    }

    public function test_event_service_provider_closure_resolution_suppressed(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Providers;

use Illuminate\Foundation\Support\Providers\EventServiceProvider as ServiceProvider;

class EventServiceProvider extends ServiceProvider
{
    public function boot()
    {
        $this->app->singleton('event.dispatcher', EventDispatcher::class);

        Event::listen('*', function ($event) {
            $events = app('events');
            $events->dispatch($event);
        });
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Providers/EventServiceProvider.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // All resolution in service providers (including closures) is suppressed
        $this->assertPassed($result);
    }

    public function test_closure_string_resolution_gets_medium_severity(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class NotificationService
{
    public function register()
    {
        Event::listen(function () {
            // String-based resolution in closure gets Medium severity
            $mailer = app('mailer');
            $mailer->send('hello');
        });
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/NotificationService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertSame(Severity::Medium, $issues[0]->severity);
        $this->assertSame('string', $issues[0]->metadata['argument_type']);
    }

    public function test_detects_scoped_binding_outside_provider(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class SetupService
{
    public function init()
    {
        app()->scoped(RequestContext::class, function () {
            return new RequestContext();
        });
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/SetupService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('app()->scoped()', $result);
    }

    public function test_detects_instance_binding_outside_provider(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class SetupService
{
    public function init()
    {
        $config = new AppConfig();
        app()->instance(ConfigInterface::class, $config);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/SetupService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('app()->instance()', $result);
    }

    public function test_reports_resolution_in_nested_closures_as_low_severity(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class EventService
{
    public function register()
    {
        Event::listen(function () {
            collect([1, 2, 3])->each(function ($item) {
                // Nested closure - reported at Low severity
                $handler = resolve(ItemHandler::class);
                $handler->handle($item);
            });
        });
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/EventService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertSame(Severity::Low, $issues[0]->severity);
        $this->assertHasIssueContaining('resolve()', $result);
    }

    public function test_resolve_after_closure_is_detected(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class EventService
{
    public function register()
    {
        Event::listen(function () {
            // This is inside closure - reported at Low severity
        });

        // This is OUTSIDE closure - should be detected at normal severity
        $service = app(SomeService::class);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/EventService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Should fail because app() is outside the closure
        $this->assertFailed($result);
        $this->assertHasIssueContaining('app()', $result);
        // The outside-closure issue should have normal severity (High for Services namespace)
        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertSame(Severity::High, $issues[0]->severity);
    }

    // ============================================================
    // TESTS FOR IMPROVED SERVICE PROVIDER DETECTION (Issue 1 & 2)
    // ============================================================

    public function test_does_not_skip_fake_service_provider(): void
    {
        // PaymentServiceProviderFake extends PaymentServiceProvider (NOT a Laravel SP)
        $code = <<<'PHP'
<?php

namespace Tests\Fakes;

use App\Providers\PaymentServiceProvider;

class PaymentServiceProviderFake extends PaymentServiceProvider
{
    public function handle()
    {
        // This should be detected - it's not a real ServiceProvider
        $repo = app(PaymentRepository::class);
        return $repo->charge();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'tests/Fakes/PaymentServiceProviderFake.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer([
            'whitelist_dirs' => [], // Don't skip tests dir for this test
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['tests']);

        $result = $analyzer->analyze();

        // Should fail - PaymentServiceProviderFake doesn't extend Illuminate ServiceProvider
        $this->assertWarning($result);
        $this->assertHasIssueContaining('app()', $result);
    }

    public function test_correctly_skips_real_service_provider_with_use(): void
    {
        // Real service provider with use statement — all app() usage is suppressed
        $code = <<<'PHP'
<?php

namespace App\Providers;

use Illuminate\Support\ServiceProvider;

class PaymentServiceProvider extends ServiceProvider
{
    public function register()
    {
        $this->app->bind(PaymentInterface::class, StripePayment::class);
    }

    public function boot()
    {
        $gateway = app(PaymentGateway::class);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Providers/PaymentServiceProvider.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // All app() in service providers (bindings and resolution) is suppressed
        $this->assertPassed($result);
    }

    public function test_service_provider_with_only_bindings_passes(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Providers;

use Illuminate\Support\ServiceProvider;

class RepositoryServiceProvider extends ServiceProvider
{
    public function register()
    {
        $this->app->bind(UserRepositoryInterface::class, EloquentUserRepository::class);
        $this->app->singleton(CacheManager::class, RedisCacheManager::class);
        app()->instance(AppConfig::class, new AppConfig());
        app()->scoped(RequestContext::class, fn () => new RequestContext());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Providers/RepositoryServiceProvider.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Should pass - only bindings, no resolution anti-patterns
        $this->assertPassed($result);
    }

    public function test_service_provider_resolution_in_closure_suppressed(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Providers;

use Illuminate\Support\ServiceProvider;

class AppServiceProvider extends ServiceProvider
{
    public function boot()
    {
        $this->app->resolving(SomeService::class, function ($service) {
            // Resolution inside closure is suppressed for service providers
            $config = app(ConfigManager::class);
            $service->setConfig($config);
        });
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Providers/AppServiceProvider.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // All resolution in service providers is suppressed
        $this->assertPassed($result);
    }

    // ============================================================
    // TESTS FOR FQN IN LOCATION (Issue 5)
    // ============================================================

    public function test_location_includes_full_namespace(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers\Api\V2;

class UserController
{
    public function index()
    {
        $repo = app(UserRepository::class);
        return $repo->all();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Controllers/Api/V2/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $issues = $result->getIssues();

        // Should contain full namespace, not just 'UserController::index'
        $location = $issues[0]->metadata['location'];
        $this->assertIsString($location);
        $this->assertStringContainsString('App\\Http\\Controllers\\Api\\V2\\UserController::index', $location);
    }

    // ============================================================
    // TESTS FOR STRICT CONTAINER MATCHING (Issue 6)
    // ============================================================

    public function test_does_not_flag_custom_container_helper(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Helpers;

class MyContainerHelper
{
    public static function getInstance(): self
    {
        return new self();
    }

    public function make($class)
    {
        return new $class();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Helpers/MyContainerHelper.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Should pass - MyContainerHelper is not Laravel's Container
        $this->assertPassed($result);
    }

    public function test_does_not_flag_data_container_class(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Data;

class DataContainer
{
    public static function getInstance(): self
    {
        return new self();
    }

    public function resolve($key)
    {
        return $this->data[$key] ?? null;
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Data/DataContainer.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Should pass - DataContainer is not Laravel's Container
        $this->assertPassed($result);
    }

    // ============================================================
    // TESTS FOR SEVERITY ESCALATION (Issue 7)
    // ============================================================

    public function test_severity_escalated_in_controllers(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class UserController
{
    public function index()
    {
        // Class-based resolution normally gets Medium, but in Controllers gets High
        $repo = app(UserRepository::class);
        return $repo->all();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $issues = $result->getIssues();

        // Should be High severity (escalated from Medium)
        $this->assertSame(Severity::High, $issues[0]->severity);
    }

    public function test_severity_escalated_in_services_namespace(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class OrderService
{
    public function process()
    {
        $repo = app(OrderRepository::class);
        return $repo->find(1);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/OrderService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $issues = $result->getIssues();

        // Should be High severity (escalated from Medium)
        $this->assertSame(Severity::High, $issues[0]->severity);
    }

    public function test_severity_not_escalated_in_models(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Models;

class User
{
    public function sendNotification()
    {
        // Models are not in the high-severity list
        $notifier = app(NotificationService::class);
        return $notifier->send($this);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $issues = $result->getIssues();

        // Should remain Medium severity (not escalated)
        $this->assertSame(Severity::Medium, $issues[0]->severity);
    }

    public function test_string_based_resolution_stays_high_everywhere(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Models;

class User
{
    public function getCacheDriver()
    {
        // String-based resolution is already High, stays High
        return app('cache.store');
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $issues = $result->getIssues();

        // String-based resolution is always High
        $this->assertSame(Severity::High, $issues[0]->severity);
    }

    // ============================================================
    // TESTS FOR NEW DETECTION PATTERNS (Issue 8)
    // ============================================================

    public function test_detects_this_app_make(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class PaymentService
{
    public function process()
    {
        // Non-ServiceProvider class using $this->app->make()
        $gateway = $this->app->make(PaymentGateway::class);
        return $gateway->charge();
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

        $this->assertFailed($result);
        $this->assertHasIssueContaining('$this->app->make()', $result);
    }

    public function test_detects_this_app_resolve(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class UserService
{
    public function fetch()
    {
        $repo = $this->app->resolve(UserRepository::class);
        return $repo->all();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/UserService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('$this->app->resolve()', $result);
    }

    public function test_detects_this_app_bind_outside_provider(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class SetupService
{
    public function init()
    {
        // $this->app->bind() outside ServiceProvider
        $this->app->bind(CacheInterface::class, RedisCache::class);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/SetupService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('$this->app->bind()', $result);
        $issues = $result->getIssues();
        $this->assertSame(Severity::Medium, $issues[0]->severity);
    }

    public function test_detects_container_variable_make(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class ContainerService
{
    public function resolve($container)
    {
        return $container->make(SomeService::class);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/ContainerService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('$container->make()', $result);
    }

    public function test_detects_app_variable_make(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class AppService
{
    public function resolve($app)
    {
        return $app->make(SomeService::class);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/AppService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('$app->make()', $result);
    }

    public function test_reports_this_app_make_in_closures_as_low_severity(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class EventService
{
    public function register()
    {
        Event::listen(function () {
            // Closures don't support DI - reported at Low severity
            $handler = $this->app->make(EventHandler::class);
        });
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/EventService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertSame(Severity::Low, $issues[0]->severity);
        $this->assertHasIssueContaining('$this->app->make()', $result);
    }

    // ============================================================
    // TESTS FOR MANUAL INSTANTIATION EXCLUSIONS (Issue 4)
    // ============================================================

    public function test_manual_instantiation_excludes_dto(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class UserService
{
    public function createUser(array $data)
    {
        // UserDTO matches *DTO exclusion pattern
        $dto = new UserDTO($data);
        return $this->repository->create($dto);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/UserService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer([
            'detect_manual_instantiation' => true,
            'manual_instantiation_patterns' => ['*Service', '*DTO'],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Should pass - UserDTO matches *DTO exclusion pattern
        $this->assertPassed($result);
    }

    public function test_manual_instantiation_excludes_value_object(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class PricingService
{
    public function calculatePrice(int $amount)
    {
        // MoneyValueObject matches *ValueObject exclusion pattern
        return new MoneyValueObject($amount, 'USD');
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/PricingService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer([
            'detect_manual_instantiation' => true,
            'manual_instantiation_patterns' => ['*Service', '*ValueObject'],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Should pass - MoneyValueObject matches *ValueObject exclusion pattern
        $this->assertPassed($result);
    }

    public function test_closure_resolution_has_closure_aware_recommendation(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class EventService
{
    public function register()
    {
        Event::listen(function () {
            $handler = app(EventHandler::class);
            $handler->handle();
        });
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/EventService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $issues = $result->getIssues();
        $this->assertStringContainsString('extracting to an injectable class', $issues[0]->recommendation);
    }

    public function test_manual_instantiation_detects_service_not_matching_exclusions(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class UserController
{
    public function store()
    {
        // PaymentService matches *Service but not any exclusion pattern
        $service = new PaymentService();
        return $service->charge();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer([
            'detect_manual_instantiation' => true,
            'manual_instantiation_patterns' => ['*Service'],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Should fail - PaymentService matches *Service and no exclusion
        $this->assertWarning($result);
        $this->assertHasIssueContaining('new PaymentService()', $result);
    }

    // ============================================================
    // TESTS FOR ELOQUENT MODEL SUPPRESSION
    // ============================================================

    public function test_eloquent_model_resolution_is_suppressed(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Post extends Model
{
    public function getSomeAttribute()
    {
        $service = app(SomeService::class);
        return $service->compute($this->value);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/Post.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Eloquent models bypass __construct via newInstance(), so app() is suppressed
        $this->assertPassed($result);
    }

    public function test_eloquent_morph_pivot_model_is_suppressed(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Relations\MorphPivot;

class Taggable extends MorphPivot
{
    public function getLabelAttribute()
    {
        $service = app(SomeService::class);
        return $service->compute($this->value);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/Taggable.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // MorphPivot is an Eloquent base and bypasses __construct like any other model
        $this->assertPassed($result);
    }

    public function test_eloquent_pivot_model_is_suppressed(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Relations\Pivot;

class Membership extends Pivot
{
    public function getRoleAttribute()
    {
        $service = app(SomeService::class);
        return $service->compute($this->value);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/Membership.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_eloquent_model_custom_base_class_suppressed(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Models;

use App\Domain\Model;

class User extends Model
{
    public function getProfileUrl()
    {
        $helper = app(UrlHelper::class);
        return $helper->generate($this->id);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Custom base class whose FQN ends with \Model is also suppressed
        $this->assertPassed($result);
    }

    public function test_eloquent_model_with_custom_project_base_is_suppressed(): void
    {
        $base = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

abstract class BaseModel extends Model
{
}
PHP;

        $code = <<<'PHP'
<?php

namespace App\Models;

class Post extends BaseModel
{
    public function getSummaryAttribute()
    {
        $service = app(SomeService::class);

        return $service->compute($this->value);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/BaseModel.php' => $base,
            'app/Models/Post.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_eloquent_model_extending_a_vendor_base_is_suppressed(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Models;

use Spatie\Permission\Models\Role as SpatieRole;

class Role extends SpatieRole
{
    public function getLabelAttribute()
    {
        $service = app(SomeService::class);

        return $service->compute($this->value);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Models/Role.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_controller_extending_a_vendor_base_is_still_flagged(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Routing\Controller as BaseController;

class ReportController extends BaseController
{
    public function index()
    {
        $service = app(SomeService::class);

        return $service->run();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/ReportController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Unknown verdict (vendor parent, no Models namespace) must NOT suppress.
        // App\Http\Controllers is a high-severity namespace, so the unsuppressed
        // finding escalates to High severity, i.e. Status::Failed.
        $this->assertFailed($result);
    }

    // ============================================================
    // TESTS FOR SHOULD_QUEUE SUPPRESSION
    // ============================================================

    public function test_should_queue_resolution_suppressed(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Jobs;

use Illuminate\Contracts\Queue\ShouldQueue;

class ProcessPayment implements ShouldQueue
{
    public function via()
    {
        $config = app(\Illuminate\Config\Repository::class);
        return $config->get('queue.default');
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Jobs/ProcessPayment.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // ShouldQueue classes: serialize/unserialize bypasses __construct, app() is suppressed
        $this->assertPassed($result);
    }

    public function test_should_queue_with_use_statement_suppressed(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Jobs;

use Illuminate\Contracts\Queue\ShouldQueue;

class SendWelcomeEmail implements ShouldQueue
{
    public function handle()
    {
        $mailer = app('mailer');
        $mailer->send('welcome', [], fn ($m) => $m->to('test@example.com'));
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Jobs/SendWelcomeEmail.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // ShouldQueue via use statement is still detected and suppressed
        $this->assertPassed($result);
    }

    // ============================================================
    // TESTS FOR SERVICE PROVIDER FULL SUPPRESSION
    // ============================================================

    public function test_service_provider_resolution_fully_suppressed(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Providers;

use Illuminate\Support\ServiceProvider;

class AppServiceProvider extends ServiceProvider
{
    public function boot()
    {
        $multiplier = $this->getRestApiMultiplier();
        $this->app->singleton('api.limiter', fn () => new RateLimiter($multiplier));
    }

    public function register()
    {
        $repo = app(ConfigRepository::class);
        $this->app->bind(ConfigInterface::class, fn () => $repo);
    }

    private function getRestApiMultiplier(): int
    {
        $config = app('config');
        return (int) $config->get('api.rate_multiplier', 1);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Providers/AppServiceProvider.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // All app() in service providers (boot, register, private helpers) is suppressed
        $this->assertPassed($result);
    }

    public function test_service_provider_binding_outside_sp_still_flagged(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class SetupService
{
    public function configure()
    {
        app()->bind(SomeInterface::class, SomeImplementation::class);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/SetupService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Bindings outside service providers are still flagged at Medium severity
        $this->assertWarning($result);
        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertSame(Severity::Medium, $issues[0]->severity);
        $this->assertHasIssueContaining('app()->bind()', $result);
    }

    public function test_eloquent_scope_apply_resolution_is_suppressed(): void
    {
        // A global scope is instantiated with `new` by user code and apply(Builder, Model)
        // is a framework-fixed signature, so constructor DI is impossible.
        $code = <<<'PHP'
<?php

namespace App\Models\Scopes;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Scope;

class TenantScope implements Scope
{
    public function apply(Builder $builder, Model $model): void
    {
        $tenant = app(TenantContext::class);

        $builder->where('tenant_id', $tenant->id());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/Scopes/TenantScope.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_model_event_closure_in_trait_is_suppressed(): void
    {
        // A trait mixed into models registers model-event closures in boot{Trait}().
        // The closure is invoked by the event dispatcher with the model, never via DI.
        $code = <<<'PHP'
<?php

namespace App\Models\Concerns;

trait BelongsToTenant
{
    public static function bootBelongsToTenant(): void
    {
        static::creating(function ($model) {
            $tenant = app(TenantContext::class);

            $model->tenant_id = $tenant->id();
        });
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/Concerns/BelongsToTenant.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_container_resolution_in_add_global_scope_closure_in_trait_is_suppressed(): void
    {
        // A trait boot method registers a global scope via static::addGlobalScope(). Eloquent
        // invokes the closure with the Builder — there is no constructor or method injection
        // point — so container access inside it is unavoidable, exactly like a model-event
        // closure. This is the standard multi-tenant scoping pattern.
        $code = <<<'PHP'
<?php

namespace App\Models\Concerns;

use Illuminate\Database\Eloquent\Builder;

trait BelongsToBuilding
{
    protected static function bootBelongsToBuilding(): void
    {
        static::addGlobalScope('building', function (Builder $builder) {
            $builder->where('building_id', app('current_building_id'));
        });
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/Concerns/BelongsToBuilding.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_container_resolution_in_resolve_relation_using_closure_is_suppressed(): void
    {
        // resolveRelationUsing() stores a Closure Eloquent later invokes with the model to
        // build a dynamic relation — no DI injection point, so container access is unavoidable.
        $code = <<<'PHP'
<?php

namespace App\Models\Concerns;

trait HasDynamicOrders
{
    public static function bootHasDynamicOrders(): void
    {
        static::resolveRelationUsing('orders', function ($model) {
            return app(OrderResolver::class)->for($model);
        });
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/Concerns/HasDynamicOrders.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_binding_in_add_global_scope_closure_is_still_flagged(): void
    {
        // The DI-impossible exemption suppresses resolution, but container *bindings*
        // (bind/singleton) are always wrong outside a service provider and stay flagged.
        $code = <<<'PHP'
<?php

namespace App\Models\Concerns;

use Illuminate\Database\Eloquent\Builder;

trait BindsInScope
{
    protected static function bootBindsInScope(): void
    {
        static::addGlobalScope('bad', function (Builder $builder) {
            app()->singleton('foo', fn () => new \stdClass());
        });
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/Concerns/BindsInScope.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('singleton', $result);
    }

    public function test_trait_non_event_resolution_is_flagged_with_trait_location(): void
    {
        // Resolution outside a model-event closure is still flagged, but the trait is now
        // tracked as the enclosing context, so the location is the trait (not 'Unknown').
        $code = <<<'PHP'
<?php

namespace App\Models\Concerns;

trait BelongsToTenant
{
    public function resolveTenant()
    {
        return app(TenantContext::class);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/Concerns/BelongsToTenant.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertSame('App\\Models\\Concerns\\BelongsToTenant::resolveTenant', $issues[0]->metadata['location']);
        $this->assertSame('BelongsToTenant', $issues[0]->metadata['class']);
    }

    public function test_middleware_by_namespace_is_suppressed(): void
    {
        // Verb-named middleware (no *Middleware suffix) is detected by the
        // App\Http\Middleware namespace and suppressed.
        $code = <<<'PHP'
<?php

namespace App\Http\Middleware;

use Illuminate\Http\Request;

class HandleInertiaRequests
{
    public function share(Request $request): array
    {
        $tenant = app(TenantContext::class);

        return ['tenant' => $tenant->id()];
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Middleware/HandleInertiaRequests.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_middleware_by_handle_signature_is_suppressed(): void
    {
        // A class outside the conventional middleware namespace is still recognised as
        // middleware via the handle(Request, Closure $next) contract.
        $code = <<<'PHP'
<?php

namespace App\Support;

use Closure;
use Illuminate\Http\Request;

class EnsureSubscribed
{
    public function handle(Request $request, Closure $next)
    {
        $entitlements = app(EntitlementService::class);

        if (! $entitlements->active($request->user())) {
            abort(403);
        }

        return $next($request);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Support/EnsureSubscribed.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_form_request_authorize_resolution_is_downgraded_to_low(): void
    {
        // authorize()/rules() are invoked via $container->call(), so method injection is
        // technically possible but awkward. Resolution is reported at Low severity, not suppressed.
        $code = <<<'PHP'
<?php

namespace App\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;

class StorePlanRequest extends FormRequest
{
    public function authorize(): bool
    {
        $tenant = app(TenantContext::class);

        return $tenant->canManagePlans();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Requests/StorePlanRequest.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertSame(Severity::Low, $issues[0]->severity);
        $this->assertHasIssueContaining('app()', $result);
    }

    public function test_form_request_binding_is_still_flagged(): void
    {
        // The FormRequest downgrade lowers resolution to Low but never bindings: registering a
        // binding outside a service provider is always wrong, so it stays High even in authorize().
        $code = <<<'PHP'
<?php

namespace App\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;

class StorePlanRequest extends FormRequest
{
    public function authorize(): bool
    {
        app()->bind(EntitlementService::class, RemoteEntitlementService::class);

        return true;
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Requests/StorePlanRequest.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertSame(Severity::Medium, $issues[0]->severity);
        $this->assertHasIssueContaining('app()->bind()', $result);
    }

    public function test_model_event_binding_is_still_flagged(): void
    {
        // Model-event closures suppress resolution but not bindings. A binding registered inside
        // a static::creating() closure (always wrong) stays High.
        $code = <<<'PHP'
<?php

namespace App\Models\Concerns;

trait BelongsToTenant
{
    public static function bootBelongsToTenant(): void
    {
        static::creating(function ($model) {
            app()->bind(TenantContext::class, RemoteTenantContext::class);
        });
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/Concerns/BelongsToTenant.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertSame(Severity::Medium, $issues[0]->severity);
        $this->assertHasIssueContaining('app()->bind()', $result);
    }

    public function test_handles_partial_application_placeholder_arguments(): void
    {
        if (! class_exists(ArgPlaceholder::class)) {
            $this->markTestSkipped('The installed nikic/php-parser does not model partial application placeholders.');
        }

        // The "?" of partial application parses to an ArgPlaceholder, which carries no
        // ->value. Reading one emits a PHP warning, which phpunit.xml turns into a
        // failure, so this also guards against the property access coming back.
        $code = <<<'PHP'
<?php

namespace App\Services;

class OrderProcessor
{
    public function resolver()
    {
        return app(?);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/OrderProcessor.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('app()', $result);
    }

    public function test_a_form_request_keeps_its_downgrade_after_an_inline_validation_rule(): void
    {
        // An inline rule object is idiomatic inside rules(); it must not cost the method
        // the FormRequest downgrade that applies to everything resolved there.
        $code = <<<'PHP'
<?php

namespace App\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;

class StorePlanRequest extends FormRequest
{
    public function rules(): array
    {
        $unique = new class
        {
            public function passes(): bool
            {
                return true;
            }
        };

        $tenant = app(TenantContext::class);

        return ['name' => ['required', $unique, $tenant->rule()]];
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Requests/StorePlanRequest.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertSame(Severity::Low, $issues[0]->severity);
    }

    public function test_a_resolution_after_an_anonymous_class_reports_the_real_class(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class PlanService
{
    public function build(): object
    {
        $stamp = new class
        {
            public function at(): string
            {
                return 'now';
            }
        };

        $tenant = app(TenantContext::class);

        return $tenant->plan($stamp->at());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/PlanService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertSame('PlanService', $issues[0]->metadata['class'] ?? null);
        $this->assertSame('App\Services\PlanService::build', $issues[0]->metadata['location'] ?? null);
    }

    public function test_a_resolution_in_an_enum_reports_the_enum(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Enums;

use App\Services\Translator;

enum Status: string
{
    case Draft = 'draft';

    public function label(): string
    {
        return app(Translator::class)->get($this->value);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Enums/Status.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertSame('App\Enums\Status::label', $issues[0]->metadata['location'] ?? null);
        $this->assertSame('Status', $issues[0]->metadata['class'] ?? null);
    }

    public function test_an_enum_can_be_whitelisted_by_namespace(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Enums;

use App\Services\Translator;

enum Status: string
{
    case Draft = 'draft';

    public function label(): string
    {
        return app(Translator::class)->get($this->value);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Enums/Status.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer(['whitelist_classes' => ['App\Enums\*']]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $this->assertPassed($analyzer->analyze());
    }

    /**
     * An anonymous class has no name of its own, and putting the namespace in front of a made-up
     * one reads like a class that can be opened. It reports under the class it sits in instead.
     */
    public function test_an_anonymous_class_reports_under_the_class_it_sits_in(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

use App\Services\Translator;

class LabelService
{
    public function formatter(): object
    {
        return new class
        {
            public function label(): string
            {
                return app(Translator::class)->get('draft');
            }
        };
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/LabelService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertSame('LabelService@anonymous::label', $issues[0]->metadata['location'] ?? null);
        $this->assertSame('LabelService@anonymous', $issues[0]->metadata['class'] ?? null);
        $this->assertStringNotContainsString('App\Services\Anonymous', $issues[0]->message);
    }

    public function test_an_anonymous_subclass_reports_under_its_parent_without_a_namespace(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

use App\Support\Formatter;
use App\Services\Translator;

class LabelService
{
    public function formatter(): Formatter
    {
        return new class extends Formatter
        {
            public function label(): string
            {
                return app(Translator::class)->get('draft');
            }
        };
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/LabelService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertSame('Formatter@anonymous::label', $issues[0]->metadata['location'] ?? null);
    }

    public function test_a_namespace_whitelist_still_covers_an_anonymous_class_in_that_namespace(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

use App\Services\Translator;

class LabelService
{
    public function formatter(): object
    {
        return new class
        {
            public function label(): string
            {
                return app(Translator::class)->get('draft');
            }
        };
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/LabelService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer(['whitelist_classes' => ['App\Services\*']]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $this->assertPassed($analyzer->analyze());
    }

    public function test_colliding_imports_do_not_error_the_analysis(): void
    {
        // Two imports landing on one alias. NameResolver's default handler throws on the
        // second, which used to error the analyzer and, through the exit code, the run.
        $code = <<<'PHP'
<?php

namespace App\Services;

use App\Billing\Ledger;
use App\Legacy\Ledger;

class InvoiceService
{
    public function send()
    {
        return app('mailer');
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Services/InvoiceService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
    }

    public function test_scope_imported_after_colliding_imports_still_exempts_the_class(): void
    {
        // Catching the throw and reading the names as written would leave Scope bare,
        // because NameResolver stops at the collision, and the exemption would be lost.
        $code = <<<'PHP'
<?php

namespace App\Scopes;

use App\Billing\Ledger;
use App\Legacy\Ledger;
use Illuminate\Database\Eloquent\Scope;

class ActiveScope implements Scope
{
    public function send()
    {
        return app('mailer');
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Scopes/ActiveScope.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $this->assertPassed($analyzer->analyze());
    }

    public function test_colliding_imports_keep_the_first_spelling(): void
    {
        // The two spellings of Scope give opposite verdicts, so which one wins is observable:
        // the Eloquent contract exempts the class, the project's own Scope does not.
        $collidingCode = <<<'PHP'
<?php

namespace App\Scopes;

use Illuminate\Database\Eloquent\Scope;
use App\Legacy\Scope;

class ActiveScope implements Scope
{
    public function send()
    {
        return app('mailer');
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Scopes/ActiveScope.php' => $collidingCode]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $this->assertPassed($analyzer->analyze());

        // Control: the second spelling on its own is not exempt.
        $secondOnly = str_replace("use Illuminate\\Database\\Eloquent\\Scope;\n", '', $collidingCode);
        $tempDir = $this->createTempDirectory(['app/Scopes/ActiveScope.php' => $secondOnly]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $this->assertFailed($analyzer->analyze());
    }

    public function test_reports_a_project_under_a_tests_directory(): void
    {
        // whitelist_dirs describes the project's own layout, so a checkout that happens
        // to sit below a tests directory is analyzed as usual.
        $code = <<<'PHP'
<?php

namespace App\Services;

class OrderProcessor
{
    public function process($orderId)
    {
        $repository = app(OrderRepository::class);

        return $repository->find($orderId);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['srv/tests/shop/app/Services/OrderProcessor.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir.'/srv/tests/shop');
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('service resolution', $result);
    }

    public function test_whitelist_dir_matches_whole_segments_only(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class OrderProcessor
{
    public function process($orderId)
    {
        $repository = app(OrderRepository::class);

        return $repository->find($orderId);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Services/contests/OrderProcessor.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('service resolution', $result);
    }

    public function test_still_whitelists_the_tests_directory_of_a_project_under_a_tests_directory(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class OrderProcessor
{
    public function process($orderId)
    {
        $repository = app(OrderRepository::class);

        return $repository->find($orderId);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['srv/tests/shop/tests/Support/OrderProcessor.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir.'/srv/tests/shop');
        $analyzer->setPaths(['tests']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_absolute_whitelist_dir_naming_the_base_path_whitelists_the_project(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class OrderProcessor
{
    public function process($orderId)
    {
        $repository = app(OrderRepository::class);

        return $repository->find($orderId);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['project/app/Services/OrderProcessor.php' => $code]);

        $analyzer = $this->createAnalyzer(['whitelist_dirs' => [$tempDir.'/project']]);
        $analyzer->setBasePath($tempDir.'/project');
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }
}
