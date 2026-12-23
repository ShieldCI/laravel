<?php

declare(strict_types=1);

namespace ShieldCI\Tests\Unit\Analyzers\BestPractices;

use Illuminate\Config\Repository;
use PhpParser\Node;
use PHPUnit\Framework\Attributes\DataProvider;
use ShieldCI\Analyzers\BestPractices\MixedQueryBuilderEloquentAnalyzer;
use ShieldCI\AnalyzersCore\Contracts\AnalyzerInterface;
use ShieldCI\AnalyzersCore\Contracts\ResultInterface;
use ShieldCI\Tests\AnalyzerTestCase;

class MixedQueryBuilderEloquentAnalyzerTest extends AnalyzerTestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        MixedQueryBuilderEloquentAnalyzer::clearRegistryCache();
    }

    /**
     * @param  array<string, mixed>  $config
     */
    protected function createAnalyzer(array $config = []): AnalyzerInterface
    {
        // Build best-practices config with defaults
        $analyzerConfig = [
            'whitelist' => $config['whitelist'] ?? [],
        ];

        // Add optional config options if provided
        if (array_key_exists('treat_tobase_as_query_builder', $config)) {
            $analyzerConfig['treat_tobase_as_query_builder'] = $config['treat_tobase_as_query_builder'];
        }

        if (array_key_exists('mixing_threshold', $config)) {
            $analyzerConfig['mixing_threshold'] = $config['mixing_threshold'];
        }

        if (array_key_exists('model_paths', $config)) {
            $analyzerConfig['model_paths'] = $config['model_paths'];
        }

        if (array_key_exists('table_mappings', $config)) {
            $analyzerConfig['table_mappings'] = $config['table_mappings'];
        }

        $bestPracticesConfig = [
            'enabled' => true,
            'mixed-query-builder-eloquent' => $analyzerConfig,
        ];

        $configRepo = new Repository([
            'shieldci' => [
                'analyzers' => [
                    'best-practices' => $bestPracticesConfig,
                ],
            ],
        ]);

        return new MixedQueryBuilderEloquentAnalyzer($this->parser, $configRepo);
    }

    public function test_passes_with_only_eloquent(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\User;

class UserRepository
{
    public function findActive()
    {
        return User::where('active', true)->get();
    }

    public function findByEmail($email)
    {
        return User::where('email', $email)->first();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/UserRepository.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_only_query_builder(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use Illuminate\Support\Facades\DB;

class ReportRepository
{
    public function getStatistics()
    {
        return DB::table('orders')
            ->select(DB::raw('DATE(created_at) as date'), DB::raw('COUNT(*) as count'))
            ->groupBy('date')
            ->get();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/ReportRepository.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_mixed_usage_on_same_table(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\User;
use Illuminate\Support\Facades\DB;

class UserRepository
{
    public function findActive()
    {
        return User::where('active', true)->get();
    }

    public function getUserCount()
    {
        return DB::table('users')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/UserRepository.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('both Eloquent and Query Builder', $result);
    }

    public function test_does_not_flag_readonly_scope_managed_analytics(): void
    {
        // Mirrors Compass ConsoleMetricsService: a read-only staff analytics service that
        // deliberately bypasses the tenant global scope (withoutGlobalScope) and mixes
        // DB::table() aggregation with Eloquent. The scope bypass is intentional and signalled,
        // and there are no query-builder writes, so this considered pattern must not be flagged.
        $code = <<<'PHP'
<?php

namespace App\Services\Console;

use App\Models\User;
use App\Models\Assessment;
use App\Scopes\BusinessScope;
use Illuminate\Support\Facades\DB;

class ConsoleMetricsService
{
    public function kpis()
    {
        return [
            'founders' => User::count(),
            'completed' => Assessment::withoutGlobalScope(BusinessScope::class)->where('status', 'completed')->count(),
        ];
    }

    public function signupsByWeek()
    {
        return DB::table('users')->whereNotNull('created_at')->get();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/Console/ConsoleMetricsService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_still_flags_mixing_when_class_writes_via_query_builder(): void
    {
        // Even when a class manages global scopes, a query-builder WRITE bypasses model
        // events/casts, so the mixing must still be flagged.
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\User;
use App\Scopes\BusinessScope;
use Illuminate\Support\Facades\DB;

class ReportRepository
{
    public function summary()
    {
        return User::where('active', true)->count();
    }

    public function crossTenant()
    {
        return User::withoutGlobalScope(BusinessScope::class)->where('active', true)->count();
    }

    public function purge()
    {
        return DB::table('users')->where('inactive', true)->delete();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/ReportRepository.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('both Eloquent and Query Builder', $result);
    }

    public function test_detects_significant_mixing(): void
    {
        // Models to register so QB tables count toward threshold
        $orderModel = <<<'PHP'
<?php

namespace Models;

use Illuminate\Database\Eloquent\Model;

class Order extends Model {}
PHP;

        $customerStatModel = <<<'PHP'
<?php

namespace Models;

use Illuminate\Database\Eloquent\Model;

class CustomerStat extends Model
{
    protected $table = 'customer_stats';
}
PHP;

        $orderItemModel = <<<'PHP'
<?php

namespace Models;

use Illuminate\Database\Eloquent\Model;

class OrderItem extends Model
{
    protected $table = 'order_items';
}
PHP;

        $paymentModel = <<<'PHP'
<?php

namespace Models;

use Illuminate\Database\Eloquent\Model;

class Payment extends Model {}
PHP;

        $code = <<<'PHP'
<?php

namespace Services;

use Models\Order;
use Illuminate\Support\Facades\DB;

class OrderService
{
    public function getOrders()
    {
        return Order::all();
    }

    public function getCustomerStats()
    {
        return DB::table('customer_stats')->get();
    }

    public function getOrderItems()
    {
        return DB::table('order_items')->get();
    }

    public function getPayments()
    {
        return DB::table('payments')->get();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'Models/Order.php' => $orderModel,
            'Models/CustomerStat.php' => $customerStatModel,
            'Models/OrderItem.php' => $orderItemModel,
            'Models/Payment.php' => $paymentModel,
            'Services/OrderService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer([
            'model_paths' => ['Models'],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['Services']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
    }

    public function test_provides_consistency_recommendation(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\Product;
use Illuminate\Support\Facades\DB;

class ProductRepository
{
    public function findAll()
    {
        return Product::all();
    }

    public function getProductCount()
    {
        return DB::table('products')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/ProductRepository.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $issues = $result->getIssues();
        $this->assertGreaterThan(0, count($issues));
        $this->assertStringContainsString('consistent', $issues[0]->recommendation);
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

    public function test_detects_custom_table_names(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Person extends Model
{
    protected $table = 'people';
}
PHP;

        $repositoryCode = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\Person;
use Illuminate\Support\Facades\DB;

class PersonRepository
{
    public function findAll()
    {
        return Person::all();
    }

    public function getCount()
    {
        return DB::table('people')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'Models/Person.php' => $code,
            'Repositories/PersonRepository.php' => $repositoryCode,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('both Eloquent and Query Builder', $result);
    }

    public function test_handles_irregular_pluralization(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\Status;
use Illuminate\Support\Facades\DB;

class StatusRepository
{
    public function findAll()
    {
        return Status::all();
    }

    public function getCount()
    {
        return DB::table('statuses')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/StatusRepository.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('both Eloquent and Query Builder', $result);
    }

    public function test_detects_extended_eloquent_methods(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\Order;
use Illuminate\Support\Facades\DB;

class OrderRepository
{
    public function findOrFail($id)
    {
        return Order::findOrFail($id);
    }

    public function createOrUpdate($data)
    {
        return Order::updateOrCreate(['id' => $data['id']], $data);
    }

    public function getRawCount()
    {
        return DB::table('orders')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/OrderRepository.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('both Eloquent and Query Builder', $result);
    }

    public function test_same_table_mixing_has_high_severity(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\Product;
use Illuminate\Support\Facades\DB;

class ProductRepository
{
    public function findAll()
    {
        return Product::all();
    }

    public function getProductCount()
    {
        return DB::table('products')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/ProductRepository.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $issues = $result->getIssues();
        $this->assertGreaterThan(0, count($issues));

        // Find the issue about mixing on same table
        $sameTableIssue = null;
        foreach ($issues as $issue) {
            if (str_contains($issue->message, 'both Eloquent and Query Builder for table')) {
                $sameTableIssue = $issue;
                break;
            }
        }

        $this->assertNotNull($sameTableIssue, 'Should find same-table mixing issue');
        $this->assertEquals('High', $sameTableIssue->severity->name);
        $this->assertStringContainsString('may bypass global scopes', $sameTableIssue->recommendation);
    }

    public function test_detects_query_builder_via_model_tobase(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\User;
use Illuminate\Support\Facades\DB;

class UserRepository
{
    public function findActive()
    {
        return User::where('active', true)->get();
    }

    public function getCountWithToBase()
    {
        return User::query()->toBase()->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/UserRepository.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('both Eloquent and Query Builder', $result);
    }

    public function test_relationship_queries_not_flagged_without_type_inference(): void
    {
        // Note: This test verifies that relationship queries like $user->posts()->where()
        // are NOT flagged because without proper type inference, we cannot reliably
        // determine what model the relationship resolves to. This reduces false positives.
        $code = <<<'PHP'
<?php

namespace App\Services;

use App\Models\User;
use Illuminate\Support\Facades\DB;

class UserService
{
    public function getUserPosts($user)
    {
        return $user->posts()->where('published', true)->get();
    }

    public function getPostCount()
    {
        return DB::table('posts')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/UserService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // Passes because we can't reliably infer that $user->posts() relates to 'posts' table
        // without runtime type information. This avoids false positives.
        $this->assertPassed($result);
    }

    public function test_respects_whitelist_configuration(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\User;
use Illuminate\Support\Facades\DB;

class LegacyReportRepository
{
    public function findActive()
    {
        return User::where('active', true)->get();
    }

    public function getUserCount()
    {
        return DB::table('users')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/LegacyReportRepository.php' => $code]);

        // Create analyzer with whitelist configuration
        $analyzer = $this->createAnalyzer([
            'whitelist' => ['LegacyReportRepository'],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_method_chaining_patterns(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

use App\Models\Order;
use Illuminate\Support\Facades\DB;

class OrderService
{
    public function getOrders()
    {
        $query = Order::where('status', 'pending');
        $query->where('verified', true);
        return $query->get();
    }

    public function getRawOrders()
    {
        return DB::table('orders')->get();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/OrderService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('both Eloquent and Query Builder', $result);
    }

    public function test_detects_dynamic_model_references(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

use App\Models\Product;
use Illuminate\Support\Facades\DB;

class DynamicQueryService
{
    public function queryModel($modelClass)
    {
        return $modelClass::where('active', true)->get();
    }

    public function getProductCount()
    {
        return DB::table('products')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/DynamicQueryService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // This test verifies the analyzer doesn't crash on dynamic references
        // Actual detection is limited without runtime information
        $this->assertTrue($result->getStatus()->name === 'Passed' || $result->getStatus()->name === 'Failed');
    }

    public function test_passes_when_only_relationship_queries_used(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

use App\Models\User;

class UserPostService
{
    public function getUserPosts($user)
    {
        return $user->posts()->where('published', true)->get();
    }

    public function getUserComments($user)
    {
        return $user->comments()->latest()->get();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/UserPostService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_does_not_flag_factory_or_builder_classes(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

use App\Models\User;
use Illuminate\Support\Facades\DB;

class FactoryService
{
    public function createUser()
    {
        // Factory::create() should not be flagged as model usage
        return Factory::create('user');
    }

    public function buildQuery()
    {
        // Builder::where() should not be flagged as model usage
        return Builder::where('active', true)->get();
    }

    public function getCollection()
    {
        // Collection::where() should not be flagged as model usage
        return Collection::where('active', true)->get();
    }

    public function getUserData()
    {
        return DB::table('users')->get();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/FactoryService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // Should pass - Factory, Builder, Collection are not models
        $this->assertPassed($result);
    }

    public function test_tobase_not_flagged_when_configured(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\User;

class UserRepository
{
    public function findActive()
    {
        return User::where('active', true)->get();
    }

    public function getCountWithToBase()
    {
        // toBase() is used intentionally for performance
        return User::query()->toBase()->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/UserRepository.php' => $code]);

        // Configure to NOT treat toBase as Query Builder usage
        $analyzer = $this->createAnalyzer([
            'treat_tobase_as_query_builder' => false,
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // Should pass because toBase is not flagged when configured
        $this->assertPassed($result);
    }

    public function test_custom_mixing_threshold(): void
    {
        // Models to register so QB tables count toward threshold
        $orderModel = <<<'PHP'
<?php

namespace Models;

use Illuminate\Database\Eloquent\Model;

class Order extends Model {}
PHP;

        $customerStatModel = <<<'PHP'
<?php

namespace Models;

use Illuminate\Database\Eloquent\Model;

class CustomerStat extends Model
{
    protected $table = 'customer_stats';
}
PHP;

        $orderItemModel = <<<'PHP'
<?php

namespace Models;

use Illuminate\Database\Eloquent\Model;

class OrderItem extends Model
{
    protected $table = 'order_items';
}
PHP;

        $paymentModel = <<<'PHP'
<?php

namespace Models;

use Illuminate\Database\Eloquent\Model;

class Payment extends Model {}
PHP;

        $shipmentModel = <<<'PHP'
<?php

namespace Models;

use Illuminate\Database\Eloquent\Model;

class Shipment extends Model {}
PHP;

        $code = <<<'PHP'
<?php

namespace Services;

use Models\Order;
use Illuminate\Support\Facades\DB;

class OrderService
{
    public function getOrders()
    {
        return Order::all();
    }

    public function getCustomerStats()
    {
        return DB::table('customer_stats')->get();
    }

    public function getOrderItems()
    {
        return DB::table('order_items')->get();
    }

    public function getPayments()
    {
        return DB::table('payments')->get();
    }

    public function getShipments()
    {
        return DB::table('shipments')->get();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'Models/Order.php' => $orderModel,
            'Models/CustomerStat.php' => $customerStatModel,
            'Models/OrderItem.php' => $orderItemModel,
            'Models/Payment.php' => $paymentModel,
            'Models/Shipment.php' => $shipmentModel,
            'Services/OrderService.php' => $code,
        ]);

        // With default threshold of 2, this would fail (4 QB tables with models > 2)
        $analyzer = $this->createAnalyzer([
            'model_paths' => ['Models'],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['Services']);

        $result = $analyzer->analyze();
        $this->assertWarning($result);

        // With higher threshold, it should pass
        $analyzer2 = $this->createAnalyzer([
            'model_paths' => ['Models'],
            'mixing_threshold' => 5,
        ]);
        $analyzer2->setBasePath($tempDir);
        $analyzer2->setPaths(['Services']);

        $result2 = $analyzer2->analyze();
        $this->assertPassed($result2);
    }

    public function test_variable_tracking_resets_per_method(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\User;
use App\Models\Product;
use Illuminate\Support\Facades\DB;

class MultiModelRepository
{
    public function getUserQuery()
    {
        // Variable $query tracks User model here
        $query = User::where('active', true);
        return $query->get();
    }

    public function getProductQuery()
    {
        // This $query should NOT inherit User tracking from previous method
        // It's a different scope
        $query = Product::where('available', true);
        return $query->get();
    }

    public function getRawUserData()
    {
        return DB::table('users')->get();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/MultiModelRepository.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // The issue should only be about users table (Eloquent User + DB::table('users'))
        // Not about product because variable tracking resets per method
        $this->assertFailed($result);

        // Should have exactly 1 issue about the 'users' table mixing
        $issues = $result->getIssues();
        $mixedIssue = null;
        foreach ($issues as $issue) {
            if (str_contains($issue->message, 'both Eloquent and Query Builder for table')) {
                $mixedIssue = $issue;
                break;
            }
        }

        $this->assertNotNull($mixedIssue, 'Should detect mixed usage on users table');
        $this->assertStringContainsString('users', $mixedIssue->message);
    }

    public function test_scans_model_with_custom_table_property(): void
    {
        // Model with custom $table property
        $modelCode = <<<'PHP'
<?php

namespace Models;

use Illuminate\Database\Eloquent\Model;

class Person extends Model
{
    protected $table = 'people';
}
PHP;

        // Repository using Person model + DB::table('people')
        $repositoryCode = <<<'PHP'
<?php

namespace Repositories;

use Models\Person;
use Illuminate\Support\Facades\DB;

class PersonRepository
{
    public function findAll()
    {
        return Person::all();
    }

    public function getCount()
    {
        // Uses 'people' table - should match scanned model
        return DB::table('people')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'Models/Person.php' => $modelCode,
            'Repositories/PersonRepository.php' => $repositoryCode,
        ]);

        $analyzer = $this->createAnalyzer([
            'model_paths' => ['Models'],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['Repositories']);

        $result = $analyzer->analyze();

        // Should detect mixing because Person model has $table = 'people'
        // and DB::table('people') is used
        $this->assertFailed($result);
        $this->assertHasIssueContaining('both Eloquent and Query Builder', $result);
        $this->assertHasIssueContaining('people', $result);
    }

    public function test_str_plural_fallback_for_model_without_table_property(): void
    {
        // Model without custom $table property
        $modelCode = <<<'PHP'
<?php

namespace Models;

use Illuminate\Database\Eloquent\Model;

class Category extends Model
{
    // No $table property - should use Str::plural() => 'categories'
}
PHP;

        $repositoryCode = <<<'PHP'
<?php

namespace Repositories;

use Models\Category;
use Illuminate\Support\Facades\DB;

class CategoryRepository
{
    public function findAll()
    {
        return Category::all();
    }

    public function getCount()
    {
        // Uses 'categories' table - matches Str::plural('category')
        return DB::table('categories')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'Models/Category.php' => $modelCode,
            'Repositories/CategoryRepository.php' => $repositoryCode,
        ]);

        $analyzer = $this->createAnalyzer([
            'model_paths' => ['Models'],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['Repositories']);

        $result = $analyzer->analyze();

        // Should detect mixing - Str::plural('category') = 'categories'
        $this->assertFailed($result);
        $this->assertHasIssueContaining('both Eloquent and Query Builder', $result);
    }

    public function test_config_table_mapping_overrides_scanning(): void
    {
        // Model with $table = 'scanned_table'
        $modelCode = <<<'PHP'
<?php

namespace Models;

use Illuminate\Database\Eloquent\Model;

class Widget extends Model
{
    protected $table = 'scanned_table';
}
PHP;

        $repositoryCode = <<<'PHP'
<?php

namespace Repositories;

use Models\Widget;
use Illuminate\Support\Facades\DB;

class WidgetRepository
{
    public function findAll()
    {
        return Widget::all();
    }

    public function getCount()
    {
        // Uses 'config_override_table' - matches config override
        return DB::table('config_override_table')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'Models/Widget.php' => $modelCode,
            'Repositories/WidgetRepository.php' => $repositoryCode,
        ]);

        $analyzer = $this->createAnalyzer([
            'model_paths' => ['Models'],
            'table_mappings' => [
                'Models\\Widget' => 'config_override_table',
            ],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['Repositories']);

        $result = $analyzer->analyze();

        // Config mapping overrides scanned $table property
        // Widget maps to 'config_override_table', DB::table('config_override_table') matches
        $this->assertFailed($result);
        $this->assertHasIssueContaining('both Eloquent and Query Builder', $result);
    }

    public function test_nested_model_directories_scanned(): void
    {
        // Model in nested directory
        $modelCode = <<<'PHP'
<?php

namespace Models\Admin;

use Illuminate\Database\Eloquent\Model;

class AdminUser extends Model
{
    protected $table = 'admin_users';
}
PHP;

        $repositoryCode = <<<'PHP'
<?php

namespace Repositories;

use Models\Admin\AdminUser;
use Illuminate\Support\Facades\DB;

class AdminRepository
{
    public function findAll()
    {
        return AdminUser::all();
    }

    public function getCount()
    {
        return DB::table('admin_users')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'Models/Admin/AdminUser.php' => $modelCode,
            'Repositories/AdminRepository.php' => $repositoryCode,
        ]);

        $analyzer = $this->createAnalyzer([
            'model_paths' => ['Models'],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['Repositories']);

        $result = $analyzer->analyze();

        // Should detect mixing - nested model directory is scanned
        $this->assertFailed($result);
        $this->assertHasIssueContaining('both Eloquent and Query Builder', $result);
        $this->assertHasIssueContaining('admin_users', $result);
    }

    public function test_multiple_models_in_registry(): void
    {
        $userModel = <<<'PHP'
<?php

namespace Models;

use Illuminate\Database\Eloquent\Model;

class User extends Model
{
    // Default: users table via Str::plural
}
PHP;

        $personModel = <<<'PHP'
<?php

namespace Models;

use Illuminate\Database\Eloquent\Model;

class Person extends Model
{
    protected $table = 'people';
}
PHP;

        $repositoryCode = <<<'PHP'
<?php

namespace Repositories;

use Models\User;
use Models\Person;
use Illuminate\Support\Facades\DB;

class MixedRepository
{
    public function findUsers()
    {
        return User::all();
    }

    public function findPeople()
    {
        return Person::all();
    }

    public function getUserCount()
    {
        return DB::table('users')->count();
    }

    public function getPeopleCount()
    {
        return DB::table('people')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'Models/User.php' => $userModel,
            'Models/Person.php' => $personModel,
            'Repositories/MixedRepository.php' => $repositoryCode,
        ]);

        $analyzer = $this->createAnalyzer([
            'model_paths' => ['Models'],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['Repositories']);

        $result = $analyzer->analyze();

        // Should detect mixing on both tables
        $this->assertFailed($result);
        $issues = $result->getIssues();

        // Check for issues mentioning both tables
        $usersIssue = false;
        $peopleIssue = false;
        foreach ($issues as $issue) {
            if (str_contains($issue->message, 'users')) {
                $usersIssue = true;
            }
            if (str_contains($issue->message, 'people')) {
                $peopleIssue = true;
            }
        }

        $this->assertTrue($usersIssue, 'Should detect mixed usage on users table');
        $this->assertTrue($peopleIssue, 'Should detect mixed usage on people table');
    }

    public function test_detects_chained_tobase_calls(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\User;

class UserRepository
{
    public function findActive()
    {
        return User::where('active', true)->get();
    }

    public function getCountWithChainedToBase()
    {
        // Chained method calls before toBase()
        return User::query()
            ->where('active', true)
            ->orderBy('name')
            ->toBase()
            ->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/UserRepository.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('both Eloquent and Query Builder', $result);
    }

    public function test_no_mixing_when_tables_differ(): void
    {
        // Model with custom table
        $modelCode = <<<'PHP'
<?php

namespace Models;

use Illuminate\Database\Eloquent\Model;

class Item extends Model
{
    protected $table = 'inventory_items';
}
PHP;

        $repositoryCode = <<<'PHP'
<?php

namespace Repositories;

use Models\Item;
use Illuminate\Support\Facades\DB;

class ItemRepository
{
    public function findAll()
    {
        // Uses Item model -> 'inventory_items' table
        return Item::all();
    }

    public function getOtherData()
    {
        // Uses different table - no mixing
        return DB::table('other_table')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'Models/Item.php' => $modelCode,
            'Repositories/ItemRepository.php' => $repositoryCode,
        ]);

        $analyzer = $this->createAnalyzer([
            'model_paths' => ['Models'],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['Repositories']);

        $result = $analyzer->analyze();

        // Should pass - different tables used
        $this->assertPassed($result);
    }

    public function test_system_tables_without_models_not_counted_toward_threshold(): void
    {
        // This test verifies the fix for false positives: using Eloquent for business models
        // while using Query Builder for system tables (jobs, cache, sessions) should NOT
        // trigger the "significant mixing" warning.

        $userModel = <<<'PHP'
<?php

namespace Models;

use Illuminate\Database\Eloquent\Model;

class User extends Model {}
PHP;

        $repositoryCode = <<<'PHP'
<?php

namespace Repositories;

use Models\User;
use Illuminate\Support\Facades\DB;

class UserRepository
{
    public function findActive()
    {
        // Business logic using Eloquent
        return User::where('active', true)->get();
    }

    public function clearOldJobs()
    {
        // System table - no model exists for 'jobs'
        return DB::table('jobs')->where('created_at', '<', now()->subDays(7))->delete();
    }

    public function flushCache()
    {
        // System table - no model exists for 'cache'
        return DB::table('cache')->truncate();
    }

    public function expireSessions()
    {
        // System table - no model exists for 'sessions'
        return DB::table('sessions')->where('last_activity', '<', now()->subHours(24))->delete();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'Models/User.php' => $userModel,
            'Repositories/UserRepository.php' => $repositoryCode,
        ]);

        $analyzer = $this->createAnalyzer([
            'model_paths' => ['Models'],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['Repositories']);

        $result = $analyzer->analyze();

        // Should pass - jobs, cache, sessions don't have models so they don't count toward threshold
        $this->assertPassed($result);
    }

    public function test_recognizes_models_extending_custom_base_model(): void
    {
        // BaseModel extends Model
        $baseModelCode = <<<'PHP'
<?php

namespace Models;

use Illuminate\Database\Eloquent\Model;

abstract class BaseModel extends Model
{
    // Common functionality for all models
}
PHP;

        // User extends BaseModel (not directly Model)
        $userModelCode = <<<'PHP'
<?php

namespace Models;

class User extends BaseModel
{
    protected $table = 'users';
}
PHP;

        // Repository using User model + DB::table('users')
        $repositoryCode = <<<'PHP'
<?php

namespace Repositories;

use Models\User;
use Illuminate\Support\Facades\DB;

class UserRepository
{
    public function findAll()
    {
        return User::all();
    }

    public function getCount()
    {
        return DB::table('users')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'Models/BaseModel.php' => $baseModelCode,
            'Models/User.php' => $userModelCode,
            'Repositories/UserRepository.php' => $repositoryCode,
        ]);

        $analyzer = $this->createAnalyzer([
            'model_paths' => ['Models'],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['Repositories']);

        $result = $analyzer->analyze();

        // Should detect mixing because User extends BaseModel extends Model
        $this->assertFailed($result);
        $this->assertHasIssueContaining('both Eloquent and Query Builder', $result);
        $this->assertHasIssueContaining('users', $result);
    }

    public function test_handles_deep_inheritance_chains(): void
    {
        // BaseModel extends Model
        $baseModelCode = <<<'PHP'
<?php

namespace Models;

use Illuminate\Database\Eloquent\Model;

abstract class BaseModel extends Model {}
PHP;

        // TenantModel extends BaseModel
        $tenantModelCode = <<<'PHP'
<?php

namespace Models;

abstract class TenantModel extends BaseModel
{
    // Adds tenant scoping
}
PHP;

        // Post extends TenantModel (3-level deep inheritance)
        $postModelCode = <<<'PHP'
<?php

namespace Models;

class Post extends TenantModel
{
    protected $table = 'posts';
}
PHP;

        // Repository using Post model + DB::table('posts')
        $repositoryCode = <<<'PHP'
<?php

namespace Repositories;

use Models\Post;
use Illuminate\Support\Facades\DB;

class PostRepository
{
    public function findAll()
    {
        return Post::all();
    }

    public function getCount()
    {
        return DB::table('posts')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'Models/BaseModel.php' => $baseModelCode,
            'Models/TenantModel.php' => $tenantModelCode,
            'Models/Post.php' => $postModelCode,
            'Repositories/PostRepository.php' => $repositoryCode,
        ]);

        $analyzer = $this->createAnalyzer([
            'model_paths' => ['Models'],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['Repositories']);

        $result = $analyzer->analyze();

        // Should detect mixing through deep inheritance chain
        $this->assertFailed($result);
        $this->assertHasIssueContaining('both Eloquent and Query Builder', $result);
        $this->assertHasIssueContaining('posts', $result);
    }

    public function test_handles_multiple_custom_base_models(): void
    {
        // BaseModel extends Model
        $baseModelCode = <<<'PHP'
<?php

namespace Models;

use Illuminate\Database\Eloquent\Model;

abstract class BaseModel extends Model {}
PHP;

        // SoftDeleteModel extends Model (different base)
        $softDeleteModelCode = <<<'PHP'
<?php

namespace Models;

use Illuminate\Database\Eloquent\Model;

abstract class SoftDeleteModel extends Model
{
    // Uses soft deletes
}
PHP;

        // User extends BaseModel
        $userModelCode = <<<'PHP'
<?php

namespace Models;

class User extends BaseModel
{
    protected $table = 'users';
}
PHP;

        // Post extends SoftDeleteModel
        $postModelCode = <<<'PHP'
<?php

namespace Models;

class Post extends SoftDeleteModel
{
    protected $table = 'posts';
}
PHP;

        // Repository using both models + DB::table
        $repositoryCode = <<<'PHP'
<?php

namespace Repositories;

use Models\User;
use Models\Post;
use Illuminate\Support\Facades\DB;

class MixedRepository
{
    public function findUsers()
    {
        return User::all();
    }

    public function findPosts()
    {
        return Post::all();
    }

    public function getUserCount()
    {
        return DB::table('users')->count();
    }

    public function getPostCount()
    {
        return DB::table('posts')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'Models/BaseModel.php' => $baseModelCode,
            'Models/SoftDeleteModel.php' => $softDeleteModelCode,
            'Models/User.php' => $userModelCode,
            'Models/Post.php' => $postModelCode,
            'Repositories/MixedRepository.php' => $repositoryCode,
        ]);

        $analyzer = $this->createAnalyzer([
            'model_paths' => ['Models'],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['Repositories']);

        $result = $analyzer->analyze();

        // Should detect mixing on both tables (each uses different base class)
        $this->assertFailed($result);
        $issues = $result->getIssues();

        $usersIssue = false;
        $postsIssue = false;
        foreach ($issues as $issue) {
            if (str_contains($issue->message, 'users')) {
                $usersIssue = true;
            }
            if (str_contains($issue->message, 'posts')) {
                $postsIssue = true;
            }
        }

        $this->assertTrue($usersIssue, 'Should detect mixed usage on users table');
        $this->assertTrue($postsIssue, 'Should detect mixed usage on posts table');
    }

    public function test_non_model_classes_not_included_in_registry(): void
    {
        // Service class that does NOT extend Model
        $serviceCode = <<<'PHP'
<?php

namespace Models;

class UserService
{
    protected $table = 'user_services';
}
PHP;

        // Actual model
        $userModelCode = <<<'PHP'
<?php

namespace Models;

use Illuminate\Database\Eloquent\Model;

class User extends Model {}
PHP;

        // Repository code
        $repositoryCode = <<<'PHP'
<?php

namespace Repositories;

use Models\User;
use Illuminate\Support\Facades\DB;

class UserRepository
{
    public function findUsers()
    {
        return User::all();
    }

    public function getServiceCount()
    {
        // This should NOT be flagged - UserService is not a model
        return DB::table('user_services')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'Models/UserService.php' => $serviceCode,
            'Models/User.php' => $userModelCode,
            'Repositories/UserRepository.php' => $repositoryCode,
        ]);

        $analyzer = $this->createAnalyzer([
            'model_paths' => ['Models'],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['Repositories']);

        $result = $analyzer->analyze();

        // Should pass - UserService is not a model, so user_services table is not in registry
        $this->assertPassed($result);
    }

    public function test_model_extending_authenticatable(): void
    {
        // User extends Authenticatable (common Laravel pattern)
        $userModelCode = <<<'PHP'
<?php

namespace Models;

use Illuminate\Foundation\Auth\User as Authenticatable;

class User extends Authenticatable
{
    protected $table = 'users';
}
PHP;

        // Repository using User model + DB::table('users')
        $repositoryCode = <<<'PHP'
<?php

namespace Repositories;

use Models\User;
use Illuminate\Support\Facades\DB;

class UserRepository
{
    public function findAll()
    {
        return User::all();
    }

    public function getCount()
    {
        return DB::table('users')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'Models/User.php' => $userModelCode,
            'Repositories/UserRepository.php' => $repositoryCode,
        ]);

        $analyzer = $this->createAnalyzer([
            'model_paths' => ['Models'],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['Repositories']);

        $result = $analyzer->analyze();

        // Should detect mixing - User extends Authenticatable which is a known base
        $this->assertFailed($result);
        $this->assertHasIssueContaining('both Eloquent and Query Builder', $result);
    }

    public function test_custom_base_extending_authenticatable(): void
    {
        // BaseUser extends Authenticatable
        $baseUserCode = <<<'PHP'
<?php

namespace Models;

use Illuminate\Foundation\Auth\User as Authenticatable;

abstract class BaseUser extends Authenticatable {}
PHP;

        // Admin extends BaseUser
        $adminModelCode = <<<'PHP'
<?php

namespace Models;

class Admin extends BaseUser
{
    protected $table = 'admins';
}
PHP;

        // Repository using Admin model + DB::table('admins')
        $repositoryCode = <<<'PHP'
<?php

namespace Repositories;

use Models\Admin;
use Illuminate\Support\Facades\DB;

class AdminRepository
{
    public function findAll()
    {
        return Admin::all();
    }

    public function getCount()
    {
        return DB::table('admins')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'Models/BaseUser.php' => $baseUserCode,
            'Models/Admin.php' => $adminModelCode,
            'Repositories/AdminRepository.php' => $repositoryCode,
        ]);

        $analyzer = $this->createAnalyzer([
            'model_paths' => ['Models'],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['Repositories']);

        $result = $analyzer->analyze();

        // Should detect mixing through BaseUser -> Authenticatable chain
        $this->assertFailed($result);
        $this->assertHasIssueContaining('both Eloquent and Query Builder', $result);
        $this->assertHasIssueContaining('admins', $result);
    }

    public function test_detects_table_from_get_table_method(): void
    {
        // Model with getTable() method returning string literal
        $modelCode = <<<'PHP'
<?php

namespace Models;

use Illuminate\Database\Eloquent\Model;

class AuditLog extends Model
{
    public function getTable(): string
    {
        return 'audit_logs';
    }
}
PHP;

        // Repository using AuditLog model + DB::table('audit_logs')
        $repositoryCode = <<<'PHP'
<?php

namespace Repositories;

use Models\AuditLog;
use Illuminate\Support\Facades\DB;

class AuditLogRepository
{
    public function findAll()
    {
        return AuditLog::all();
    }

    public function getCount()
    {
        return DB::table('audit_logs')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'Models/AuditLog.php' => $modelCode,
            'Repositories/AuditLogRepository.php' => $repositoryCode,
        ]);

        $analyzer = $this->createAnalyzer([
            'model_paths' => ['Models'],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['Repositories']);

        $result = $analyzer->analyze();

        // Should detect mixing because getTable() returns 'audit_logs'
        $this->assertFailed($result);
        $this->assertHasIssueContaining('both Eloquent and Query Builder', $result);
        $this->assertHasIssueContaining('audit_logs', $result);
    }

    public function test_get_table_method_takes_precedence_over_property(): void
    {
        // Model with both $table property and getTable() method
        $modelCode = <<<'PHP'
<?php

namespace Models;

use Illuminate\Database\Eloquent\Model;

class Document extends Model
{
    protected $table = 'wrong_table';

    public function getTable(): string
    {
        return 'documents';
    }
}
PHP;

        // Repository that uses getTable() value (not $table property)
        $repositoryCode = <<<'PHP'
<?php

namespace Repositories;

use Models\Document;
use Illuminate\Support\Facades\DB;

class DocumentRepository
{
    public function findAll()
    {
        return Document::all();
    }

    public function getCount()
    {
        // Uses 'documents' - should match getTable() return, not $table property
        return DB::table('documents')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'Models/Document.php' => $modelCode,
            'Repositories/DocumentRepository.php' => $repositoryCode,
        ]);

        $analyzer = $this->createAnalyzer([
            'model_paths' => ['Models'],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['Repositories']);

        $result = $analyzer->analyze();

        // Should detect mixing - getTable() returns 'documents', DB::table('documents') matches
        $this->assertFailed($result);
        $this->assertHasIssueContaining('both Eloquent and Query Builder', $result);
        $this->assertHasIssueContaining('documents', $result);
    }

    public function test_dynamic_get_table_falls_back_to_property(): void
    {
        // Model with dynamic getTable() (uses concatenation)
        $modelCode = <<<'PHP'
<?php

namespace Models;

use Illuminate\Database\Eloquent\Model;

class TenantUser extends Model
{
    protected $table = 'tenant_users';

    public function getTable(): string
    {
        return tenant()->id . '_users';
    }
}
PHP;

        // Repository that uses $table property value
        $repositoryCode = <<<'PHP'
<?php

namespace Repositories;

use Models\TenantUser;
use Illuminate\Support\Facades\DB;

class TenantUserRepository
{
    public function findAll()
    {
        return TenantUser::all();
    }

    public function getCount()
    {
        // Uses $table property fallback since getTable() is dynamic
        return DB::table('tenant_users')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'Models/TenantUser.php' => $modelCode,
            'Repositories/TenantUserRepository.php' => $repositoryCode,
        ]);

        $analyzer = $this->createAnalyzer([
            'model_paths' => ['Models'],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['Repositories']);

        $result = $analyzer->analyze();

        // Should detect mixing - dynamic getTable() falls back to $table='tenant_users'
        $this->assertFailed($result);
        $this->assertHasIssueContaining('both Eloquent and Query Builder', $result);
        $this->assertHasIssueContaining('tenant_users', $result);
    }

    public function test_config_based_get_table_uses_str_plural_fallback(): void
    {
        // Model with config-based getTable() (no $table property)
        $modelCode = <<<'PHP'
<?php

namespace Models;

use Illuminate\Database\Eloquent\Model;

class Setting extends Model
{
    // No $table property

    public function getTable(): string
    {
        return config('database.tables.settings', 'settings');
    }
}
PHP;

        // Repository that uses Str::plural('setting') = 'settings'
        $repositoryCode = <<<'PHP'
<?php

namespace Repositories;

use Models\Setting;
use Illuminate\Support\Facades\DB;

class SettingRepository
{
    public function findAll()
    {
        return Setting::all();
    }

    public function getCount()
    {
        // Uses Str::plural fallback since getTable() is dynamic and no $table property
        return DB::table('settings')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'Models/Setting.php' => $modelCode,
            'Repositories/SettingRepository.php' => $repositoryCode,
        ]);

        $analyzer = $this->createAnalyzer([
            'model_paths' => ['Models'],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['Repositories']);

        $result = $analyzer->analyze();

        // Should detect mixing - config() is dynamic, falls back to Str::plural('setting')='settings'
        $this->assertFailed($result);
        $this->assertHasIssueContaining('both Eloquent and Query Builder', $result);
    }

    public function test_mixed_usage_reports_line_of_query_builder_call(): void
    {
        $dir = $this->createTempDirectory([
            'app/Models/Post.php' => '<?php namespace App\Models; use Illuminate\Database\Eloquent\Model; class Post extends Model {}',
            'app/Repositories/PostRepository.php' => '<?php
namespace App\Repositories;
use App\Models\Post;
use Illuminate\Support\Facades\DB;

class PostRepository
{
    public function summary(): array
    {
        $count = Post::count();
        $raw = DB::table(\'posts\')->value(\'legacy_col\');
        return [$count, $raw];
    }
}',
        ]);

        $analyzer = $this->createAnalyzer([
            'model_paths' => ['app/Models'],
        ]);
        $analyzer->setBasePath($dir);
        $analyzer->setPaths(['app/Repositories']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $issues = $result->getIssues();
        $this->assertNotEmpty($issues);

        // The issue should point to the DB::table() call (line 11), not Post::count() (line 10)
        $this->assertNotNull($issues[0]->location);
        $this->assertSame(11, $issues[0]->location->line);
    }

    public function test_tobase_mixed_usage_reports_line_of_tobase_call(): void
    {
        $dir = $this->createTempDirectory([
            'app/Models/Order.php' => '<?php namespace App\Models; use Illuminate\Database\Eloquent\Model; class Order extends Model {}',
            'app/Services/OrderService.php' => '<?php
namespace App\Services;
use App\Models\Order;

class OrderService
{
    public function process(): void
    {
        $count = Order::count();
        $qb = Order::query()->toBase();
    }
}',
        ]);

        $analyzer = $this->createAnalyzer([
            'model_paths' => ['app/Models'],
            'treat_tobase_as_query_builder' => true,
        ]);
        $analyzer->setBasePath($dir);
        $analyzer->setPaths(['app/Services']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $issues = $result->getIssues();
        $this->assertNotEmpty($issues);

        // The issue should point to the toBase() call (line 10), not Order::count() (line 9)
        $this->assertNotNull($issues[0]->location);
        $this->assertSame(10, $issues[0]->location->line);
    }

    public function test_model_scope_class_is_not_treated_as_a_model(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

use App\Models\Scopes\ActiveScope;
use Illuminate\Support\Facades\DB;

class ReportService
{
    public function run()
    {
        $a = ActiveScope::where('x', 1)->get();
        $b = DB::table('active_scopes')->where('y', 2)->get();

        return [$a, $b];
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Services/ReportService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // Before this change, ActiveScope counted as a model and its inferred table
        // (active_scopes) collided with the DB::table('active_scopes') call, so this
        // was flagged as mixing. The helper sub-namespace App\Models\Scopes is now
        // excluded, so ActiveScope is not treated as a model and there is no mixing.
        $this->assertPassed($result);
    }

    public function test_an_anonymous_class_does_not_split_a_class_mixing_verdict(): void
    {
        // The query-builder read is on one side of the anonymous class and the Eloquent
        // read on the other. Both are evidence about the same class and the same table.
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\Product;
use Illuminate\Support\Facades\DB;

class ProductRepository
{
    public function summary()
    {
        $count = DB::table('products')->count();

        $stamp = new class
        {
            public function at(): string
            {
                return 'now';
            }
        };

        return [$count, Product::all(), $stamp->at()];
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/ProductRepository.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('both Eloquent and Query Builder for table "products"', $result);
        $this->assertHasIssueContaining('Class "ProductRepository"', $result);
    }

    public function test_a_mixing_verdict_is_not_attributed_to_an_anonymous_class(): void
    {
        // Both reads precede the anonymous class, so the verdict is already decided when
        // it is entered. Leaving it must not publish that verdict under its own name.
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\Product;
use Illuminate\Support\Facades\DB;

class ProductRepository
{
    public function summary()
    {
        $count = DB::table('products')->count();
        $all = Product::all();

        $stamp = new class
        {
            public function at(): string
            {
                return 'now';
            }
        };

        return [$count, $all, $stamp->at()];
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/ProductRepository.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertStringContainsString('Class "ProductRepository"', $issues[0]->message);
    }

    public function test_a_model_whose_method_declares_an_anonymous_class_keeps_its_table(): void
    {
        $model = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Member extends Model
{
    protected $table = 'people';

    public function stamper(): object
    {
        return new class
        {
            public function at(): string
            {
                return 'now';
            }
        };
    }
}
PHP;

        $repository = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\Member;
use Illuminate\Support\Facades\DB;

class MemberRepository
{
    public function all()
    {
        return Member::all();
    }

    public function count()
    {
        return DB::table('people')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/Member.php' => $model,
            'app/Repositories/MemberRepository.php' => $repository,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Without the model's own $table the Eloquent read is filed under "members",
        // so the shared table never looks shared.
        $this->assertFailed($result);
        $this->assertHasIssueContaining('both Eloquent and Query Builder for table "people"', $result);
    }

    public function test_an_anonymous_class_that_mixes_on_its_own_is_reported_under_its_enclosing_class(): void
    {
        // An anonymous class has no name of its own, but the mixing is still real and the
        // reader still has somewhere to go. It is reported after the declaration that
        // encloses it, so the subject names something that can be opened.
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\Product;
use Illuminate\Support\Facades\DB;

class ProductRepository
{
    public function summary()
    {
        $probe = new class
        {
            public function check(): array
            {
                return [DB::table('products')->count(), Product::all()];
            }
        };

        return $probe->check();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/ProductRepository.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('both Eloquent and Query Builder for table "products"', $result);
        $this->assertHasIssueContaining('Class "ProductRepository@anonymous"', $result);
    }

    public function test_an_anonymous_class_is_named_after_what_it_extends(): void
    {
        // PHP names an anonymous class after its parent, so a migration reads as
        // Migration@anonymous in a stack trace. The report uses the same subject.
        $code = <<<'PHP'
<?php

use App\Models\Order;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

return new class extends Migration
{
    public function up()
    {
        DB::table('orders')->update(['migrated' => true]);

        return Order::all();
    }
};
PHP;

        $tempDir = $this->createTempDirectory(['migrate_orders.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('both Eloquent and Query Builder for table "orders"', $result);
        // PHP spells the parent as it resolves it, so the subject is the imported class's
        // full name. Asserted from the opening quote, because the short spelling is a
        // substring of the full one, and a change to the message is a change to every
        // baseline holding it.
        $this->assertHasIssueContaining('Class "Illuminate\\Database\\Migrations\\Migration@anonymous" uses', $result);
    }

    public function test_an_anonymous_class_is_named_after_the_interface_it_implements(): void
    {
        // With no parent to borrow from, PHP uses the first interface instead.
        $code = <<<'PHP'
<?php

namespace App\Jobs;

use App\Models\Payment;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Support\Facades\DB;

class PaymentDispatcher
{
    public function make(): ShouldQueue
    {
        return new class implements ShouldQueue
        {
            public function handle(): void
            {
                DB::table('payments')->update(['queued' => true]);

                Payment::all();
            }
        };
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Jobs/PaymentDispatcher.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('Class "Illuminate\\Contracts\\Queue\\ShouldQueue@anonymous" uses', $result);
    }

    public function test_an_anonymous_class_with_nothing_to_name_it_after_falls_back(): void
    {
        // No parent, no interface and no enclosing declaration. The subject still has to be
        // stable, because the message text is what a baseline hashes.
        $code = <<<'PHP'
<?php

use App\Models\Invoice;
use Illuminate\Support\Facades\DB;

return new class
{
    public function run()
    {
        DB::table('invoices')->update(['seen' => true]);

        return Invoice::all();
    }
};
PHP;

        $tempDir = $this->createTempDirectory(['run_invoices.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('Class "class@anonymous"', $result);
    }

    public function test_a_trait_declared_above_the_class_counts_toward_its_verdict(): void
    {
        // The trait's query runs as part of the class that composes it, so the two halves of
        // the mixing belong to one verdict even though the declarations are separate.
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\User;
use Illuminate\Support\Facades\DB;

trait QueriesUsers
{
    public function raw()
    {
        return DB::table('users')->count();
    }
}

class UserRepository
{
    use QueriesUsers;

    public function all()
    {
        return User::all();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/UserRepository.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('both Eloquent and Query Builder for table "users"', $result);
    }

    public function test_a_function_declared_above_the_class_counts_toward_its_verdict(): void
    {
        // Same evidence, reached through a file-level function rather than a trait.
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\Order;
use Illuminate\Support\Facades\DB;

function rawOrderCount()
{
    return DB::table('orders')->count();
}

class OrderRepository
{
    public function all()
    {
        return Order::all();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/OrderRepository.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('both Eloquent and Query Builder for table "orders"', $result);
    }

    public function test_a_second_class_does_not_inherit_the_first_class_evidence(): void
    {
        // The counterpart to the two tests above: inheriting file-level evidence must not
        // become inheriting a sibling's, or every later class in the file reads as mixing.
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\Invoice;
use Illuminate\Support\Facades\DB;

class InvoiceWriter
{
    public function bump()
    {
        return DB::table('invoices')->increment('version');
    }
}

class InvoiceReader
{
    public function all()
    {
        return Invoice::all();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/Invoices.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $this->assertPassed($analyzer->analyze());
    }

    public function test_a_nested_class_does_not_lose_the_methods_variable_tracking(): void
    {
        // query() is not itself a recorded Eloquent method, so the only evidence on the
        // Eloquent side is the read through $query AFTER the anonymous class. If the nested
        // declaration takes the method's variable map with it, the mixing goes unseen.
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\User;
use Illuminate\Support\Facades\DB;

class UserRepository
{
    public function audit()
    {
        $query = User::query();

        $stamp = new class
        {
            public function at(): string
            {
                return 'now';
            }
        };

        $query->where('active', 1);

        return [DB::table('users')->count(), $stamp->at()];
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/UserRepository.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('both Eloquent and Query Builder for table "users"', $result);
    }

    public function test_tracks_a_model_assigned_through_an_imported_spelling(): void
    {
        // The model is written the way application code writes it, imported rather than spelled
        // out. Nothing else in the class books the Eloquent side: query() is skipped by the
        // direct path on purpose, so the variable map is the only thing that can see this, and
        // the map is only populated if the assignment's class name is read after resolution.
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\User;
use Illuminate\Support\Facades\DB;

class UserRepository
{
    public function audit()
    {
        $query = User::query();
        $query->where('active', 1);

        return DB::table('users')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/UserRepository.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('uses both Eloquent and Query Builder for table "users"', $result);
    }

    public function test_counts_a_query_builder_write_through_an_aliased_db_import(): void
    {
        // A class that manages global scopes is spared unless it also writes through the query
        // builder, and that write is recognised from the root of the chain, below the node the
        // check runs on. Aliasing the facade is what tells the two apart: read before
        // resolution the root spells "Database", which is no facade, and the write goes
        // uncounted, so the class keeps an exemption it has not earned.
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\User;
use Illuminate\Support\Facades\DB as Database;

class TenantRepository
{
    public function purge()
    {
        User::where('stale', 1)->get();
        User::withoutGlobalScope('tenant')->get();

        Database::table('users')->update(['active' => 0]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/TenantRepository.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('uses both Eloquent and Query Builder for table "users"', $result);
    }

    public function test_a_variable_rebound_to_an_untracked_expression_loses_its_model_attribution(): void
    {
        // The model builder is replaced before anything is queried through it, so the only
        // query this method issues is the Query Builder one. An attribution that outlives the
        // assignment that created it books an Eloquent read that never happens, and that is
        // the whole Eloquent side of the mixing verdict.
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\User;
use Illuminate\Support\Facades\DB;

class Repo
{
    public function totals()
    {
        $query = User::query();
        $query = $this->buildRawQuery();

        DB::table('users')->count();

        return $query->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/Repo.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
        $this->assertIssueCount(0, $result);
    }

    public function test_a_closure_parameter_does_not_inherit_the_enclosing_model_attribution(): void
    {
        // $query names a parameter of the closure, which is a binding of its own and has
        // nothing to do with the builder the method assigned. Reusing the name is ordinary,
        // and reading the outer attribution through it invents an Eloquent read on users.
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\User;
use Illuminate\Support\Facades\DB;

class Repo
{
    public function totals($rows)
    {
        $query = User::query();
        $this->applyFilters($query);

        DB::table('users')->count();

        return collect($rows)->map(function ($query) {
            return $query->get();
        });
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/Repo.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
        $this->assertIssueCount(0, $result);
    }

    public function test_an_arrow_function_parameter_does_not_inherit_the_enclosing_model_attribution(): void
    {
        // An arrow function captures the enclosing scope, so its own parameter is the one
        // spelling of $query that definitely is not the builder assigned above it.
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\User;
use Illuminate\Support\Facades\DB;

class Repo
{
    public function totals($rows)
    {
        $query = User::query();
        $this->applyFilters($query);

        DB::table('users')->count();

        return array_map(fn ($query) => $query->first(), $rows);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/Repo.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
        $this->assertIssueCount(0, $result);
    }

    public function test_a_foreach_value_variable_loses_the_model_attribution_it_overwrites(): void
    {
        // A foreach value binds in the enclosing scope rather than a new one, so this really
        // does overwrite $query. The attribution has to go with it, and stay gone after the
        // loop, because nothing knows what the iterated values are.
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\User;
use Illuminate\Support\Facades\DB;

class Repo
{
    public function totals($rows)
    {
        $query = User::query();
        $this->applyFilters($query);

        DB::table('users')->count();

        foreach ($rows as $query) {
            $query->get();
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/Repo.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
        $this->assertIssueCount(0, $result);
    }

    public function test_a_function_parameter_does_not_inherit_a_file_level_model_attribution(): void
    {
        // A function declared beside the class has its own scope, and what the file assigned
        // above it is not in it. The file level is worth covering because what a file gathers
        // ahead of the outermost class is deliberately carried into that class's verdict.
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\User;
use Illuminate\Support\Facades\DB;

$query = User::query();

function summarise($query)
{
    return $query->get();
}

class Repo
{
    public function totals()
    {
        return DB::table('users')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/Repo.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
        $this->assertIssueCount(0, $result);
    }

    public function test_a_closure_that_imports_a_tracked_variable_keeps_its_model_attribution(): void
    {
        // The closure does not reuse the name, it imports the variable, so the query it runs
        // really is the one the method built. Scoping a closure must not cost this: the class
        // reads users through Eloquent and through the query builder, which is the mixing the
        // analyzer exists to report.
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\User;
use Illuminate\Support\Facades\DB;

class Repo
{
    public function totals($rows)
    {
        $query = User::query();

        DB::table('users')->count();

        return collect($rows)->map(function ($row) use ($query) {
            return $query->get();
        });
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/Repo.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('uses both Eloquent and Query Builder for table "users"', $result);
    }

    public function test_an_arrow_function_keeps_an_enclosing_attribution_it_does_not_shadow(): void
    {
        // An arrow function captures the enclosing scope without an import list, so a name it
        // does not declare as a parameter is the enclosing one.
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\User;
use Illuminate\Support\Facades\DB;

class Repo
{
    public function totals($rows)
    {
        $query = User::query();

        DB::table('users')->count();

        return array_map(fn ($row) => $query->first(), $rows);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/Repo.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('uses both Eloquent and Query Builder for table "users"', $result);
    }

    public function test_a_variable_is_still_tracked_after_a_closure_shadowed_its_name(): void
    {
        // The closure's parameter is gone once the closure is, and the method's own $query is
        // the one that was there all along. Scoping that does not hand the enclosing map back
        // would silence every read after the first callback in the method.
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\User;
use Illuminate\Support\Facades\DB;

class Repo
{
    public function totals($rows)
    {
        $query = User::query();

        collect($rows)->map(function ($query) {
            return $query->get();
        });

        $query->where('active', 1);

        return DB::table('users')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/Repo.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('uses both Eloquent and Query Builder for table "users"', $result);
    }

    public function test_a_destructured_rebind_loses_the_model_attribution(): void
    {
        // Destructuring rebinds every name it names, so an attribution one of them carried is
        // as stale afterwards as it would be after a plain assignment. php-parser gives the
        // same node for every spelling of it, list() and [] alike.
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\User;
use Illuminate\Support\Facades\DB;

class Repo
{
    public function totals(array $rows)
    {
        $query = User::query();
        [$query, $label] = $rows;

        DB::table('users')->count();

        return [$query->count(), $label];
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/Repo.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
        $this->assertIssueCount(0, $result);
    }

    public function test_a_nested_destructured_rebind_loses_the_model_attribution(): void
    {
        // A destructuring target nests, so the names it binds are not all one level down.
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\User;
use Illuminate\Support\Facades\DB;

class Repo
{
    public function totals(array $rows)
    {
        $query = User::query();
        [[$query], $label] = $rows;

        DB::table('users')->count();

        return [$query->count(), $label];
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/Repo.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
        $this->assertIssueCount(0, $result);
    }

    public function test_a_destructured_foreach_value_loses_the_model_attribution(): void
    {
        // The foreach value is a destructuring target rather than a plain variable, and it
        // binds in the enclosing scope just the same.
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\User;
use Illuminate\Support\Facades\DB;

class Repo
{
    public function totals(array $rows)
    {
        $query = User::query();

        foreach ($rows as [$query, $label]) {
            $query->count();
        }

        DB::table('users')->count();

        return $rows;
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/Repo.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
        $this->assertIssueCount(0, $result);
    }

    public function test_a_rebind_by_reference_loses_the_model_attribution(): void
    {
        // Binding a reference replaces what the name stands for as surely as assigning a value
        // to it, and it is a different node, so the invalidation has to name it too. What the
        // name now holds is the query builder, so the count() read through it is a query-builder
        // read; attributing it to the model books an Eloquent read the method never issues.
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\User;
use Illuminate\Support\Facades\DB;

class Repo
{
    public function totals()
    {
        $query = User::query();
        $rows = DB::table('users');
        $query = &$rows;

        return $query->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/Repo.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
        $this->assertIssueCount(0, $result);
    }

    public function test_a_caught_exception_loses_the_model_attribution(): void
    {
        // A catch clause binds its variable in the enclosing scope and leaves it bound, so a
        // name reused there stops standing for the builder it held. The read is placed after
        // the block on purpose: inside it the name holds an exception, and a query through
        // that is a program that cannot run.
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\User;
use Illuminate\Support\Facades\DB;

class Repo
{
    public function totals()
    {
        $query = User::query();

        try {
            $count = DB::table('users')->count();
        } catch (\RuntimeException $query) {
            $count = $query->getMessage();
        }

        return [$count, $query->count()];
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/Repo.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
        $this->assertIssueCount(0, $result);
    }

    public function test_does_not_write_resolution_into_the_shared_parser_cache(): void
    {
        // parseFile() hands back a shared, mtime-cached tree. Resolving names over it, whether
        // by replacing each Name with a FullyQualified or by annotating it, leaves the
        // resolution behind for as long as the cache lives. Collecting imports during the walk
        // writes nothing, and this visitor is the only one in its traverser, so the walk is
        // cache-clean in full.
        $code = <<<'PHP'
<?php

namespace App\Services;

use App\Models\User;
use Illuminate\Support\Facades\DB;

class Report
{
    public function render()
    {
        User::where('active', 1)->get();

        return DB::table('users')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/Report.php' => $code]);

        // Parse first and keep the nodes, so what is inspected afterwards is the very tree the
        // analyzer was handed. The cache key is the path as spelled, so setPaths() has to name
        // 'Services' rather than '.', or the analyzer would parse a tree of its own.
        $path = $tempDir.'/Services/Report.php';
        $ast = $this->parser->parseFile($path);

        /** @var array<int, Node\Expr\StaticCall> $calls */
        $calls = $this->parser->findNodes($ast, Node\Expr\StaticCall::class);
        $this->assertCount(2, $calls);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['Services']);

        // A finding says the walk reached this tree rather than skipping it.
        $this->assertFailed($analyzer->analyze());
        $this->assertSame(1, $this->cachedTreesFor($path));

        foreach ($calls as $call) {
            $class = $call->class;
            if (! $class instanceof Node\Name) {
                self::fail('Expected the static call to name a class.');
            }

            $this->assertSame(Node\Name::class, $class::class);
            $this->assertNull($class->getAttribute('resolvedName'));
        }

        /** @var array<int, Node\Stmt\Class_> $declarations */
        $declarations = $this->parser->findNodes($ast, Node\Stmt\Class_::class);
        $this->assertCount(1, $declarations);
        $this->assertFalse(isset($declarations[0]->namespacedName));
    }

    public function test_does_not_write_resolution_into_a_scanned_models_cached_tree(): void
    {
        // The model scan walks the same shared cache, and the name it needs resolved is the
        // parent a model extends. Resolving it by rewriting the tree would hand every later
        // reader a parent the file never wrote.
        $model = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class User extends Model
{
    protected $table = 'accounts';
}
PHP;

        $repository = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\User;
use Illuminate\Support\Facades\DB;

class UserRepository
{
    public function audit()
    {
        User::where('active', 1)->get();

        return DB::table('accounts')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'Models/User.php' => $model,
            'Repositories/UserRepository.php' => $repository,
        ]);

        $path = $tempDir.'/Models/User.php';
        $ast = $this->parser->parseFile($path);

        /** @var array<int, Node\Stmt\Class_> $declarations */
        $declarations = $this->parser->findNodes($ast, Node\Stmt\Class_::class);
        $this->assertCount(1, $declarations);

        $analyzer = $this->createAnalyzer(['model_paths' => ['Models']]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['Repositories']);

        // The table only the scan can supply is what makes this a finding, so the scan read
        // this model rather than skipping it.
        $result = $analyzer->analyze();
        $this->assertFailed($result);
        $this->assertHasIssueContaining('uses both Eloquent and Query Builder for table "accounts"', $result);
        $this->assertSame(1, $this->cachedTreesFor($path));

        $extends = $declarations[0]->extends;
        if ($extends === null) {
            self::fail('Expected the model to extend a class.');
        }

        $this->assertSame(Node\Name::class, $extends::class);
        $this->assertSame('Model', $extends->toString());
        $this->assertNull($extends->getAttribute('resolvedName'));
        $this->assertFalse(isset($declarations[0]->namespacedName));
    }

    public function test_analyzes_a_file_whose_imports_collide(): void
    {
        // Two imports landing on one alias is a file PHP would reject, but the collision has
        // nothing to do with the mixing below it. Giving up on the file costs every finding
        // in it, and since the analyzer ends in a pass when nothing is found, the loss reads
        // as a clean result.
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\User;
use App\Support\Clock;
use App\Legacy\Clock;
use Illuminate\Support\Facades\DB;

class UserRepository
{
    public function audit()
    {
        User::where('active', 1)->get();

        return DB::table('users')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/UserRepository.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['Repositories']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('Class "UserRepository" uses both Eloquent and Query Builder for table "users"', $result);
    }

    public function test_registers_a_model_whose_imports_collide(): void
    {
        // The model's table is one only its own file can supply. Skipping the file over an
        // unrelated alias collision drops it from the registry, the table falls back to the
        // inferred "members", and the mixing on "legacy_members" is never seen.
        $model = <<<'PHP'
<?php

namespace App\Models;

use App\Support\Clock;
use App\Legacy\Clock;
use Illuminate\Database\Eloquent\Model;

class Member extends Model
{
    protected $table = 'legacy_members';
}
PHP;

        $repository = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\Member;
use Illuminate\Support\Facades\DB;

class MemberRepository
{
    public function audit()
    {
        Member::where('active', 1)->get();

        return DB::table('legacy_members')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'Models/Member.php' => $model,
            'Repositories/MemberRepository.php' => $repository,
        ]);

        $analyzer = $this->createAnalyzer(['model_paths' => ['Models']]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['Repositories']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('uses both Eloquent and Query Builder for table "legacy_members"', $result);
    }

    public function test_registers_a_model_whose_parent_is_named_from_its_own_namespace(): void
    {
        // Account extends BaseRecord without importing it, because both live in one namespace.
        // Nothing but the registry can make Account a model: its namespace has no Models
        // segment and its name has no Model suffix. So the parent has to be resolved against
        // the namespace for the chain to reach Eloquent, and the table has to come from the
        // file because "billing_accounts" is not what the name infers.
        $base = <<<'PHP'
<?php

namespace Domain\Billing;

use Illuminate\Database\Eloquent\Model;

abstract class BaseRecord extends Model
{
}
PHP;

        $account = <<<'PHP'
<?php

namespace Domain\Billing;

class Account extends BaseRecord
{
    protected $table = 'billing_accounts';
}
PHP;

        $repository = <<<'PHP'
<?php

namespace App\Repositories;

use Domain\Billing\Account;
use Illuminate\Support\Facades\DB;

class AccountRepository
{
    public function audit()
    {
        Account::where('active', 1)->get();

        return DB::table('billing_accounts')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'Domain/Billing/BaseRecord.php' => $base,
            'Domain/Billing/Account.php' => $account,
            'Repositories/AccountRepository.php' => $repository,
        ]);

        $analyzer = $this->createAnalyzer(['model_paths' => ['Domain']]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['Repositories']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('uses both Eloquent and Query Builder for table "billing_accounts"', $result);
    }

    public function test_counts_a_query_builder_write_on_a_named_connection(): void
    {
        // The facade is not the root of the write's chain: the connection is, and the table is
        // named one call above it. The write is the same query-builder write on either
        // connection, so the class has not earned the exemption its scope management would
        // otherwise give it, and the mixing on the default connection is reported.
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\Ledger;
use Illuminate\Support\Facades\DB;

class LedgerArchive
{
    public function close()
    {
        Ledger::withoutGlobalScope('branch')->get();
        Ledger::where('open', 1)->get();
        DB::table('ledgers')->where('open', 0)->count();

        DB::connection('archive')->table('ledgers')->update(['open' => 0]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/LedgerArchive.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('uses both Eloquent and Query Builder for table "ledgers"', $result);
    }

    public function test_a_table_on_a_named_connection_is_not_the_model_table(): void
    {
        // An import reads its source from another database and writes it through the model. The
        // two tables share a name, not storage, so nothing here is mixed.
        $code = <<<'PHP'
<?php

namespace App\Console\Commands;

use App\Models\Ledger;
use Illuminate\Support\Facades\DB;

class ImportLedgers
{
    public function handle()
    {
        foreach (DB::connection('previous')->table('ledgers')->get() as $row) {
            Ledger::updateOrCreate(['code' => $row->code], ['open' => $row->open]);
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Console/Commands/ImportLedgers.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    /**
     * @dataProvider queryBuilderWriteMethodProvider
     */
    #[DataProvider('queryBuilderWriteMethodProvider')]
    public function test_every_query_builder_write_cancels_the_scope_exemption(string $method): void
    {
        $code = <<<PHP
<?php

namespace App\Repositories;

use App\Models\Ledger;
use Illuminate\Support\Facades\DB;

class LedgerMaintenance
{
    public function run()
    {
        Ledger::withoutGlobalScope('branch')->get();
        Ledger::where('open', 1)->get();

        DB::table('ledgers')->{$method}([]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/LedgerMaintenance.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('uses both Eloquent and Query Builder for table "ledgers"', $result);
    }

    /**
     * Every write the query builder runs without the model, listed out rather than read from
     * the analyzer so that dropping one from it fails here.
     *
     * @return array<string, array{string}>
     */
    public static function queryBuilderWriteMethodProvider(): array
    {
        $methods = [
            'insert', 'insertGetId', 'insertOrIgnore', 'insertUsing', 'insertOrIgnoreUsing',
            'insertOrIgnoreReturning', 'update', 'updateFrom', 'updateOrInsert', 'upsert',
            'delete', 'truncate', 'increment', 'decrement', 'incrementEach', 'decrementEach',
        ];

        return array_combine($methods, array_map(fn (string $method): array => [$method], $methods));
    }

    public function test_a_write_declared_above_the_class_cancels_its_exemption(): void
    {
        // The trait's query already counts toward the class's verdict, so the trait's write is
        // the class's write as well, and the exemption is not earned.
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\Ledger;
use Illuminate\Support\Facades\DB;

trait PrunesLedgers
{
    public function prune()
    {
        DB::table('ledgers')->delete();
    }
}

class LedgerRepository
{
    use PrunesLedgers;

    public function open()
    {
        Ledger::withoutGlobalScope('branch')->get();

        return Ledger::where('open', 1)->get();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/LedgerRepository.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('uses both Eloquent and Query Builder for table "ledgers"', $result);
    }

    public function test_scope_management_declared_above_the_class_earns_its_exemption(): void
    {
        // The counterpart: the trait's scope management is the class's too, and nothing in the
        // file writes through the query builder.
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\Ledger;
use Illuminate\Support\Facades\DB;

trait ReadsAcrossBranches
{
    public function everyBranch()
    {
        return Ledger::withoutGlobalScope('branch')->get();
    }
}

class LedgerAnalytics
{
    use ReadsAcrossBranches;

    public function totals()
    {
        Ledger::where('open', 1)->get();

        return DB::table('ledgers')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/LedgerAnalytics.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $this->assertPassed($analyzer->analyze());
    }

    public function test_a_nested_class_does_not_inherit_the_enclosing_class_write(): void
    {
        // The anonymous class manages scopes and writes nothing; the write belongs to the method
        // around it, which does not mix. Neither verdict is a finding.
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\Ledger;
use Illuminate\Support\Facades\DB;

class LedgerJob
{
    public function handle()
    {
        DB::table('ledgers')->update(['seen' => 1]);

        return new class
        {
            public function report()
            {
                Ledger::withoutGlobalScope('branch')->get();
                Ledger::where('open', 1)->get();

                return DB::table('ledgers')->count();
            }
        };
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/LedgerJob.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $this->assertPassed($analyzer->analyze());
    }

    public function test_a_nested_class_does_not_inherit_the_enclosing_class_scope_management(): void
    {
        // The enclosing method manages scopes; the anonymous class mixes without doing so, and
        // is judged on its own evidence.
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\Ledger;
use Illuminate\Support\Facades\DB;

class LedgerExport
{
    public function build()
    {
        Ledger::withoutGlobalScope('branch')->get();

        return new class
        {
            public function rows()
            {
                Ledger::where('open', 1)->get();

                return DB::table('ledgers')->count();
            }
        };
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/LedgerExport.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('Class "LedgerExport@anonymous" uses both Eloquent and Query Builder for table "ledgers"', $result);
    }

    public function test_a_second_class_does_not_inherit_the_first_class_write(): void
    {
        // What the file gathered ahead of a class is carried into it, but what an earlier class
        // gathered is not: the write is the first class's alone.
        $code = <<<'PHP'
<?php

namespace App\Repositories;

use App\Models\Ledger;
use Illuminate\Support\Facades\DB;

class InvoiceCounter
{
    public function bump()
    {
        return DB::table('invoices')->increment('version');
    }
}

class LedgerAnalytics
{
    public function totals()
    {
        Ledger::withoutGlobalScope('branch')->get();
        Ledger::where('open', 1)->get();

        return DB::table('ledgers')->count();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Repositories/Ledgers.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $this->assertPassed($analyzer->analyze());
    }

    public function test_a_later_query_builder_read_does_not_clear_a_mixed_table(): void
    {
        // The second query-builder read finds the table already mixed. Booking it as a query-builder
        // table again would forget the Eloquent read, and the class would pass. The finding stays on
        // the read that made the table mixed.
        $code = <<<'PHP'
<?php

namespace App\Services;

use App\Models\Shipment;
use Illuminate\Support\Facades\DB;

class ShipmentService
{
    public function report()
    {
        Shipment::where('late', 1)->get();
        DB::table('shipments')->count();
        DB::table('shipments')->max('weight');
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/ShipmentService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('uses both Eloquent and Query Builder for table "shipments"', $result);
        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertNotNull($issues[0]->location);
        $this->assertSame(13, $issues[0]->location->line);
    }

    public function test_a_query_builder_read_on_both_sides_of_an_eloquent_one_is_mixed(): void
    {
        // The order of the calls does not change what the class does with the table.
        $code = <<<'PHP'
<?php

namespace App\Services;

use App\Models\Shipment;
use Illuminate\Support\Facades\DB;

class ShipmentService
{
    public function report()
    {
        DB::table('shipments')->count();
        Shipment::where('late', 1)->get();
        DB::table('shipments')->max('weight');
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/ShipmentService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('uses both Eloquent and Query Builder for table "shipments"', $result);
    }

    public function test_a_later_tobase_chain_does_not_clear_a_mixed_table(): void
    {
        // A toBase() chain books the query-builder side like DB::table() does, so it must not
        // clear a table that is already mixed either.
        $code = <<<'PHP'
<?php

namespace App\Services;

use App\Models\Shipment;
use Illuminate\Support\Facades\DB;

class ShipmentService
{
    public function report()
    {
        Shipment::where('late', 1)->get();
        DB::table('shipments')->count();
        Shipment::query()->toBase()->get();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/ShipmentService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('uses both Eloquent and Query Builder for table "shipments"', $result);
    }

    public function test_a_static_tobase_after_an_eloquent_read_is_mixed(): void
    {
        // The static form books the query-builder side too, and must promote an Eloquent table to
        // mixed rather than overwrite it.
        $code = <<<'PHP'
<?php

namespace App\Services;

use App\Models\Shipment;
use Illuminate\Support\Facades\DB;

class ShipmentService
{
    public function report()
    {
        Shipment::where('late', 1)->get();
        Shipment::toBase()->get();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/ShipmentService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('uses both Eloquent and Query Builder for table "shipments"', $result);
    }

    public function test_mixed_usage_reports_the_first_query_builder_call(): void
    {
        // The finding points at the first query-builder call on the table, not whichever came last
        // before the Eloquent read.
        $code = <<<'PHP'
<?php

namespace App\Services;

use App\Models\Shipment;
use Illuminate\Support\Facades\DB;

class ShipmentService
{
    public function report()
    {
        DB::table('shipments')->count();
        DB::table('shipments')->max('weight');
        Shipment::where('late', 1)->get();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['Services/ShipmentService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertNotNull($issues[0]->location);
        $this->assertSame(12, $issues[0]->location->line);
    }

    /**
     * A seeder, factory or migration fills or reads the table it scaffolds through whichever
     * API is shortest, and never serves a request, so mixing there is not reported.
     *
     * @dataProvider developmentFileProvider
     */
    #[DataProvider('developmentFileProvider')]
    public function test_skips_mixing_in_a_development_file(string $path, string $code): void
    {
        $result = $this->analyzeCourierProject([$path => $code]);

        $this->assertPassed($result);
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function developmentFileProvider(): array
    {
        return [
            'seeder' => ['database/seeders/CourierSeeder.php', <<<'PHP'
<?php

namespace Database\Seeders;

use App\Models\Courier;
use Illuminate\Database\Seeder;
use Illuminate\Support\Facades\DB;

class CourierSeeder extends Seeder
{
    public function run(): void
    {
        DB::table('couriers')->delete();
        Courier::create(['name' => 'Northbound']);
    }
}
PHP],
            'anonymous migration' => ['database/migrations/2025_02_03_000004_backfill_couriers.php', <<<'PHP'
<?php

use App\Models\Courier;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

return new class extends Migration
{
    public function up(): void
    {
        DB::table('couriers')->delete();
        Courier::create(['name' => 'Northbound']);
    }
};
PHP],
            'named migration' => ['database/migrations/2025_02_03_000005_rename_couriers.php', <<<'PHP'
<?php

use App\Models\Courier;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

class RenameCouriers extends Migration
{
    public function up(): void
    {
        $courier = Courier::where('name', 'Northbound')->first();
        DB::table('couriers')->where('id', $courier->id)->update(['name' => 'Southbound']);
    }
}
PHP],
            'factory' => ['database/factories/CourierFactory.php', <<<'PHP'
<?php

namespace Database\Factories;

use App\Models\Courier;
use Illuminate\Database\Eloquent\Factories\Factory;
use Illuminate\Support\Facades\DB;

class CourierFactory extends Factory
{
    public function definition(): array
    {
        $rank = DB::table('couriers')->count();
        $lead = Courier::where('rank', 1)->first();

        return ['rank' => $rank + 1, 'lead_id' => $lead?->id];
    }
}
PHP],
            'seeder outside database' => ['app/Support/Seeding/CourierSeeder.php', <<<'PHP'
<?php

namespace App\Support\Seeding;

use App\Models\Courier;
use Illuminate\Database\Seeder;
use Illuminate\Support\Facades\DB;

class CourierSeeder extends Seeder
{
    public function run(): void
    {
        DB::table('couriers')->delete();
        Courier::create(['name' => 'Northbound']);
    }
}
PHP],
        ];
    }

    public function test_still_reports_mixing_in_an_application_service(): void
    {
        $result = $this->analyzeCourierProject(['app/Services/CourierService.php' => <<<'PHP'
<?php

namespace App\Services;

use App\Models\Courier;
use Illuminate\Support\Facades\DB;

class CourierService
{
    public function reset(): void
    {
        DB::table('couriers')->delete();
        Courier::create(['name' => 'Northbound']);
    }
}
PHP]);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('uses both Eloquent and Query Builder for table "couriers"', $result);
    }

    public function test_still_reports_a_class_only_named_like_a_seeder(): void
    {
        // The name alone does not make a seeder: without Laravel's Seeder as its parent the
        // class is application code.
        $result = $this->analyzeCourierProject(['app/Services/CourierSeeder.php' => <<<'PHP'
<?php

namespace App\Services;

use App\Models\Courier;
use Illuminate\Support\Facades\DB;

class CourierSeeder
{
    public function run(): void
    {
        DB::table('couriers')->delete();
        Courier::create(['name' => 'Northbound']);
    }
}
PHP]);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('uses both Eloquent and Query Builder for table "couriers"', $result);
    }

    public function test_still_reports_mixing_in_a_test_file(): void
    {
        // Only development files are skipped; a test file keeps its findings.
        $result = $this->analyzeCourierProject(['tests/Feature/CourierResetTest.php' => <<<'PHP'
<?php

namespace Tests\Feature;

use App\Models\Courier;
use Illuminate\Support\Facades\DB;

class CourierResetTest
{
    public function test_reset(): void
    {
        DB::table('couriers')->delete();
        Courier::create(['name' => 'Northbound']);
    }
}
PHP]);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('uses both Eloquent and Query Builder for table "couriers"', $result);
    }

    /**
     * Analyze a project holding a Courier model under app/Models and the given files, scanning
     * app/, database/ and tests/.
     *
     * @param  array<string, string>  $files
     */
    private function analyzeCourierProject(array $files): ResultInterface
    {
        $model = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Courier extends Model
{
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Models/Courier.php' => $model] + $files);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app', 'database', 'tests']);

        return $analyzer->analyze();
    }
}
