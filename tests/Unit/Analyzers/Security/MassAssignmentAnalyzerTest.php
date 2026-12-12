<?php

declare(strict_types=1);

namespace ShieldCI\Tests\Unit\Analyzers\Security;

use PHPUnit\Framework\Attributes\DataProvider;
use ShieldCI\Analyzers\Security\MassAssignmentAnalyzer;
use ShieldCI\AnalyzersCore\Contracts\AnalyzerInterface;
use ShieldCI\AnalyzersCore\Contracts\ResultInterface;
use ShieldCI\AnalyzersCore\Enums\Severity;
use ShieldCI\Tests\AnalyzerTestCase;

class MassAssignmentAnalyzerTest extends AnalyzerTestCase
{
    protected function createAnalyzer(): AnalyzerInterface
    {
        return new MassAssignmentAnalyzer($this->parser);
    }

    public function test_passes_with_fillable_defined(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class User extends Model
{
    protected $fillable = ['name', 'email'];
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_guarded_defined(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class User extends Model
{
    protected $guarded = ['id', 'password'];
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_guarded_star(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class User extends Model
{
    protected $guarded = ['*'];
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_model_without_fillable_or_guarded(): void
    {
        // Eloquent's base Model declares $guarded = ['*'], so a model that declares neither
        // property is totally guarded, exactly like an explicit $guarded = ['*'].
        $code = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Province extends Model
{
    protected $table = 'provinces';

    public function cities()
    {
        return $this->hasMany(City::class);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/Province.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $this->assertPassed($analyzer->analyze());
    }

    public function test_detects_empty_guarded_array(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Post extends Model
{
    protected $guarded = [];
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/Post.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('$guarded = []', $result);
    }

    public function test_detects_empty_guarded_on_authenticatable_outside_models_namespace(): void
    {
        // Legacy layout: App\User extends Authenticatable, not in App\Models. Detection
        // must come from the parent class, not the namespace.
        $code = <<<'PHP'
<?php

namespace App;

use Illuminate\Foundation\Auth\User as Authenticatable;

class User extends Authenticatable
{
    protected $guarded = [];
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/User.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('$guarded = []', $result);
    }

    public function test_detects_unhidden_sensitive_field_on_pivot_outside_models_namespace(): void
    {
        // Detection must come from the Pivot parent, not the namespace. A Pivot's own
        // $guarded = [] is its framework default, so the finding here is the $hidden one.
        $code = <<<'PHP'
<?php

namespace App\Pivots;

use Illuminate\Database\Eloquent\Relations\Pivot;

class Membership extends Pivot
{
    protected $fillable = ['team_id', 'user_id', 'api_token'];
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Pivots/Membership.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining("Model 'Membership' has sensitive fields in \$fillable but no \$hidden attributes", $result);
    }

    public function test_detects_create_with_request_all(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function store()
    {
        $user = User::create(request()->all());
        return $user;
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('create()', $result);
    }

    public function test_detects_update_with_request_all(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function update($id)
    {
        $user = User::find($id);
        $user->update(request()->all());
        return $user;
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('update()', $result);
    }

    public function test_detects_fill_with_request_all(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Product;

class ProductController extends Controller
{
    public function update($id)
    {
        $product = Product::find($id);
        $product->fill($request->all());
        $product->save();
        return $product;
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/Product.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class Product extends Model { protected $fillable = ["name"]; }',
            'app/Http/Controllers/ProductController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('fill()', $result);
    }

    public function test_detects_force_fill_with_request_all(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class AdminController extends Controller
{
    public function forceUpdate($id)
    {
        $user = User::find($id);
        $user->forceFill(request()->all());
        $user->save();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'app/Http/Controllers/AdminController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('forceFill()', $result);
    }

    public function test_detects_first_or_create_with_request_all(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function findOrCreate()
    {
        return User::firstOrCreate(request()->all());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('firstOrCreate()', $result);
    }

    public function test_detects_update_or_create_with_request_all(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function sync()
    {
        return User::updateOrCreate(
            ['email' => request('email')],
            request()->all()
        );
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('updateOrCreate()', $result);
    }

    public function test_detects_first_or_new_with_request_all(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Post;

class PostController extends Controller
{
    public function findOrNew()
    {
        $post = Post::firstOrNew(request()->all());
        $post->save();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/Post.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class Post extends Model { protected $fillable = ["title"]; }',
            'app/Http/Controllers/PostController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('firstOrNew()', $result);
    }

    public function test_detects_make_with_request_all(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function makeUser()
    {
        return User::make(request()->all());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('make()', $result);
    }

    public function test_detects_force_create_with_request_all(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function forceStore()
    {
        return User::forceCreate(request()->all());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('forceCreate()', $result);
    }

    public function test_detects_db_table_update_with_request_all(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\DB;

class UserController extends Controller
{
    public function bulkUpdate()
    {
        DB::table('users')->update(request()->all());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('Query builder call to update()', $result);
    }

    public function test_detects_db_table_insert_with_request_all(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\DB;

class UserController extends Controller
{
    public function bulkInsert()
    {
        DB::table('users')->insert(request()->all());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('Query builder call to insert()', $result);
    }

    public function test_detects_query_builder_upsert(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\DB;

class UserController extends Controller
{
    public function sync()
    {
        DB::table('users')->upsert(
            request()->all(),
            ['email'],
            ['name', 'role']
        );
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('upsert()', $result);
    }

    public function test_detects_model_query_update(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function bulkUpdate()
    {
        User::query()->update(request()->all());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('update()', $result);
    }

    public function test_detects_request_input_without_args(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function store()
    {
        return User::create(request()->input());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('create()', $result);
    }

    public function test_detects_request_post(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function store()
    {
        return User::create(request()->post());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('create()', $result);
    }

    public function test_detects_request_query(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function store()
    {
        return User::create(request()->query());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('create()', $result);
    }

    public function test_detects_request_except(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function store()
    {
        return User::create(request()->except(['_token']));
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('create()', $result);
    }

    public function test_detects_request_except_with_correct_severity_and_message(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function update()
    {
        $user = User::find(1);
        $user->update(request()->except(['password']));
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name", "email"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);

        // Verify the issue is reported with High severity (not Critical)
        $issues = $result->getIssues();
        $this->assertNotEmpty($issues);

        $exceptIssue = null;
        foreach ($issues as $issue) {
            if (str_contains($issue->message, 'blacklist filtering')) {
                $exceptIssue = $issue;
                break;
            }
        }

        $this->assertNotNull($exceptIssue, 'Should find an issue with blacklist filtering message');
        $this->assertEquals('high', $exceptIssue->severity->value);
        $this->assertStringContainsString('blacklist filtering', $exceptIssue->message);
        $this->assertStringContainsString('except', $exceptIssue->message);
        $this->assertStringContainsString('only', $exceptIssue->recommendation);
        $this->assertStringContainsString('whitelist', $exceptIssue->recommendation);
    }

    public function test_detects_input_facade(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Support\Facades\Input;

class UserController extends Controller
{
    public function store()
    {
        return User::create(Input::all());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('create()', $result);
    }

    public function test_passes_with_request_only(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function store()
    {
        $user = User::create(request()->only(['name', 'email']));
        return $user;
    }

    public function update($id)
    {
        $user = User::find($id);
        $user->update(request()->validated());
        return $user;
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_request_input_with_args(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function store()
    {
        return User::create([
            'name' => request()->input('name'),
            'email' => request()->input('email'),
        ]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_multiple_mass_assignment_issues(): void
    {
        $modelCode = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Post extends Model
{
    protected $guarded = [];
}
PHP;

        $controllerCode = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Post;

class PostController extends Controller
{
    public function store()
    {
        return Post::create(request()->all());
    }

    public function update($id)
    {
        $post = Post::find($id);
        $post->fill($request->all());
        $post->save();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/Post.php' => $modelCode,
            'app/Http/Controllers/PostController.php' => $controllerCode,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertGreaterThanOrEqual(2, count($result->getIssues()));
    }

    public function test_only_checks_eloquent_models(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class DataService
{
    // Not an Eloquent model, should not be checked
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Services/DataService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_skips_when_no_php_files(): void
    {
        $tempDir = $this->createTempDirectory([
            'resources/js/app.js' => 'console.log("ready");',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertSkipped($result);
        $this->assertSame('No PHP files found to analyze', $analyzer->getSkipReason());
    }

    public function test_runs_without_models_directory_and_passes_when_nothing_is_wrong(): void
    {
        $tempDir = $this->createTempDirectory([
            'app/Http/Controllers/HomeController.php' => '<?php namespace App\\Http\\Controllers; class HomeController { public function index() { return view("home"); } }',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_create_with_request_all_when_models_live_outside_app_models(): void
    {
        $tempDir = $this->createTempDirectory(
            $this->createFromRequestFixture('app/Modules/Ledger/Models/Receipt.php', 'App\\Modules\\Ledger\\Models')
        );

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFalse(is_dir($tempDir.'/app/Models'));
        $this->assertFailed($result);
        $this->assertHasIssueContaining('create() with unfiltered request data', $result);
        $this->assertCreateIssueAtController($result);
    }

    public function test_detects_create_with_request_all_when_models_live_in_app_models(): void
    {
        $tempDir = $this->createTempDirectory(
            $this->createFromRequestFixture('app/Models/Receipt.php', 'App\\Models')
        );

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('create() with unfiltered request data', $result);
        $this->assertCreateIssueAtController($result);
    }

    public function test_detects_empty_guarded_when_models_live_outside_app_models(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Modules\Ledger\Models;

use Illuminate\Database\Eloquent\Model;

class Receipt extends Model
{
    protected $guarded = [];
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Modules/Ledger/Models/Receipt.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFalse(is_dir($tempDir.'/app/Models'));
        $this->assertFailed($result);
        $this->assertHasIssueContaining("Model 'Receipt' has \$guarded = []", $result);
    }

    /**
     * A model declaring $fillable at $modelPath and a controller passing request()->all() to its create().
     *
     * @return array<string, string>
     */
    private function createFromRequestFixture(string $modelPath, string $modelNamespace): array
    {
        $model = <<<PHP
<?php

namespace {$modelNamespace};

use Illuminate\\Database\\Eloquent\\Model;

class Receipt extends Model
{
    protected \$fillable = ['amount', 'memo'];
}
PHP;

        $controller = <<<PHP
<?php

namespace App\\Http\\Controllers;

use {$modelNamespace}\\Receipt;

class ReceiptController extends Controller
{
    public function store()
    {
        return Receipt::create(request()->all());
    }
}
PHP;

        return [
            $modelPath => $model,
            'app/Http/Controllers/ReceiptController.php' => $controller,
        ];
    }

    private function assertCreateIssueAtController(ResultInterface $result): void
    {
        $matches = array_values(array_filter(
            $result->getIssues(),
            fn ($issue) => str_contains($issue->message, 'create() with unfiltered request data'),
        ));

        $this->assertCount(1, $matches);
        $this->assertSame(Severity::Critical, $matches[0]->severity);
        $this->assertNotNull($matches[0]->location);
        $this->assertStringEndsWith('app/Http/Controllers/ReceiptController.php', $matches[0]->location->file);
        $this->assertSame(11, $matches[0]->location->line);
    }

    public function test_handles_model_in_different_namespace(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Domain\Users;

use Illuminate\Database\Eloquent\Model;

class User extends Model
{
    protected $guarded = [];
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Domain/Users/User.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining("Model 'User' has \$guarded = []", $result);
    }

    public function test_handles_invalid_php(): void
    {
        $code = 'invalid php {{{';

        $tempDir = $this->createTempDirectory([
            'app/Models/Invalid.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // Should pass gracefully (invalid file skipped)
        $this->assertPassed($result);
    }

    public function test_detects_insert_or_ignore(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\DB;

class UserController extends Controller
{
    public function bulkInsert()
    {
        DB::table('users')->insertOrIgnore(request()->all());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('insertOrIgnore()', $result);
    }

    public function test_detects_update_or_insert(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\DB;

class UserController extends Controller
{
    public function sync()
    {
        DB::table('users')->updateOrInsert(
            ['email' => 'test@example.com'],
            request()->all()
        );
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('updateOrInsert()', $result);
    }

    public function test_detects_nested_request_data_under_dynamic_array_key(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function store()
    {
        $column = request()->input('column');

        return User::create([
            $column => request()->all()['name'],
        ]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('create()', $result);
        $this->assertHasIssueContaining('unfiltered request data', $result);
    }

    public function test_detects_nested_request_except_under_dynamic_array_key(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function store()
    {
        $column = request()->input('column');

        return User::create([
            $column => request()->except(['password'])['name'],
        ]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('create()', $result);
        $this->assertHasIssueContaining('blacklist filtering', $result);

        // Verify it's High severity (not Critical)
        $issues = $result->getIssues();
        $this->assertNotEmpty($issues);

        $found = false;
        foreach ($issues as $issue) {
            if (str_contains($issue->message, 'blacklist filtering')) {
                $this->assertEquals('high', $issue->severity->value);
                $found = true;
                break;
            }
        }

        $this->assertTrue($found, 'Should find a blacklist filtering issue');
    }

    public function test_detects_array_dimension_fetch_with_request_data(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function update()
    {
        $user = User::find(1);
        $user->update(request()->all()['user']);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('update()', $result);
    }

    public function test_detects_request_data_in_ternary(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function store()
    {
        $useRequest = true;

        return User::create($useRequest ? request()->all() : ['name' => 'default']);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('create()', $result);
    }

    public function test_detects_request_data_in_array_union(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function store()
    {
        $defaults = ['role' => 'member'];

        return User::create($defaults + request()->all());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('create()', $result);
    }

    public function test_detects_request_data_in_cast(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function store()
    {
        return User::create((array) request()->all());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('create()', $result);
    }

    public function test_passes_with_nested_validated_data(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function store()
    {
        return User::create([
            'name' => request()->validated()['name'],
            'email' => request()->validated()['email'],
        ]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name", "email"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_nested_only_data(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function store()
    {
        return User::create([
            'name' => request()->only(['name', 'email'])['name'],
            'email' => request()->only(['name', 'email'])['email'],
        ]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name", "email"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_when_update_uses_only_literal_keys_with_collection_all(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Collection;

class ReportController extends Controller
{
    public function update(Request $request, $model): void
    {
        $days = new Collection([1, 2, 3]);
        $model->update([
            'days' => $days->all(),
            'total' => 5,
        ]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["days"]; }',
            'Controllers/ReportController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_when_request_value_sits_under_a_literal_key(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;

class ThingController extends Controller
{
    public function update(Request $request, $model): void
    {
        $model->update(['name' => $request->all()['name']]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/ThingController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_fails_when_request_data_is_spread_into_a_literal_array(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;

class ThingController extends Controller
{
    public function update(Request $request, $model): void
    {
        $model->update(['status' => 'active', ...$request->all()]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["status"]; }',
            'Controllers/ThingController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('update()', $result);
    }

    public function test_fails_when_request_data_sits_under_a_dynamic_key(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;

class ThingController extends Controller
{
    public function update(Request $request, $model): void
    {
        $key = $request->input('field');
        $model->update([$key => $request->all()]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/ThingController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('update()', $result);
    }

    public function test_fails_when_request_row_is_positional_in_insert(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\DB;

class UserController extends Controller
{
    public function bulkInsert(): void
    {
        DB::table('users')->insert([request()->all()]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('insert()', $result);
    }

    private const REQUEST_SINK_USES = "use App\\Filters\\ReportFilter;\nuse App\\Models\\Gadget;\nuse App\\Services\\ReportService;";

    /**
     * @return array<string, array{0: string, 1: string, 2: Severity}>
     */
    public static function requestSinkProvider(): array
    {
        $unfiltered = 'with unfiltered request data may result in mass assignment vulnerability';
        $blacklist = 'uses blacklist filtering (except) which may allow unintended fields';

        return [
            'array_merge with the request first' => ['Gadget::create(array_merge($request->all(), ["owner_id" => 1]));', "Static call to create() {$unfiltered}", Severity::Critical],
            'array_replace with the request last' => ['Gadget::create(array_replace(["owner_id" => 1], request()->all()));', "Static call to create() {$unfiltered}", Severity::Critical],
            'array_merge with blacklist-filtered request' => ['Gadget::create(array_merge($request->except("owner_id"), ["owner_id" => 1]));', "Static call to create() {$blacklist}", Severity::High],
            'constructor' => ['$gadget = new Gadget($request->all());', "Call to new Gadget() {$unfiltered}", Severity::Critical],
            'constructor with the request helper' => ['$gadget = new Gadget(request()->input());', "Call to new Gadget() {$unfiltered}", Severity::Critical],
            'constructor with blacklist-filtered request' => ['$gadget = new Gadget($request->except("owner_id"));', "Call to new Gadget() {$blacklist}", Severity::High],
            'constructor with a fully qualified model name' => ['$gadget = new \\App\\Models\\Gadget($request->all());', "Call to new App\\Models\\Gadget() {$unfiltered}", Severity::Critical],
            'query()->create()' => ['Gadget::query()->create($request->all());', "Query builder call to create() {$unfiltered}", Severity::Critical],
            'where()->updateOrCreate()' => ['Gadget::where("label", "x")->updateOrCreate(["label" => "x"], $request->all());', "Query builder call to updateOrCreate() {$unfiltered}", Severity::Critical],
            'query()->create() with blacklist-filtered request' => ['Gadget::query()->create($request->except("owner_id"));', "Query builder call to create() {$blacklist}", Severity::High],
            'json()->all()' => ['Gadget::create($request->json()->all());', "Static call to create() {$unfiltered}", Severity::Critical],
            'collect()->all()' => ['Gadget::create($request->collect()->all());', "Static call to create() {$unfiltered}", Severity::Critical],
            'toArray()' => ['Gadget::create($request->toArray());', "Static call to create() {$unfiltered}", Severity::Critical],
            'request()->collect()->toArray()' => ['Gadget::create(request()->collect()->toArray());', "Static call to create() {$unfiltered}", Severity::Critical],
        ];
    }

    /** @dataProvider requestSinkProvider */
    #[DataProvider('requestSinkProvider')]
    public function test_detects_request_data_reaching_a_model_sink(string $statement, string $message, Severity $severity): void
    {
        $result = $this->analyzeRequestSinkController($statement);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame($message, $result->getIssues()[0]->message);
        $this->assertSame($severity, $result->getIssues()[0]->severity);
    }

    /**
     * @return array<string, array{0: string}>
     */
    public static function filteredRequestSinkProvider(): array
    {
        return [
            'literal keys with request values' => ['Gadget::create(["label" => $request->input("label")]);'],
            'array_merge of only() and a literal array' => ['Gadget::create(array_merge($request->only(["label"]), ["owner_id" => 1]));'],
            'array_merge with a request value under a literal key' => ['Gadget::create(array_merge($request->only(["label"]), ["owner_id" => request("owner")]));'],
            'array_merge of validated()' => ['Gadget::create(array_merge($request->validated(), ["owner_id" => 1]));'],
            'validated()' => ['Gadget::create($request->validated());'],
            'all() limited to listed keys' => ['Gadget::create($request->all(["label"]));'],
            'all() limited to listed keys on the request helper' => ['Gadget::create(request()->all(["label", "owner_id"]));'],
            'all() limited to listed keys on the Request facade' => ['Gadget::create(\Illuminate\Support\Facades\Request::all(["label"]));'],
            'all() limited to keys held in a variable' => ['$keys = ["label"]; Gadget::create($request->all($keys));'],
            'constructor with all() limited to listed keys' => ['$gadget = new Gadget($request->all(["label"]));'],
            'constructor with literal keys' => ['$gadget = new Gadget(["label" => $request->input("label")]);'],
            'constructor of a non-model class' => ['$filter = new ReportFilter($request->all());'],
            'query()->create() with literal keys' => ['Gadget::query()->create(["label" => $request->input("label")]);'],
            'query()->create() on a non-model class' => ['ReportService::query()->create($request->all());'],
            'collect() of one key' => ['Gadget::create($request->collect("items")->all());'],
            'collect() on a non-request variable' => ['Gadget::create($response->collect()->all());'],
            'toArray() on a non-request variable' => ['Gadget::create($filter->toArray());'],
        ];
    }

    /** @dataProvider filteredRequestSinkProvider */
    #[DataProvider('filteredRequestSinkProvider')]
    public function test_passes_filtered_or_non_model_request_sink(string $statement): void
    {
        $this->assertPassed($this->analyzeRequestSinkController($statement));
    }

    /**
     * @return array<string, array{0: string, 1: string, 2: array<string, string>, 3: string, 4: Severity}>
     */
    public static function resolvedRequestSinkProvider(): array
    {
        $unfiltered = 'with unfiltered request data may result in mass assignment vulnerability';
        $invoice = ['app/Models/Billing/Invoice.php' => '<?php namespace App\Models\Billing; use Illuminate\Database\Eloquent\Model; class Invoice extends Model { protected $fillable = ["label"]; }'];

        return [
            'constructor of an aliased model import' => ['use App\Models\Gadget as Widget;', '$widget = new Widget($request->all());', [], "Call to new Widget() {$unfiltered}", Severity::Critical],
            'constructor of a group-imported model' => ['use App\Models\{Gadget};', '$gadget = new Gadget($request->all());', [], "Call to new Gadget() {$unfiltered}", Severity::Critical],
            'constructor of a model in a Models sub-namespace' => ['use App\Models\Billing\Invoice;', '$invoice = new Invoice($request->all());', $invoice, "Call to new Invoice() {$unfiltered}", Severity::Critical],
            'query()->create() on an aliased model import' => ['use App\Models\Gadget as Widget;', 'Widget::query()->create($request->all());', [], "Query builder call to create() {$unfiltered}", Severity::Critical],
            'constructor of a model extending Model spelled in lower case' => ['use App\Models\Gadget;', '$gadget = new Gadget($request->all());', ['app/Models/Gadget.php' => '<?php namespace App\Models; class Gadget extends \illuminate\database\eloquent\model { protected $fillable = ["label"]; }'], "Call to new Gadget() {$unfiltered}", Severity::Critical],
            'constructor of a model extending the global Eloquent alias' => ['use App\Models\Gadget;', '$gadget = new Gadget($request->all());', ['app/Models/Gadget.php' => '<?php namespace App\Models; class Gadget extends \Eloquent { protected $fillable = ["label"]; }'], "Call to new Gadget() {$unfiltered}", Severity::Critical],
            'except() and all() as separate arguments' => ['use App\Models\Gadget;', 'Gadget::updateOrCreate($request->except("owner_id"), $request->all());', [], "Static call to updateOrCreate() {$unfiltered}", Severity::Critical],
            'array_merge of except() and all()' => ['use App\Models\Gadget;', 'Gadget::create(array_merge($request->except("id"), $request->all()));', [], "Static call to create() {$unfiltered}", Severity::Critical],
        ];
    }

    /**
     * @dataProvider resolvedRequestSinkProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('resolvedRequestSinkProvider')]
    public function test_detects_request_data_reaching_a_resolved_model_sink(string $uses, string $statement, array $files, string $message, Severity $severity): void
    {
        $result = $this->analyzeRequestSinkController($statement, $uses, $files);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame($message, $result->getIssues()[0]->message);
        $this->assertSame($severity, $result->getIssues()[0]->severity);
    }

    /**
     * @return array<string, array{0: string, 1: string, 2: array<string, string>}>
     */
    public static function nonModelRequestSinkProvider(): array
    {
        $tenantScope = ['app/Models/Scopes/TenantScope.php' => '<?php namespace App\Models\Scopes; class TenantScope { public function __construct(array $input = []) {} }'];

        return [
            'constructor of a vendor class under a Models namespace' => ['use Acme\Sdk\Models\Customer;', '$customer = new Customer($request->all());', []],
            'constructor of a fully qualified vendor Model class' => ['', '$pet = new \OpenAPI\Client\Model\Pet($request->all());', []],
            'constructor of a helper in a Models sub-namespace' => ['', '$scope = new \App\Models\Scopes\TenantScope($request->all());', $tenantScope],
            'constructor of a non-model sharing a model short name' => ['use App\Data\Gadget;', '$gadget = new Gadget($request->all());', []],
            'constructor of a class whose model import is commented out' => ["use App\\Billing\\Invoice;\n// was: use App\\Models\\Invoice;", '$invoice = new Invoice($request->all());', []],
            'query()->create() on a vendor class' => ['use Vendor\Search\Index;', 'Index::query()->create($request->all());', []],
            'fully qualified Validator facade' => ['', '$validator = \Illuminate\Support\Facades\Validator::make($request->all(), ["label" => "required"]);', []],
            'aliased Validator facade' => ['use Illuminate\Support\Facades\Validator as V;', '$validator = V::make($request->all(), ["label" => "required"]);', []],
            'imported App facade' => ['use Illuminate\Support\Facades\App;', '$service = App::make(ReportFilter::class, $request->all());', []],
            'imported View facade' => ['use Illuminate\Support\Facades\View;', 'return View::make("form", $request->all());', []],
            'imported Response facade' => ['use Illuminate\Support\Facades\Response;', 'return Response::make($request->all());', []],
            'global App alias' => ['', '$service = \App::make(ReportFilter::class, $request->all());', []],
            'global View alias' => ['', 'return \View::make("form", $request->all());', []],
            'global Response alias' => ['', 'return \Response::make($request->all());', []],
            'global alias written in lower case' => ['', 'return \validator::make($request->all(), []);', []],
            'global alias written in lower case in a routes file' => ['', 'return null;', ['routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/gadgets', function () {\n    validator::make(request()->all(), []);\n});\n"]],
            'constructor of a non-Eloquent class in a Models namespace' => ['use App\Models\Data\GadgetData;', '$data = new GadgetData($request->all());', ['app/Models/Data/GadgetData.php' => '<?php namespace App\Models\Data; use Spatie\LaravelData\Data; class GadgetData extends Data {}']],
            'constructor of a non-model sharing its file with a same-named model in another namespace' => ['use App\Models\Gadget;', '$gadget = new Gadget($request->all());', ['app/Models/Gadget.php' => '<?php namespace App\Models\Legacy { use Illuminate\Database\Eloquent\Model; class Gadget extends Model {} } namespace App\Models { class Gadget extends \App\Dto\Thing {} }']],
            'query()->create() on a model whose parent cannot be read' => ['use App\Models\Ledger;', 'Ledger::query()->create($request->all());', ['app/Models/Ledger.php' => '<?php namespace App\Models; use Vendor\Records\Record; class Ledger extends Record {}']],
        ];
    }

    /**
     * @dataProvider nonModelRequestSinkProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('nonModelRequestSinkProvider')]
    public function test_passes_request_data_reaching_a_non_model_class(string $uses, string $statement, array $files): void
    {
        $this->assertPassed($this->analyzeRequestSinkController($statement, $uses, $files));
    }

    /**
     * @return array<string, array{0: string, 1: string}>
     */
    public static function blacklistBesideKeyedReadProvider(): array
    {
        $blacklist = 'uses blacklist filtering (except) which may allow unintended fields';

        return [
            'keyed read in a ternary condition' => ['$filter->update(request("type") === "admin" ? $request->except("role") : $request->only("label"));', "Instance call to update() {$blacklist}"],
            'keyed read under a literal key in a union' => ['$filter->update($request->except("id") + ["team" => request("team")]);', "Instance call to update() {$blacklist}"],
            'keyed read under a literal key in a union on a model' => ['Gadget::create($request->except("id") + ["team" => request("team")]);', "Static call to create() {$blacklist}"],
        ];
    }

    /** @dataProvider blacklistBesideKeyedReadProvider */
    #[DataProvider('blacklistBesideKeyedReadProvider')]
    public function test_a_keyed_request_read_beside_except_keeps_the_blacklist_grade(string $statement, string $message): void
    {
        $result = $this->analyzeRequestSinkController($statement);

        $this->assertIssueCount(1, $result);
        $this->assertSame($message, $result->getIssues()[0]->message);
        $this->assertSame(Severity::High, $result->getIssues()[0]->severity);
    }

    public function test_a_reused_analyzer_reads_a_model_changed_since_its_last_run(): void
    {
        $analyzer = new MassAssignmentAnalyzer($this->parser);
        $tempDir = $this->createTempDirectory([
            'app/Models/Gadget.php' => '<?php namespace App\Models; use Illuminate\Database\Eloquent\Model; class Gadget extends Model { protected $fillable = ["label"]; }',
            'app/Http/Controllers/Intake.php' => "<?php\nnamespace App\\Http\\Controllers;\nuse App\\Models\\Gadget;\nclass Intake { public function store(\$request) {\nreturn new Gadget(\$request->all());\n} }\n",
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $this->assertCount(1, $analyzer->analyze()->getIssues());

        file_put_contents($tempDir.'/app/Models/Gadget.php', '<?php namespace App\Models; class Gadget { public function __construct(array $input) {} }');
        touch($tempDir.'/app/Models/Gadget.php', time() + 100);
        clearstatcache();

        $this->assertCount(0, $analyzer->analyze()->getIssues());
    }

    public function test_nested_model_with_facade_like_short_name_reports_every_sink(): void
    {
        $tempDir = $this->createTempDirectory([
            'app/Models/Calendar/Event.php' => '<?php namespace App\Models\Calendar; use Illuminate\Database\Eloquent\Model; class Event extends Model { protected $fillable = ["label"]; }',
            'app/Http/Controllers/EventController.php' => <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Calendar\Event;
use Illuminate\Http\Request;

class EventController
{
    public function store(Request $request)
    {
        $event = new Event($request->all());
        Event::query()->create($request->all());
        Event::create($request->all());
    }
}
PHP,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertIssueCount(3, $result);
        $this->assertHasIssueContaining('Call to new Event() with unfiltered request data', $result);
        $this->assertHasIssueContaining('Query builder call to create() with unfiltered request data', $result);
        $this->assertHasIssueContaining('Static call to create() with unfiltered request data', $result);
    }

    public function test_resolves_constructor_names_through_the_imports_of_their_own_namespace(): void
    {
        $tempDir = $this->createTempDirectory([
            'app/Models/Gadget.php' => '<?php namespace App\Models; use Illuminate\Database\Eloquent\Model; class Gadget extends Model { protected $fillable = ["label"]; }',
            'app/Http/Controllers/Mixed.php' => <<<'PHP'
<?php

namespace App\Http\Controllers\First {
    use App\Data\Gadget;

    class Intake
    {
        public function store($request)
        {
            return new Gadget($request->all());
        }
    }
}

namespace App\Http\Controllers\Second {
    use App\Models\Gadget;

    class Intake
    {
        public function store($request)
        {
            $error = new \RuntimeException($request->all());

            return new Gadget($request->all());
        }
    }
}
PHP,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertIssueCount(1, $result);
        $this->assertSame(24, $result->getIssues()[0]->location?->line);
    }

    /**
     * @param  array<string, string>  $files  Further fixture files, path => contents
     */
    private function analyzeRequestSinkController(string $statement, string $uses = self::REQUEST_SINK_USES, array $files = []): ResultInterface
    {
        $code = <<<PHP
<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
{$uses}

class GadgetController extends Controller
{
    public function store(Request \$request, \$response, \$filter)
    {
        {$statement}
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/Gadget.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class Gadget extends Model { protected $fillable = ["label"]; }',
            'app/Filters/ReportFilter.php' => '<?php namespace App\\Filters; class ReportFilter { public function __construct(array $input = []) {} }',
            'Controllers/GadgetController.php' => $code,
            ...$files,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        return $analyzer->analyze();
    }

    public function test_detects_fully_qualified_model_class(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class UserController extends Controller
{
    public function store()
    {
        return \App\Models\User::create(request()->all());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('create()', $result);
        $this->assertHasIssueContaining('unfiltered request data', $result);
    }

    public function test_detects_model_with_use_statement(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function store()
    {
        return User::create(request()->all());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('create()', $result);
    }

    public function test_skips_non_model_facade_classes(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class CacheController extends Controller
{
    public function store()
    {
        // Cache::create() is not a model - should not be flagged
        Cache::create(['key' => request()->all()]);

        // Storage::insert() is not a model - should not be flagged
        Storage::insert(['data' => request()->all()]);

        return true;
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/CacheController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // Should pass because Cache and Storage are not models
        $this->assertPassed($result);
    }

    public function test_detects_model_in_custom_namespace(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Domain\Users\Models\User;

class UserController extends Controller
{
    public function store()
    {
        return User::create(request()->all());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('create()', $result);
    }

    public function test_detects_model_existing_in_models_directory(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class UserController extends Controller
{
    public function store()
    {
        // Even without use statement, if User.php exists in app/Models, detect it
        return User::create(request()->all());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('create()', $result);
    }

    public function test_handles_factory_class_without_false_positive(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class TestController extends Controller
{
    public function test()
    {
        // Factory::create() should not be flagged as it's not a model
        Factory::create(['data' => request()->all()]);

        return true;
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/TestController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_query_builder_where_chain(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function bulkUpdate()
    {
        User::where('status', 'active')->update(request()->all());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('Query builder call to update()', $result);
        $this->assertHasIssueContaining('unfiltered request data', $result);
    }

    public function test_detects_query_builder_wherein_chain(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function bulkUpdate()
    {
        User::whereIn('id', [1, 2, 3])->update(request()->all());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('Query builder call to update()', $result);
    }

    public function test_detects_complex_query_builder_chain(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function complexUpdate()
    {
        User::where('status', 'active')
            ->whereNotNull('email')
            ->orderBy('created_at', 'desc')
            ->limit(10)
            ->update(request()->all());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('update()', $result);
    }

    public function test_detects_query_builder_with_join(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function updateWithJoin()
    {
        User::join('profiles', 'users.id', '=', 'profiles.user_id')
            ->where('profiles.verified', true)
            ->update(request()->all());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('update()', $result);
    }

    public function test_detects_query_builder_latest_chain(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function updateLatest()
    {
        User::latest()->limit(5)->update(request()->all());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('update()', $result);
    }

    public function test_detects_fully_qualified_model_query_builder(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class UserController extends Controller
{
    public function bulkUpdate()
    {
        \App\Models\User::where('active', true)->update(request()->all());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('update()', $result);
    }

    public function test_passes_query_builder_with_safe_data(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function safeUpdate()
    {
        User::where('status', 'pending')
            ->update(request()->validated());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name", "status"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_skips_request_class_create_method(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Http\Requests\CreateUserRequest;

class UserController extends Controller
{
    public function store()
    {
        // CreateUserRequest::create() is form request creation, not Eloquent
        // This should NOT be flagged
        $formRequest = CreateUserRequest::create('/users', 'POST', request()->all());

        return true;
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // Should pass because CreateUserRequest ends with 'Request'
        $this->assertPassed($result);
    }

    public function test_skips_action_class_with_model_methods(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Actions\CreateUserAction;

class UserController extends Controller
{
    public function store()
    {
        // Actions ending with 'Action' should not be flagged as models
        CreateUserAction::create(request()->all());

        return true;
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // Should pass because CreateUserAction ends with 'Action'
        $this->assertPassed($result);
    }

    public function test_detects_request_json_without_arguments(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function store()
    {
        // request()->json() without arguments returns all JSON data - dangerous
        return User::create(request()->json());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('create()', $result);
        $this->assertHasIssueContaining('unfiltered request data', $result);
    }

    public function test_passes_request_json_with_specific_key(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function store()
    {
        // request()->json('user') filters to specific key - safe
        return User::create(request()->json('user'));
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name", "email"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_nested_json_under_dynamic_array_key(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function store()
    {
        $column = request()->input('column');

        // Nested request()->json() without args under a dynamic key - should detect
        return User::create([
            $column => request()->json(),
        ]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('create()', $result);
    }

    public function test_passes_nested_json_with_specific_key(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function store()
    {
        // Nested request()->json('key') with specific key - safe
        return User::create([
            'name' => request()->json('user.name'),
            'email' => request()->json('user.email'),
        ]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name", "email"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_short_variable_name_with_all(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Http\Request;

class UserController extends Controller
{
    public function store(Request $r)
    {
        // $r->all() should be detected even though variable is not named $request
        return User::create($r->all());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('create()', $result);
        $this->assertHasIssueContaining('unfiltered request data', $result);
    }

    public function test_detects_alternative_variable_name_with_input(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Http\Request;

class UserController extends Controller
{
    public function store(Request $req)
    {
        // $req->input() without args should be detected
        return User::create($req->input());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('create()', $result);
    }

    public function test_detects_input_variable_name_with_post(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Http\Request;

class UserController extends Controller
{
    public function store(Request $input)
    {
        // $input->post() should be detected
        return User::create($input->post());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('create()', $result);
    }

    public function test_detects_custom_variable_name_with_json(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Http\Request;

class UserController extends Controller
{
    public function store(Request $httpRequest)
    {
        // $httpRequest->json() without args should be detected
        return User::create($httpRequest->json());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('create()', $result);
    }

    public function test_passes_custom_variable_with_json_key(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Http\Request;

class UserController extends Controller
{
    public function store(Request $r)
    {
        // $r->json('user') with specific key should be safe
        return User::create($r->json('user'));
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name", "email"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_except_with_custom_variable_name(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Http\Request;

class UserController extends Controller
{
    public function update(Request $req)
    {
        $user = User::find(1);
        // $req->except() should be detected as blacklist filtering
        $user->update($req->except(['password']));
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('update()', $result);
        $this->assertHasIssueContaining('blacklist filtering', $result);

        // Verify it's High severity (not Critical)
        $issues = $result->getIssues();
        $found = false;
        foreach ($issues as $issue) {
            if (str_contains($issue->message, 'blacklist filtering')) {
                $this->assertEquals('high', $issue->severity->value);
                $found = true;
                break;
            }
        }
        $this->assertTrue($found);
    }

    public function test_skips_scope_classes_without_false_positive(): void
    {
        $scopeContent = <<<'PHP'
<?php
namespace App\Models\Scopes;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Scope;

class TeamScope implements Scope
{
    public function apply(Builder $builder, Model $model): void
    {
        $builder->join('team_user', function ($join) {
            $join->on('users.id', '=', 'team_user.user_id')
                ->where('team_user.team_id', config('services.team.id'));
        });
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/Scopes/TeamScope.php' => $scopeContent,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_skips_observer_classes_without_false_positive(): void
    {
        $observerContent = <<<'PHP'
<?php
namespace App\Models\Observers;

use App\Models\User;
use Illuminate\Http\Request;

class UserObserver
{
    public function creating(User $user): void
    {
        // Even though this uses Request, it's not a model static call
        $request = request();
        $user->created_by = $request->user()->id;
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/Observers/UserObserver.php' => $observerContent,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_skips_cast_classes_without_false_positive(): void
    {
        $castContent = <<<'PHP'
<?php
namespace App\Models\Casts;

use Illuminate\Contracts\Database\Eloquent\CastsAttributes;

class JsonCast implements CastsAttributes
{
    public function get($model, string $key, $value, array $attributes)
    {
        return json_decode($value, true);
    }

    public function set($model, string $key, $value, array $attributes)
    {
        return json_encode($value);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/Casts/JsonCast.php' => $castContent,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_model_without_hidden_attributes(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class User extends Model
{
    protected $fillable = ['name', 'email', 'password'];

    // Missing $hidden attribute - password should be hidden
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // Medium severity issues result in Warning status
        $this->assertEquals('warning', $result->getStatus()->value);
        $this->assertHasIssueContaining('no $hidden attributes', $result);
    }

    public function test_detects_password_not_in_hidden_array(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class User extends Model
{
    protected $fillable = ['name', 'email', 'password'];

    protected $hidden = ['api_token']; // password should be here!
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // Medium severity issues result in Warning status
        $this->assertEquals('warning', $result->getStatus()->value);
        $this->assertHasIssueContaining('password', $result);
        $this->assertHasIssueContaining('fillable', $result);
    }

    public function test_passes_with_proper_hidden_attributes(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class User extends Model
{
    protected $fillable = ['name', 'email', 'password'];

    protected $hidden = ['password', 'remember_token'];
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_relationship_sync_with_request_data(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function attachRoles()
    {
        $user = User::find(1);
        $user->roles()->sync(request()->all());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('sync()', $result);
        $this->assertHasIssueContaining('unfiltered request data', $result);
    }

    public function test_detects_relationship_attach_with_request_data(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function attachPermissions()
    {
        $user = User::find(1);
        $user->permissions()->attach(request('permission_ids'));
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('attach()', $result);
    }

    public function test_detects_nested_mass_assignment_with_dot_notation(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function store()
    {
        return User::create(request()->input('user.profile'));
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // Note: request()->input('key.nested') accesses nested array keys from form data
        // This is not the same as mass assignment of relationships
        // The real vulnerability would be passing entire arrays with nested data
        // For now, this pattern is not flagged as it's common and usually safe
        $this->assertPassed($result);
    }

    public function test_warns_about_relationship_security(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class User extends Model
{
    protected $fillable = ['name', 'email'];

    public function posts()
    {
        return $this->hasMany(Post::class);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        // Relationship security check disabled to reduce false positives
        // The important check is relationship operations with unsafe data (tested separately)
        $this->assertPassed($result);
    }

    public function test_passes_with_validated_relationship_data(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function attachRoles()
    {
        $user = User::find(1);
        $user->roles()->sync(request()->validated());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_unfiltered_request_recommendation_mentions_form_request(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function store()
    {
        User::create(request()->all());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);

        $issues = $result->getIssues();
        $requestDataIssue = null;

        foreach ($issues as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'dangerous_method_with_request_data') {
                $requestDataIssue = $issue;
                break;
            }
        }

        $this->assertNotNull($requestDataIssue, 'Expected an unfiltered request data issue');
        $this->assertStringContainsString('FormRequest', $requestDataIssue->recommendation);
    }

    public function test_blacklist_filtering_recommendation_mentions_form_request(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function store()
    {
        User::create(request()->except('_token'));
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);

        $issues = $result->getIssues();
        $blacklistIssue = null;

        foreach ($issues as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'dangerous_method_with_blacklist_filtering') {
                $blacklistIssue = $issue;
                break;
            }
        }

        $this->assertNotNull($blacklistIssue, 'Expected a blacklist filtering issue');
        $this->assertStringContainsString('FormRequest', $blacklistIssue->recommendation);
    }

    public function test_relationship_operation_recommendation_mentions_form_request(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController extends Controller
{
    public function attachRoles()
    {
        $user = User::find(1);
        $user->roles()->sync(request()->all());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class User extends Model { protected $fillable = ["name"]; }',
            'Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);

        $issues = $result->getIssues();
        $relationshipIssue = null;

        foreach ($issues as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'relationship_mass_assignment') {
                $relationshipIssue = $issue;
                break;
            }
        }

        $this->assertNotNull($relationshipIssue, 'Expected a relationship mass assignment issue');
        $this->assertStringContainsString('FormRequest', $relationshipIssue->recommendation);
    }

    // -------------------------------------------------------------------------
    // Inheritance: a model's own declaration decides, and declaring none leaves
    // Eloquent's default $guarded = ['*'] in force
    // -------------------------------------------------------------------------

    public function test_passes_when_neither_model_nor_its_parent_declares_protection(): void
    {
        $base = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

abstract class Record extends Model
{
}
PHP;

        $child = <<<'PHP'
<?php

namespace App\Models;

class Ledger extends Record
{
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/Record.php' => $base,
            'app/Models/Ledger.php' => $child,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $this->assertPassed($analyzer->analyze());
    }

    public function test_passes_empty_guarded_on_child_of_a_parent_with_fillable(): void
    {
        // The parent's $fillable is inherited and limits fill() to its columns, whatever the
        // child's own $guarded = [] says.
        $base = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

abstract class Record extends Model
{
    protected $fillable = ['title'];
}
PHP;

        $child = <<<'PHP'
<?php

namespace App\Models;

class Ledger extends Record
{
    protected $guarded = [];
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/Record.php' => $base,
            'app/Models/Ledger.php' => $child,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $this->assertPassed($analyzer->analyze());
    }

    public function test_passes_with_fillable_attribute(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Model;

#[Fillable(['name', 'email'])]
class User extends Model
{
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $this->assertPassed($analyzer->analyze());
    }

    public function test_passes_with_fillable_attribute_variadic(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Model;

#[Fillable('name', 'email')]
class User extends Model
{
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $this->assertPassed($analyzer->analyze());
    }

    public function test_passes_with_guarded_attribute(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Attributes\Guarded;
use Illuminate\Database\Eloquent\Model;

#[Guarded(['id'])]
class User extends Model
{
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $this->assertPassed($analyzer->analyze());
    }

    public function test_recognizes_hidden_attribute_for_sensitive_fillable_field(): void
    {
        // #[Fillable] exposes password, #[Hidden] hides it — must NOT warn that
        // a sensitive field lacks $hidden (both sides read from attributes).
        $code = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Attributes\Hidden;
use Illuminate\Database\Eloquent\Model;

#[Fillable(['name', 'password'])]
#[Hidden(['password'])]
class User extends Model
{
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $hiddenIssues = array_filter(
            $analyzer->analyze()->getIssues(),
            fn ($i) => isset($i->metadata['issue_type'])
                && in_array($i->metadata['issue_type'], ['missing_hidden_attributes', 'fillable_field_not_hidden'], true)
        );
        $this->assertEmpty($hiddenIssues, 'Hidden declared via #[Hidden] should satisfy the hidden-field check');
    }

    public function test_flags_sensitive_fillable_attribute_without_hidden(): void
    {
        // #[Fillable] exposes password but nothing hides it — the existing medium
        // warning should still fire when fillable is declared via an attribute.
        $code = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Model;

#[Fillable(['name', 'password'])]
class User extends Model
{
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $hiddenIssues = array_filter(
            $analyzer->analyze()->getIssues(),
            fn ($i) => isset($i->metadata['issue_type']) && $i->metadata['issue_type'] === 'missing_hidden_attributes'
        );
        $this->assertNotEmpty($hiddenIssues, 'Sensitive field in #[Fillable] without $hidden should warn');
    }

    public function test_does_not_crash_on_skipped_destructuring_and_first_class_callables(): void
    {
        // Two AST shapes used to crash the analyzer's walkers:
        //  - skipped destructuring slots ([, , $x] = ...) produce a List_ with null
        //    items, which reached getSubNodeNames() on null.
        //  - first-class callables (Thing::create(...)) put a VariadicPlaceholder where
        //    an Arg is expected, so $arg->value fed null into a Node-typed parameter.
        // Neither pattern is a vulnerability, so analysis must complete (not error).
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Thing;

class ThingController
{
    public function store()
    {
        [, , $next] = $this->steps();

        $factory = Thing::create(...);

        return $next;
    }

    private function steps(): array
    {
        return ['a', 'b', 'c'];
    }
}
PHP;

        $model = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Thing extends Model
{
    protected $fillable = ['name'];
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/Thing.php' => $model,
            'app/Http/Controllers/ThingController.php' => $controller,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        // Before the fix this returned Status::Error with a getSubNodeNames()/TypeError
        // message; the guarded walkers now let analysis finish cleanly.
        $this->assertPassed($analyzer->analyze());
    }

    public function test_analyzes_a_model_extending_a_project_base_model(): void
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

namespace App\Entities;

use App\Models\BaseModel;

class Invoice extends BaseModel
{
    protected $guarded = [];
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/BaseModel.php' => $base,
            'app/Entities/Invoice.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app/Entities']);

        $result = $analyzer->analyze();

        // The old analyzer skipped Invoice: its parent "BaseModel" matched no
        // short-name base and App\Entities is not a Models namespace. The detector
        // now recognizes it via its parent App\Models\BaseModel. Scanning only
        // app/Entities ensures the finding is Invoice's, not BaseModel's.
        $this->assertFailed($result);
        $this->assertHasIssueContaining("Model 'Invoice'", $result);
    }

    public function test_does_not_treat_a_parentless_class_in_app_models_as_a_model(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Models;

class Dto
{
    // $guarded = [] would be Critical on a model, but with no parent this is not one.
    protected $guarded = [];
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Models/Dto.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    // -------------------------------------------------------------------------
    // #[Fillable]/#[Guarded]/#[Hidden] are matched on the name the file resolves
    // them to, not on the short name as written (#728)
    // -------------------------------------------------------------------------

    /**
     * Ways of writing Laravel's own #[Fillable] attribute on a model.
     *
     * @return array<string, array{string, string}>
     */
    public static function laravelFillableSpellingProvider(): array
    {
        return [
            'plain import' => ['use Illuminate\Database\Eloquent\Attributes\Fillable;', 'Fillable'],
            'aliased import' => ['use Illuminate\Database\Eloquent\Attributes\Fillable as Assignable;', 'Assignable'],
            'aliased group import' => ['use Illuminate\Database\Eloquent\Attributes\{Fillable as Assignable};', 'Assignable'],
            'fully qualified without import' => ['', '\Illuminate\Database\Eloquent\Attributes\Fillable'],
            'namespace import' => ['use Illuminate\Database\Eloquent\Attributes;', 'Attributes\Fillable'],
        ];
    }

    /** @dataProvider laravelFillableSpellingProvider */
    #[DataProvider('laravelFillableSpellingProvider')]
    public function test_flags_sensitive_field_in_laravel_fillable_attribute_however_it_is_spelled(string $import, string $attribute): void
    {
        $code = <<<PHP
<?php

namespace App\Models;

{$import}
use Illuminate\Database\Eloquent\Model;

#[{$attribute}(['nickname', 'password'])]
class Member extends Model
{
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Models/Member.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining("Model 'Member' has sensitive fields in \$fillable but no \$hidden attributes", $result);
        $this->assertSame(Severity::Medium, $result->getIssues()[0]->severity);
    }

    public function test_flags_unhidden_password_in_aliased_laravel_fillable_attribute(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable as Assignable;
use Illuminate\Database\Eloquent\Model;

#[Assignable(['nickname', 'password'])]
class Member extends Model
{
    protected $hidden = ['remember_token'];
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Models/Member.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining("Model 'Member' has 'password' in \$fillable but doesn't hide it from JSON output", $result);
    }

    /**
     * A #[Fillable] that is not Laravel's: Model never reads it, so it lists nothing.
     *
     * @return array<string, array{string}>
     */
    public static function foreignFillableProvider(): array
    {
        return [
            'imported from another namespace' => ['use App\Attributes\Fillable;'],
            'unimported, so in the model namespace' => [''],
        ];
    }

    /** @dataProvider foreignFillableProvider */
    #[DataProvider('foreignFillableProvider')]
    public function test_ignores_a_fillable_attribute_that_is_not_laravels(string $import): void
    {
        $code = <<<PHP
<?php

namespace App\Models;

{$import}
use Illuminate\Database\Eloquent\Model;

#[Fillable(['nickname', 'password'])]
class Member extends Model
{
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Models/Member.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $this->assertPassed($analyzer->analyze());
    }

    public function test_aliased_laravel_hidden_attribute_hides_the_sensitive_field(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Attributes\Fillable;
use Illuminate\Database\Eloquent\Attributes\Hidden as Concealed;
use Illuminate\Database\Eloquent\Model;

#[Fillable(['nickname', 'password'])]
#[Concealed(['password'])]
class Member extends Model
{
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Models/Member.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $this->assertPassed($analyzer->analyze());
    }

    public function test_aliased_laravel_guarded_attribute_exempts_the_guarded_field(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Attributes\Guarded as Protect;
use Illuminate\Database\Eloquent\Model;

#[Protect(['password'])]
class Member extends Model
{
    protected $fillable = ['nickname', 'password'];

    protected $hidden = ['remember_token'];
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Models/Member.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $this->assertPassed($analyzer->analyze());
    }

    // -------------------------------------------------------------------------
    // #[Unguarded] and #[Guarded([])] open every attribute, as $guarded = [] does
    // -------------------------------------------------------------------------

    /**
     * Laravel attributes that leave a model with no guarded attributes at all.
     *
     * @return array<string, array{0: string, 1: string, 2: string, 3?: string}>
     */
    public static function unguardingAttributeProvider(): array
    {
        return [
            'Unguarded, plain import' => ['use Illuminate\Database\Eloquent\Attributes\Unguarded;', 'Unguarded', '#[Unguarded]'],
            'Unguarded, aliased import' => ['use Illuminate\Database\Eloquent\Attributes\Unguarded as Open;', 'Open', '#[Unguarded]'],
            'Unguarded, fully qualified' => ['', '\Illuminate\Database\Eloquent\Attributes\Unguarded', '#[Unguarded]'],
            'Guarded([]), plain import' => ['use Illuminate\Database\Eloquent\Attributes\Guarded;', 'Guarded([])', '#[Guarded([])]'],
            'Guarded([]), aliased import' => ['use Illuminate\Database\Eloquent\Attributes\Guarded as Protect;', 'Protect([])', '#[Guarded([])]'],
            'Unguarded beside an explicit $guarded = [\'*\']' => ['use Illuminate\Database\Eloquent\Attributes\Unguarded;', 'Unguarded', '#[Unguarded]', "protected \$guarded = ['*'];"],
            'Unguarded beside $guarded = [0 => \'*\']' => ['use Illuminate\Database\Eloquent\Attributes\Unguarded;', 'Unguarded', '#[Unguarded]', "protected \$guarded = [0 => '*'];"],
            'Unguarded, imported and written in lower case' => ['use Illuminate\Database\Eloquent\Attributes\unguarded;', 'unguarded', '#[Unguarded]'],
        ];
    }

    /** @dataProvider unguardingAttributeProvider */
    #[DataProvider('unguardingAttributeProvider')]
    public function test_detects_attribute_that_unguards_every_attribute(string $import, string $attribute, string $writtenAs, string $body = ''): void
    {
        $code = <<<PHP
<?php

namespace App\Models;

{$import}
use Illuminate\Database\Eloquent\Model;

#[{$attribute}]
class Ledger extends Model
{
    {$body}
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Models/Ledger.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining("Model 'Ledger' has {$writtenAs} which allows mass assignment of all attributes", $result);
        $this->assertSame(Severity::Critical, $result->getIssues()[0]->severity);
    }

    /**
     * Guarded attributes that leave the model guarded, or that Laravel never applies.
     *
     * @return array<string, array{string, string, string}>
     */
    public static function guardingAttributeProvider(): array
    {
        return [
            'Guarded wildcard' => ['use Illuminate\Database\Eloquent\Attributes\Guarded;', "Guarded(['*'])", ''],
            'Guarded column list' => ['use Illuminate\Database\Eloquent\Attributes\Guarded;', "Guarded(['id'])", ''],
            'Unguarded from another namespace' => ['use App\Attributes\Unguarded;', 'Unguarded', ''],
            'Unguarded overridden by a $guarded property' => ['use Illuminate\Database\Eloquent\Attributes\Unguarded;', 'Unguarded', "protected \$guarded = ['id'];"],
        ];
    }

    /** @dataProvider guardingAttributeProvider */
    #[DataProvider('guardingAttributeProvider')]
    public function test_passes_with_attribute_that_keeps_the_model_guarded(string $import, string $attribute, string $body): void
    {
        $code = <<<PHP
<?php

namespace App\Models;

{$import}
use Illuminate\Database\Eloquent\Model;

#[{$attribute}]
class Ledger extends Model
{
    {$body}
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Models/Ledger.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $this->assertPassed($analyzer->analyze());
    }

    public function test_reports_empty_guarded_property_once_beside_unguarded_attribute(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Attributes\Unguarded;
use Illuminate\Database\Eloquent\Model;

#[Unguarded]
class Ledger extends Model
{
    protected $guarded = [];
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Models/Ledger.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame("Model 'Ledger' has \$guarded = [] which allows mass assignment of all attributes", $result->getIssues()[0]->message);
    }

    // -------------------------------------------------------------------------
    // $visible is an allow-list: a field it leaves out is never serialized
    // -------------------------------------------------------------------------

    /**
     * Models whose $visible allow-list keeps a fillable password out of JSON output.
     *
     * @return array<string, array{string, string}>
     */
    public static function visibleAllowListProvider(): array
    {
        return [
            'visible property, no hidden' => ['', "protected \$visible = ['nickname'];"],
            'visible property beside a hidden list without the password' => ['', "protected \$visible = ['nickname'];\n    protected \$hidden = ['remember_token'];"],
            'aliased Visible attribute, no hidden' => ["use Illuminate\\Database\\Eloquent\\Attributes\\Visible as Shown;\n#[Shown(['nickname'])]", ''],
        ];
    }

    /** @dataProvider visibleAllowListProvider */
    #[DataProvider('visibleAllowListProvider')]
    public function test_passes_when_visible_allow_list_omits_the_sensitive_field(string $attribute, string $body): void
    {
        $code = <<<PHP
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
{$attribute}
class Member extends Model
{
    protected \$fillable = ['nickname', 'password'];
    {$body}
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Models/Member.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $this->assertPassed($analyzer->analyze());
    }

    public function test_flags_sensitive_field_the_visible_allow_list_exposes(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Attributes\Visible;
use Illuminate\Database\Eloquent\Model;

#[Visible(['nickname', 'password'])]
class Member extends Model
{
    protected $fillable = ['nickname', 'password'];
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Models/Member.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining("Model 'Member' has sensitive fields in \$fillable but no \$hidden attributes", $result);
    }

    // -------------------------------------------------------------------------
    // A finding that depends on an inherited default is only made when the model
    // extends Model or Authenticatable directly; fillable wins over unguarding
    // -------------------------------------------------------------------------

    /**
     * Models that look unguarded or unhidden in their own body but are not at runtime.
     *
     * @return array<string, array{array<string, string>}>
     */
    public static function notExposedAtRuntimeProvider(): array
    {
        $header = "<?php\n\nnamespace App\\Models;\n\n";

        return [
            'Unguarded under a project base that guards a column' => [[
                'app/Models/BaseModel.php' => $header."use Illuminate\\Database\\Eloquent\\Model;\n\nabstract class BaseModel extends Model\n{\n    protected \$guarded = ['id'];\n}\n",
                'app/Models/Ledger.php' => $header."use Illuminate\\Database\\Eloquent\\Attributes\\Unguarded;\n\n#[Unguarded]\nclass Ledger extends BaseModel\n{\n}\n",
            ]],
            'Unguarded beside a Fillable attribute' => [[
                'app/Models/Ledger.php' => $header."use Illuminate\\Database\\Eloquent\\Attributes\\Fillable;\nuse Illuminate\\Database\\Eloquent\\Attributes\\Unguarded;\nuse Illuminate\\Database\\Eloquent\\Model;\n\n#[Fillable(['title'])]\n#[Unguarded]\nclass Ledger extends Model\n{\n}\n",
            ]],
            'Guarded([]) beside a fillable property' => [[
                'app/Models/Ledger.php' => $header."use Illuminate\\Database\\Eloquent\\Attributes\\Guarded;\nuse Illuminate\\Database\\Eloquent\\Model;\n\n#[Guarded([])]\nclass Ledger extends Model\n{\n    protected \$fillable = ['title'];\n}\n",
            ]],
            'empty guarded property beside a fillable property' => [[
                'app/Models/Ledger.php' => $header."use Illuminate\\Database\\Eloquent\\Model;\n\nclass Ledger extends Model\n{\n    protected \$fillable = ['title'];\n\n    protected \$guarded = [];\n}\n",
            ]],
            'Unguarded on a Pivot that guards everything' => [[
                'app/Models/RoleUser.php' => $header."use Illuminate\\Database\\Eloquent\\Attributes\\Unguarded;\nuse Illuminate\\Database\\Eloquent\\Relations\\Pivot;\n\n#[Unguarded]\nclass RoleUser extends Pivot\n{\n    protected \$guarded = ['*'];\n}\n",
            ]],
            'Unguarded on a Pivot that keeps its own default' => [[
                'app/Models/RoleUser.php' => $header."use Illuminate\\Database\\Eloquent\\Attributes\\Unguarded;\nuse Illuminate\\Database\\Eloquent\\Relations\\Pivot;\n\n#[Unguarded]\nclass RoleUser extends Pivot\n{\n}\n",
            ]],
            'sensitive fillable under a project base that hides it' => [[
                'app/Models/BaseModel.php' => $header."use Illuminate\\Database\\Eloquent\\Model;\n\nabstract class BaseModel extends Model\n{\n    protected \$hidden = ['password'];\n}\n",
                'app/Models/Member.php' => $header."class Member extends BaseModel\n{\n    protected \$fillable = ['nickname', 'password'];\n}\n",
            ]],
            'empty guarded property on a Pivot, its own default' => [[
                'app/Models/RoleUser.php' => $header."use Illuminate\\Database\\Eloquent\\Relations\\Pivot;\n\nclass RoleUser extends Pivot\n{\n    protected \$guarded = [];\n}\n",
            ]],
            'empty guarded property on a MorphPivot, its own default' => [[
                'app/Models/Taggable.php' => $header."use Illuminate\\Database\\Eloquent\\Relations\\MorphPivot;\n\nclass Taggable extends MorphPivot\n{\n    protected \$guarded = [];\n}\n",
            ]],
            'empty guarded property beside a fillable list held in a constant' => [[
                'app/Models/Ledger.php' => $header."use Illuminate\\Database\\Eloquent\\Model;\n\nclass Ledger extends Model\n{\n    const COLUMNS = ['title'];\n\n    protected \$fillable = self::COLUMNS;\n\n    protected \$guarded = [];\n}\n",
            ]],
            'Unguarded beside a fillable list held in a constant' => [[
                'app/Models/Ledger.php' => $header."use Illuminate\\Database\\Eloquent\\Attributes\\Unguarded;\nuse Illuminate\\Database\\Eloquent\\Model;\n\n#[Unguarded]\nclass Ledger extends Model\n{\n    const COLUMNS = ['title'];\n\n    protected \$fillable = self::COLUMNS;\n}\n",
            ]],
            'Fillable attribute keeps only its leading array' => [[
                'app/Models/Member.php' => $header."use Illuminate\\Database\\Eloquent\\Attributes\\Fillable;\nuse Illuminate\\Database\\Eloquent\\Model;\n\n#[Fillable(['nickname'], 'password')]\nclass Member extends Model\n{\n}\n",
            ]],
        ];
    }

    /**
     * @dataProvider notExposedAtRuntimeProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('notExposedAtRuntimeProvider')]
    public function test_passes_when_the_model_is_not_exposed_at_runtime(array $files): void
    {
        $tempDir = $this->createTempDirectory($files);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $this->assertPassed($analyzer->analyze());
    }

    public function test_detects_unguarded_attribute_on_a_direct_authenticatable(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Attributes\Unguarded;
use Illuminate\Foundation\Auth\User as Authenticatable;

#[Unguarded]
class Member extends Authenticatable
{
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Models/Member.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining("Model 'Member' has #[Unguarded] which allows mass assignment of all attributes", $result);
    }

    public function test_flags_sensitive_fillable_without_hidden_on_a_direct_authenticatable(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Foundation\Auth\User as Authenticatable;

class Member extends Authenticatable
{
    protected $fillable = ['nickname', 'password'];
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Models/Member.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining("Model 'Member' has sensitive fields in \$fillable but no \$hidden attributes", $result);
    }

    public function test_own_hidden_list_stays_authoritative_under_a_project_base(): void
    {
        // A $hidden property replaces the parent's, so the parent cannot hide the password.
        $base = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

abstract class BaseModel extends Model
{
    protected $hidden = ['password'];
}
PHP;

        $child = <<<'PHP'
<?php

namespace App\Models;

class Member extends BaseModel
{
    protected $fillable = ['nickname', 'password'];

    protected $hidden = ['remember_token'];
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Models/BaseModel.php' => $base,
            'app/Models/Member.php' => $child,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining("Model 'Member' has 'password' in \$fillable but doesn't hide it from JSON output", $result);
    }

    /**
     * Models whose hidden and visible defaults are Model's, whatever their parent is named.
     *
     * @return array<string, array{string, string}>
     */
    public static function modelSerializationDefaultsProvider(): array
    {
        return [
            'Pivot' => ["use Illuminate\\Database\\Eloquent\\Relations\\Pivot;\n\nclass Member extends Pivot", 'api_token'],
            'MorphPivot' => ["use Illuminate\\Database\\Eloquent\\Relations\\MorphPivot;\n\nclass Member extends MorphPivot", 'secret'],
            'the global Eloquent alias' => ['class Member extends \\Eloquent', 'password'],
        ];
    }

    /** @dataProvider modelSerializationDefaultsProvider */
    #[DataProvider('modelSerializationDefaultsProvider')]
    public function test_flags_sensitive_fillable_without_hidden_under_a_parent_with_model_defaults(string $declaration, string $field): void
    {
        $code = <<<PHP
<?php

namespace App\Models;

{$declaration}
{
    protected \$fillable = ['nickname', '{$field}'];
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Models/Member.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining("Model 'Member' has sensitive fields in \$fillable but no \$hidden attributes", $result);
    }

    public function test_detects_empty_guarded_beside_an_empty_fillable_literal(): void
    {
        // An empty $fillable lists nothing, so fill() falls back to $guarded = [].
        $code = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Ledger extends Model
{
    protected $fillable = [];

    protected $guarded = [];
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Models/Ledger.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining("Model 'Ledger' has \$guarded = [] which allows mass assignment of all attributes", $result);
    }

    // -------------------------------------------------------------------------
    // Lists held in the model's own constants are read; one held anywhere else is
    // assumed to list columns
    // -------------------------------------------------------------------------

    /**
     * Models beside `$guarded = []` whose `$fillable` or `#[Fillable]` lists columns through
     * constants.
     *
     * @return array<string, array{string, string}>
     */
    public static function fillableThroughConstantsProvider(): array
    {
        return [
            'own string constant through self' => ['', "public const LABEL = 'label';\n\n    protected \$fillable = [self::LABEL];"],
            'own string constant through the class name' => ['', "public const LABEL = 'label';\n\n    protected \$fillable = [Voucher::LABEL];"],
            'own string constant through the fully qualified class name' => ['', "public const LABEL = 'label';\n\n    protected \$fillable = [\\App\\Models\\Voucher::LABEL];"],
            'own array constant spread through a nested constant' => ['', "public const LABEL = 'label';\n\n    public const COLUMNS = [self::LABEL];\n\n    protected \$fillable = [...self::COLUMNS];"],
            'own array constant in the Fillable attribute' => ['#[Fillable(self::COLUMNS)]', "public const COLUMNS = ['label'];"],
            'own string constants variadic in the Fillable attribute' => ['#[Fillable(self::LABEL, self::CODE)]', "public const LABEL = 'label';\n\n    public const CODE = 'code';"],
            'another class constant' => ['', 'protected $fillable = [Catalog::LABEL];'],
            'an enum case value' => ['', 'protected $fillable = [Column::Label->value];'],
            'another class constant in the Fillable attribute' => ['#[Fillable(Catalog::COLUMNS)]', ''],
            'a constant this class does not declare' => ['', 'protected $fillable = [self::INHERITED];'],
        ];
    }

    /** @dataProvider fillableThroughConstantsProvider */
    #[DataProvider('fillableThroughConstantsProvider')]
    public function test_passes_empty_guarded_beside_a_fillable_listed_through_constants(string $attribute, string $body): void
    {
        $code = <<<PHP
<?php

namespace App\\Models;

use Illuminate\\Database\\Eloquent\\Attributes\\Fillable;
use Illuminate\\Database\\Eloquent\\Model;

{$attribute}
class Voucher extends Model
{
    {$body}

    protected \$guarded = [];
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Models/Voucher.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $this->assertPassed($analyzer->analyze());
    }

    /**
     * Models whose fillable constants resolve to an empty list, so `$guarded = []` opens every
     * column.
     *
     * @return array<string, array{string, string}>
     */
    public static function fillableConstantResolvesEmptyProvider(): array
    {
        return [
            'property holding an empty constant' => ['', "public const NONE = [];\n\n    protected \$fillable = self::NONE;"],
            'property spreading an empty constant' => ['', "public const NONE = [];\n\n    protected \$fillable = [...self::NONE];"],
            'property holding a constant that holds an empty constant' => ['', "public const NONE = [];\n\n    public const COLUMNS = self::NONE;\n\n    protected \$fillable = self::COLUMNS;"],
            'Fillable attribute holding an empty constant' => ['#[Fillable(self::NONE)]', 'public const NONE = [];'],
        ];
    }

    /** @dataProvider fillableConstantResolvesEmptyProvider */
    #[DataProvider('fillableConstantResolvesEmptyProvider')]
    public function test_detects_empty_guarded_beside_a_fillable_constant_that_is_empty(string $attribute, string $body): void
    {
        $code = <<<PHP
<?php

namespace App\\Models;

use Illuminate\\Database\\Eloquent\\Attributes\\Fillable;
use Illuminate\\Database\\Eloquent\\Model;

{$attribute}
class Voucher extends Model
{
    {$body}

    protected \$guarded = [];
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Models/Voucher.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame("Model 'Voucher' has \$guarded = [] which allows mass assignment of all attributes", $result->getIssues()[0]->message);
        $this->assertSame(Severity::Critical, $result->getIssues()[0]->severity);
    }

    public function test_detects_guarded_attribute_holding_an_empty_constant(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Attributes\Guarded;
use Illuminate\Database\Eloquent\Model;

#[Guarded(self::NONE)]
class Voucher extends Model
{
    public const NONE = [];
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Models/Voucher.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame("Model 'Voucher' has #[Guarded([])] which allows mass assignment of all attributes", $result->getIssues()[0]->message);
    }

    /**
     * Models whose `$visible` or `$hidden`, held in constants, keeps a fillable password out of
     * JSON output, or may.
     *
     * @return array<string, array{string, string}>
     */
    public static function serializationListThroughConstantsProvider(): array
    {
        return [
            'visible property holding an own constant' => ['', "public const SHOWN = ['nickname'];\n\n    protected \$visible = self::SHOWN;"],
            'visible property listing an own string constant' => ['', "public const NICKNAME = 'nickname';\n\n    protected \$visible = [self::NICKNAME];"],
            'Visible attribute holding an own constant' => ['#[Visible(self::SHOWN)]', "public const SHOWN = ['nickname'];"],
            'visible property holding another class constant' => ['', 'protected $visible = Catalog::SHOWN;'],
            'visible property listing another class constant' => ['', 'protected $visible = [Catalog::NICKNAME];'],
            'hidden property holding an own constant' => ['', "public const SECRET = ['password'];\n\n    protected \$hidden = self::SECRET;"],
            'hidden property listing another class constant beside a literal' => ['', "protected \$hidden = ['remember_token', Catalog::SECRET];"],
        ];
    }

    /** @dataProvider serializationListThroughConstantsProvider */
    #[DataProvider('serializationListThroughConstantsProvider')]
    public function test_passes_when_a_serialization_list_through_constants_omits_the_sensitive_field(string $attribute, string $body): void
    {
        $code = <<<PHP
<?php

namespace App\\Models;

use Illuminate\\Database\\Eloquent\\Attributes\\Visible;
use Illuminate\\Database\\Eloquent\\Model;

{$attribute}
class Member extends Model
{
    {$body}

    protected \$fillable = ['nickname', 'password'];
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Models/Member.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $this->assertPassed($analyzer->analyze());
    }

    public function test_flags_sensitive_field_a_visible_constant_exposes(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Member extends Model
{
    public const SHOWN = ['nickname', 'password'];

    protected $fillable = ['nickname', 'password'];

    protected $visible = self::SHOWN;
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Models/Member.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining("Model 'Member' has sensitive fields in \$fillable but no \$hidden attributes", $result);
    }

    public function test_flags_sensitive_field_a_hidden_constant_leaves_out(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Member extends Model
{
    public const SECRET = ['remember_token'];

    protected $fillable = ['nickname', 'password'];

    protected $hidden = self::SECRET;
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Models/Member.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining("Model 'Member' has 'password' in \$fillable but doesn't hide it from JSON output", $result);
    }

    public function test_flags_sensitive_fillable_without_visible_or_hidden(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Member extends Model
{
    public const NICKNAME = 'nickname';

    protected $fillable = [self::NICKNAME, 'password'];
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Models/Member.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining("Model 'Member' has sensitive fields in \$fillable but no \$hidden attributes", $result);
    }

    // -------------------------------------------------------------------------
    // A $fillable inherited from a project ancestor limits fill() for a child that
    // declares $guarded = []
    // -------------------------------------------------------------------------

    /**
     * Ancestor chains under which a child's `$guarded = []` is limited by an inherited fillable
     * list.
     *
     * @return array<string, array{array<string, string>}>
     */
    public static function inheritedFillableProvider(): array
    {
        $header = "<?php\n\nnamespace App\\Models;\n\n";
        $child = $header."class Ledger extends Record\n{\n    protected \$guarded = [];\n}\n";

        return [
            'grandparent fillable through an intermediate class' => [[
                'app/Models/Archive.php' => $header."use Illuminate\\Database\\Eloquent\\Model;\n\nabstract class Archive extends Model\n{\n    protected \$fillable = ['title'];\n}\n",
                'app/Models/Record.php' => $header."abstract class Record extends Archive\n{\n}\n",
                'app/Models/Ledger.php' => $child,
            ]],
            'parent outside a Models namespace, imported' => [[
                'app/Support/Record.php' => "<?php\n\nnamespace App\\Support;\n\nuse Illuminate\\Database\\Eloquent\\Model;\n\nabstract class Record extends Model\n{\n    protected \$fillable = ['title'];\n}\n",
                'app/Models/Ledger.php' => $header."use App\\Support\\Record;\n\nclass Ledger extends Record\n{\n    protected \$guarded = [];\n}\n",
            ]],
            'parent fillable held in its own constant' => [[
                'app/Models/Record.php' => $header."use Illuminate\\Database\\Eloquent\\Model;\n\nabstract class Record extends Model\n{\n    public const COLUMNS = ['title'];\n\n    protected \$fillable = self::COLUMNS;\n}\n",
                'app/Models/Ledger.php' => $child,
            ]],
            'parent fillable held in another class constant' => [[
                'app/Models/Record.php' => $header."use Illuminate\\Database\\Eloquent\\Model;\n\nabstract class Record extends Model\n{\n    protected \$fillable = Catalog::COLUMNS;\n}\n",
                'app/Models/Ledger.php' => $child,
            ]],
            'parent Fillable attribute' => [[
                'app/Models/Record.php' => $header."use Illuminate\\Database\\Eloquent\\Attributes\\Fillable;\nuse Illuminate\\Database\\Eloquent\\Model;\n\n#[Fillable(['title'])]\nabstract class Record extends Model\n{\n}\n",
                'app/Models/Ledger.php' => $child,
            ]],
            'parent Fillable attribute beside the child emptying the property' => [[
                'app/Models/Record.php' => $header."use Illuminate\\Database\\Eloquent\\Attributes\\Fillable;\nuse Illuminate\\Database\\Eloquent\\Model;\n\n#[Fillable(['title'])]\nabstract class Record extends Model\n{\n}\n",
                'app/Models/Ledger.php' => $header."class Ledger extends Record\n{\n    protected \$fillable = [];\n\n    protected \$guarded = [];\n}\n",
            ]],
        ];
    }

    /**
     * @dataProvider inheritedFillableProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('inheritedFillableProvider')]
    public function test_passes_empty_guarded_under_an_inherited_fillable(array $files): void
    {
        $tempDir = $this->createTempDirectory($files);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $this->assertPassed($analyzer->analyze());
    }

    /**
     * Ancestor chains that leave a child's `$guarded = []` opening every column, or that cannot
     * be read to show otherwise.
     *
     * @return array<string, array{array<string, string>}>
     */
    public static function noInheritedFillableProvider(): array
    {
        $header = "<?php\n\nnamespace App\\Models;\n\n";
        $child = $header."class Ledger extends Record\n{\n    protected \$guarded = [];\n}\n";

        return [
            'parent without fillable' => [[
                'app/Models/Record.php' => $header."use Illuminate\\Database\\Eloquent\\Model;\n\nabstract class Record extends Model\n{\n    protected \$hidden = ['secret'];\n}\n",
                'app/Models/Ledger.php' => $child,
            ]],
            'parent file missing' => [[
                'app/Models/Ledger.php' => $child,
            ]],
            'grandparent file missing' => [[
                'app/Models/Record.php' => $header."abstract class Record extends Archive\n{\n}\n",
                'app/Models/Ledger.php' => $child,
            ]],
            'child emptying the fillable property the parent lists' => [[
                'app/Models/Record.php' => $header."use Illuminate\\Database\\Eloquent\\Model;\n\nabstract class Record extends Model\n{\n    protected \$fillable = ['title'];\n}\n",
                'app/Models/Ledger.php' => $header."class Ledger extends Record\n{\n    protected \$fillable = [];\n\n    protected \$guarded = [];\n}\n",
            ]],
            'intermediate class emptying the fillable property the grandparent lists' => [[
                'app/Models/Archive.php' => $header."use Illuminate\\Database\\Eloquent\\Model;\n\nabstract class Archive extends Model\n{\n    protected \$fillable = ['title'];\n}\n",
                'app/Models/Record.php' => $header."abstract class Record extends Archive\n{\n    protected \$fillable = [];\n}\n",
                'app/Models/Ledger.php' => $child,
            ]],
            'parent fillable held in an empty constant' => [[
                'app/Models/Record.php' => $header."use Illuminate\\Database\\Eloquent\\Model;\n\nabstract class Record extends Model\n{\n    public const NONE = [];\n\n    protected \$fillable = self::NONE;\n}\n",
                'app/Models/Ledger.php' => $child,
            ]],
            'cyclic chain' => [[
                'app/Models/Record.php' => $header."abstract class Record extends Archive\n{\n}\n",
                'app/Models/Archive.php' => $header."abstract class Archive extends Record\n{\n}\n",
                'app/Models/Ledger.php' => $child,
            ]],
        ];
    }

    /**
     * @dataProvider noInheritedFillableProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('noInheritedFillableProvider')]
    public function test_detects_empty_guarded_without_an_inherited_fillable(array $files): void
    {
        $tempDir = $this->createTempDirectory($files);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame("Model 'Ledger' has \$guarded = [] which allows mass assignment of all attributes", $result->getIssues()[0]->message);
        $this->assertSame(Severity::Critical, $result->getIssues()[0]->severity);
    }

    public function test_passes_empty_guarded_under_a_fillable_parent_declared_in_the_same_file(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

abstract class Folder extends Model
{
    protected $fillable = ['title'];
}

class Binder extends Folder
{
    protected $guarded = [];
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Models/Binder.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $this->assertPassed($analyzer->analyze());
    }

    public function test_detects_empty_guarded_when_a_same_file_class_of_the_parent_name_is_in_another_namespace(): void
    {
        // The Folder beside the child lives in another namespace, so it is not the parent.
        $code = <<<'PHP'
<?php

namespace App\Archive {
    use Illuminate\Database\Eloquent\Model;

    abstract class Folder extends Model
    {
        protected $fillable = ['title'];
    }
}

namespace App\Models {
    class Binder extends Folder
    {
        protected $guarded = [];
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Models/Binder.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame("Model 'Binder' has \$guarded = [] which allows mass assignment of all attributes", $result->getIssues()[0]->message);
    }

    public function test_passes_empty_guarded_under_a_fillable_parent_declared_in_another_case(): void
    {
        // PHP class names ignore case, so `class record` is the Record the child extends.
        $tempDir = $this->createTempDirectory([
            'app/Models/Record.php' => "<?php\n\nnamespace App\\Models;\n\nuse Illuminate\\Database\\Eloquent\\Model;\n\nabstract class record extends Model\n{\n    protected \$fillable = ['title'];\n}\n",
            'app/Models/Ledger.php' => "<?php\n\nnamespace App\\Models;\n\nclass Ledger extends Record\n{\n    protected \$guarded = [];\n}\n",
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $this->assertPassed($analyzer->analyze());
    }

    public function test_detects_guarded_property_holding_an_empty_constant(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Voucher extends Model
{
    public const NONE = [];

    protected $guarded = self::NONE;
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Models/Voucher.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame("Model 'Voucher' has \$guarded = [] which allows mass assignment of all attributes", $result->getIssues()[0]->message);
        $this->assertSame(Severity::Critical, $result->getIssues()[0]->severity);
    }

    /**
     * Guarded properties held in constants that do not open every column, or cannot be read.
     *
     * @return array<string, array{string}>
     */
    public static function guardedConstantNotEmptyProvider(): array
    {
        return [
            'own constant guarding a column' => ["public const SAFE = ['id'];\n\n    protected \$guarded = self::SAFE;"],
            'another class constant' => ['protected $guarded = Catalog::GUARDED;'],
        ];
    }

    /** @dataProvider guardedConstantNotEmptyProvider */
    #[DataProvider('guardedConstantNotEmptyProvider')]
    public function test_passes_guarded_property_held_in_a_constant_that_is_not_empty(string $body): void
    {
        $code = <<<PHP
<?php

namespace App\\Models;

use Illuminate\\Database\\Eloquent\\Model;

class Voucher extends Model
{
    {$body}
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Models/Voucher.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $this->assertPassed($analyzer->analyze());
    }

    public function test_reads_every_model_in_a_file_declaring_many_children_of_a_same_file_parent(): void
    {
        $children = '';
        for ($i = 1; $i <= 30; $i++) {
            $children .= "class Sheet{$i} extends Folder\n{\n    protected \$guarded = [];\n}\n\n";
        }

        $code = "<?php\n\nnamespace App\\Models;\n\nuse Illuminate\\Database\\Eloquent\\Model;\n\n"
            .$children
            ."class Loose extends Plain\n{\n    protected \$guarded = [];\n}\n\n"
            ."abstract class Plain extends Model\n{\n}\n\n"
            ."abstract class Folder extends Model\n{\n    protected \$fillable = ['title'];\n}\n";

        $tempDir = $this->createTempDirectory(['app/Models/Sheets.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame("Model 'Loose' has \$guarded = [] which allows mass assignment of all attributes", $result->getIssues()[0]->message);
    }

    public function test_detects_empty_guarded_beside_a_fillable_item_that_is_a_nested_list(): void
    {
        // An item holding an array is not a column name: fill() matches no key against it.
        $code = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Voucher extends Model
{
    public const NESTED = ['label'];

    protected $fillable = [self::NESTED, ['code']];

    protected $guarded = [];
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Models/Voucher.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame("Model 'Voucher' has \$guarded = [] which allows mass assignment of all attributes", $result->getIssues()[0]->message);
    }

    /**
     * Children of a project base that extends Pivot or MorphPivot, restating its `$guarded = []`.
     *
     * @return array<string, array{array<string, string>}>
     */
    public static function pivotAncestorProvider(): array
    {
        $header = "<?php\n\nnamespace App\\Models;\n\n";
        $child = $header."class RoleMember extends LinkBase\n{\n    protected \$guarded = [];\n}\n";

        return [
            'base extending Pivot' => [[
                'app/Models/LinkBase.php' => $header."use Illuminate\\Database\\Eloquent\\Relations\\Pivot;\n\nabstract class LinkBase extends Pivot\n{\n}\n",
                'app/Models/RoleMember.php' => $child,
            ]],
            'base extending MorphPivot through an intermediate class' => [[
                'app/Models/MorphBase.php' => $header."use Illuminate\\Database\\Eloquent\\Relations\\MorphPivot;\n\nabstract class MorphBase extends MorphPivot\n{\n}\n",
                'app/Models/LinkBase.php' => $header."abstract class LinkBase extends MorphBase\n{\n}\n",
                'app/Models/RoleMember.php' => $child,
            ]],
        ];
    }

    /**
     * @dataProvider pivotAncestorProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('pivotAncestorProvider')]
    public function test_passes_empty_guarded_restated_under_a_project_pivot_base(array $files): void
    {
        $tempDir = $this->createTempDirectory($files);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $this->assertPassed($analyzer->analyze());
    }

    private const FIXTURE_COMPOSER = ['composer.json' => '{"autoload": {"psr-4": {"App\\\\": "app/"}}}'];

    /**
     * Vendor classes the fixture installs, as fully qualified name => declaration.
     */
    private const VENDOR_CLASSES = [
        'Illuminate\\Support\\Traits\\Macroable' => 'trait Macroable { public static function __callStatic($method, $parameters) {} public function __call($method, $parameters) {} }',
        'Illuminate\\Support\\Traits\\Conditionable' => 'trait Conditionable {}',
        'Illuminate\\Support\\Traits\\EnumeratesValues' => 'trait EnumeratesValues { use Conditionable; public function __get($key) {} }',
        'Illuminate\\Support\\Fluent' => 'class Fluent { use Traits\\Conditionable, Traits\\Macroable { __call as macroCall; } public function __call($method, $parameters) {} public function __get($key) {} }',
        'Illuminate\\Support\\Collection' => 'class Collection { use Traits\\EnumeratesValues, Traits\\Macroable; }',
        'Acme\\Payments\\ApiResource' => 'abstract class ApiResource {}',
        'Acme\\Payments\\Customer' => 'class Customer extends ApiResource {}',
        'Acme\\Payments\\Gateway' => 'interface Gateway {}',
        'Spatie\\LaravelData\\Data' => 'abstract class Data {}',
        'Illuminate\\Container\\Container' => 'class Container {}',
        'Illuminate\\Routing\\Router' => 'class Router {}',
        'Illuminate\\Routing\\UrlGenerator' => 'class UrlGenerator {}',
        'Illuminate\\Routing\\Events\\RouteMatched' => 'class RouteMatched {}',
        'Symfony\\Component\\HttpFoundation\\ParameterBag' => 'class ParameterBag {}',
        'Symfony\\Component\\HttpFoundation\\InputBag' => 'final class InputBag extends ParameterBag {}',
        'Acme\\Payments\\Formats' => 'trait Formats { public function format(): string { return ""; } }',
        'Acme\\Payments\\Statement' => 'class Statement { use Formats; }',
        'Acme\\Payments\\Ledger' => 'class Ledger { use \\Acme\\Support\\Missing; }',
        'Illuminate\\Session\\SymfonySessionDecorator' => 'class SymfonySessionDecorator {}',
        'Livewire\\Form' => 'class Form extends Features\\SupportFormObjects\\Form {}',
        'Livewire\\Features\\SupportFormObjects\\Form' => 'class Form { use \\Livewire\\Features\\SupportValidation\\HandlesValidation; use \\Livewire\\Concerns\\InteractsWithProperties; public function all() { return []; } }',
        'Livewire\\Features\\SupportValidation\\HandlesValidation' => 'trait HandlesValidation {}',
        'Livewire\\Concerns\\InteractsWithProperties' => 'trait InteractsWithProperties {}',
        'Acme\\Payments\\Envelope' => 'class Envelope { public function __get($key) {} public function __call($method, $parameters) {} }',
    ];

    /**
     * A vendor directory holding the given classes in one installed package mapped from the
     * root namespace, plus any further installed.json package entries.
     *
     * @param  array<string, string>  $classes  Fully qualified name => declaration, written in its namespace
     * @param  list<array<string, mixed>>  $extraPackages
     * @return array<string, string>
     */
    private static function vendorFixture(array $classes, array $extraPackages = []): array
    {
        $files = [
            'vendor/composer/installed.json' => (string) json_encode(['packages' => [
                ['name' => 'fixture/vendor', 'install-path' => '../fixture/vendor', 'autoload' => ['psr-4' => ['' => 'src/']]],
                ...$extraPackages,
            ]]),
        ];

        foreach ($classes as $fqn => $declaration) {
            $namespace = substr($fqn, 0, (int) strrpos($fqn, '\\'));
            $files['vendor/fixture/vendor/src/'.str_replace('\\', '/', $fqn).'.php'] = "<?php\n\nnamespace {$namespace};\n\n{$declaration}\n";
        }

        return $files;
    }

    private const PLAIN_PROJECT_CLASSES = [
        'app/Support/Preferences.php' => "<?php\n\nnamespace App\\Support;\n\nclass Preferences\n{\n    public function fill(array \$data): void {}\n}\n",
        'app/Data/ProfileForm.php' => "<?php\n\nnamespace App\\Data;\n\nclass ProfileForm\n{\n    public function except(string ...\$keys): array { return []; }\n}\n",
        'app/Data/ProfileData.php' => "<?php\n\nnamespace App\\Data;\n\nuse Spatie\\LaravelData\\Data;\n\nclass ProfileData extends Data\n{\n}\n",
    ];

    /**
     * A sink whose data provably does not come from the request: the receiver it is read from
     * is proven not to be the request, or the relationship sink no longer counts.
     *
     * @return array<string, array{0: string, 1: string}>
     */
    public static function provablyNotTheRequestProvider(): array
    {
        return [
            'json() on an HTTP client response' => [
                'use Illuminate\\Support\\Facades\\Http;',
                "public function import()\n{\n    \$payload = Http::get('https://example.test/parts');\n    Gadget::create(\$payload->json());\n}",
            ],
            'json() on a response from an HTTP client chain' => [
                'use Illuminate\\Support\\Facades\\Http;',
                "public function import()\n{\n    \$payload = Http::acceptJson()->get('https://example.test/parts');\n    Gadget::create(\$payload->json());\n}",
            ],
            'all() on a collection of literals' => [
                '',
                "public function seed()\n{\n    \$batch = collect([['label' => 'a']]);\n    Gadget::insert(\$batch->all());\n}",
            ],
            'except() on a project data object parameter' => [
                'use App\\Data\\ProfileForm;',
                "public function update(ProfileForm \$form, Gadget \$gadget)\n{\n    \$gadget->update(\$form->except('id'));\n}",
            ],
            'except() on a project data object extending a vendor class' => [
                'use App\\Data\\ProfileData;',
                "public function update(ProfileData \$data, Gadget \$gadget)\n{\n    \$gadget->update(\$data->except('id'));\n}",
            ],
            'detach() with a request id' => [
                '',
                "public function destroy(Gadget \$gadget)\n{\n    \$gadget->parts()->detach(request('part_id'));\n}",
            ],
            'json() on a response from an HTTP client configured from config' => [
                'use Illuminate\\Support\\Facades\\Http;',
                "public function import()\n{\n    \$payload = Http::withToken(config('services.parts.token'))->get(config('services.parts.url'));\n    Gadget::create(\$payload->json());\n}",
            ],
            'except() on a data object beside a closed literal-key array' => [
                'use App\\Data\\ProfileForm;',
                "public function update(ProfileForm \$form, Gadget \$gadget)\n{\n    \$gadget->update(\$form->except('id') + ['meta' => request('meta')]);\n}",
            ],
            'except() on a vendor parameter without magic methods' => [
                'use Acme\\Payments\\Customer;',
                "public function update(Customer \$customer, Gadget \$gadget)\n{\n    \$gadget->update(\$customer->except('id'));\n}",
            ],
            'all() on a nullable vendor parameter of an arrow function' => [
                'use Acme\\Payments\\Customer;',
                "public function store()\n{\n    return fn (?Customer \$customer) => Gadget::create(\$customer->all());\n}",
            ],
            'spread of a data object filter beside a literal-key request value' => [
                'use App\\Data\\ProfileForm;',
                "public function update(ProfileForm \$dto, Gadget \$gadget)\n{\n    \$gadget->update([...\$dto->except('id'), 'meta' => request('meta')]);\n}",
            ],
            'json() on a response fetched from a string parameter URL' => [
                'use Illuminate\\Support\\Facades\\Http;',
                "public function import(string \$url)\n{\n    \$res = Http::get(\$url);\n    Gadget::create(\$res->json());\n}",
            ],
            'json() on a response a configured client fetches from a string parameter URL' => [
                'use Illuminate\\Support\\Facades\\Http;',
                "public function import(string \$url)\n{\n    \$res = Http::acceptJson()->get(\$url);\n    Gadget::create(\$res->json());\n}",
            ],
            'json() on a response to a post of an array parameter' => [
                'use Illuminate\\Support\\Facades\\Http;',
                "public function push(array \$payload)\n{\n    \$res = Http::post('https://example.test/parts', \$payload);\n    Gadget::create(\$res->json());\n}",
            ],
            'json() on a response fetched from an interpolated property URL' => [
                'use Illuminate\\Support\\Facades\\Http;',
                "private string \$base = 'https://example.test';\n\npublic function import()\n{\n    \$res = Http::get(\"{\$this->base}/items\");\n    Gadget::create(\$res->json());\n}",
            ],
            'json() on a response fetched with a token property' => [
                'use Illuminate\\Support\\Facades\\Http;',
                "private string \$token = 'secret';\n\npublic function import()\n{\n    \$res = Http::withToken(\$this->token)->get('https://example.test/items');\n    Gadget::create(\$res->json());\n}",
            ],
            'all() on a vendor class parameter whose trait declares no forwarder' => [
                'use Acme\\Payments\\Statement;',
                "public function store(Statement \$statement)\n{\n    Gadget::create(\$statement->all());\n}",
            ],
            'associate() with a request id' => [
                '',
                "public function store(Gadget \$gadget)\n{\n    \$gadget->owner()->associate(request('user_id'));\n}",
            ],
            'dotted key read from the cache' => [
                '',
                "public function reset(Gadget \$gadget)\n{\n    \$gadget->update(cache()->get('gadget.defaults'));\n}",
            ],
            'json() on a response from a pending request property' => [
                'use Illuminate\\Http\\Client\\PendingRequest;',
                "private PendingRequest \$client;\n\npublic function import()\n{\n    \$res = \$this->client->get('x');\n    Gadget::create(\$res->json());\n}",
            ],
            'json() on a response from a pending request parameter' => [
                'use Illuminate\\Http\\Client\\PendingRequest;',
                "public function import(PendingRequest \$http)\n{\n    \$res = \$http->get('x');\n    Gadget::create(\$res->json());\n}",
            ],
            'json() on a client response parameter' => [
                'use Illuminate\\Http\\Client\\Response;',
                "private function persist(Response \$response)\n{\n    Gadget::create(\$response->json());\n}",
            ],
            'json() on a response from a typed client property' => [
                'use Illuminate\\Http\\Client\\Factory;',
                "private Factory \$client;\n\npublic function import()\n{\n    \$res = \$this->client->get('parts');\n    Gadget::create(\$res->json());\n}",
            ],
            'json() on a response from a promoted client property' => [
                'use Illuminate\\Http\\Client\\Factory;',
                "public function __construct(private Factory \$http) {}\n\npublic function import()\n{\n    \$res = \$this->http->get('parts');\n    Gadget::create(\$res->json());\n}",
            ],
        ];
    }

    /** @dataProvider provablyNotTheRequestProvider */
    #[DataProvider('provablyNotTheRequestProvider')]
    public function test_passes_when_the_data_provably_does_not_come_from_the_request(string $uses, string $method): void
    {
        $this->assertPassed($this->analyzeFixtureController($method, $uses, self::PLAIN_PROJECT_CLASSES));
    }

    /**
     * True positives beside the narrowings above: the request under another name, a receiver
     * nothing proves either way, and sinks whose verdict stays as on master.
     *
     * @return array<string, array{0: string, 1: string, 2: array<string, string|null>, 3: string, 4: Severity}>
     */
    public static function stillTheRequestProvider(): array
    {
        $unfiltered = 'with unfiltered request data may result in mass assignment vulnerability';
        $blacklist = 'uses blacklist filtering (except) which may allow unintended fields';
        $gadgetForm = ['app/Http/Forms/GadgetForm.php' => "<?php\n\nnamespace App\\Http\\Forms;\n\nuse Illuminate\\Foundation\\Http\\FormRequest;\n\nclass GadgetForm extends FormRequest\n{\n}\n"];

        return [
            'static create() on a project model' => ['', "public function store(Request \$request)\n{\n    Gadget::create(\$request->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a renamed request parameter' => ['', "public function store(Request \$r)\n{\n    Gadget::create(\$r->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a form request parameter' => ['use App\\Http\\Requests\\StoreGadgetRequest;', "public function store(StoreGadgetRequest \$form)\n{\n    Gadget::create(\$form->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a project class extending FormRequest' => ['use App\\Http\\Forms\\GadgetForm;', "public function store(GadgetForm \$form)\n{\n    Gadget::create(\$form->all());\n}", $gadgetForm, "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a union of a request and a non-request' => ['use Illuminate\\Support\\Fluent;', "public function store(Request|Fluent \$input)\n{\n    Gadget::create(\$input->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'json() on an untyped parameter' => ['', "public function store(\$payload)\n{\n    Gadget::create(\$payload->json());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a variable holding the request' => ['', "public function store(Request \$request)\n{\n    \$input = \$request;\n    Gadget::create(\$input->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a variable holding the request helper' => ['', "public function store()\n{\n    \$input = request();\n    Gadget::create(\$input->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'json() on a variable also assigned the request' => ['use Illuminate\\Support\\Facades\\Http;', "public function store(Request \$request)\n{\n    \$payload = Http::get('https://example.test/parts');\n    \$payload = \$request;\n    Gadget::create(\$payload->json());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a collection built from the request' => ['', "public function store(Request \$request)\n{\n    \$batch = collect(\$request->all());\n    Gadget::insert(\$batch->all());\n}", [], "Static call to insert() {$unfiltered}", Severity::Critical],
            'json() on a closure use variable' => ['use Illuminate\\Support\\Facades\\Http;', "public function store()\n{\n    \$payload = Http::get('https://example.test/parts');\n    return function () use (\$payload) { Gadget::create(\$payload->json()); };\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a closure use variable the closure later reassigns' => ['', "public function store(Request \$request)\n{\n    \$input = \$request;\n    return function () use (\$input) {\n        Gadget::create(\$input->all());\n        \$input = collect([]);\n    };\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a parameter reassigned in the body' => ['use Illuminate\\Support\\Fluent;', "public function store(Request \$request, Fluent \$attributes)\n{\n    \$attributes = \$request;\n    Gadget::create(\$attributes->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'except() on the request' => ['', "public function update(Request \$request, Gadget \$gadget)\n{\n    \$gadget->update(\$request->except('id'));\n}", [], "Instance call to update() {$blacklist}", Severity::High],
            'except() on a project class extending a vendor request' => ['use App\\Http\\Forms\\ProfileForm;', "public function update(ProfileForm \$form, Gadget \$gadget)\n{\n    \$gadget->update(\$form->except('id'));\n}", ['app/Http/Forms/ProfileForm.php' => "<?php\n\nnamespace App\\Http\\Forms;\n\nuse Acme\\Http\\JsonRequest;\n\nclass ProfileForm extends JsonRequest\n{\n}\n"], "Instance call to update() {$blacklist}", Severity::High],
            'except() beside all() on a vendor parameter with magic methods' => ['use Illuminate\\Support\\Fluent;', "public function update(Request \$request, Fluent \$settings, Gadget \$gadget)\n{\n    \$gadget->update(\$request->except('id') + \$settings->all());\n}", [], "Instance call to update() {$unfiltered}", Severity::Critical],
            'all() on a new collection' => ['use Illuminate\\Support\\Collection;', "public function seed()\n{\n    \$batch = new Collection([['label' => 'a']]);\n    Gadget::insert(\$batch->all());\n}", [], "Static call to insert() {$unfiltered}", Severity::Critical],
            'except() on a vendor parameter with magic methods' => ['use Illuminate\\Support\\Fluent;', "public function update(Fluent \$attributes, Gadget \$gadget)\n{\n    \$gadget->update(\$attributes->except('id'));\n}", [], "Instance call to update() {$blacklist}", Severity::High],
            'all() on a nullable vendor parameter with magic methods of an arrow function' => ['use Illuminate\\Support\\Fluent;', "public function store()\n{\n    return fn (?Fluent \$attributes) => Gadget::create(\$attributes->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'fill() on a model parameter' => ['', "public function save(Request \$request, Gadget \$gadget)\n{\n    \$gadget->fill(\$request->all());\n}", [], "Instance call to fill() {$unfiltered}", Severity::Critical],
            'fill() on an untyped parameter' => ['', "public function save(Request \$request, \$model)\n{\n    \$model->fill(\$request->all());\n}", [], "Instance call to fill() {$unfiltered}", Severity::Critical],
            'json() on a variable also written by a foreach' => ['', "public function store(array \$pages)\n{\n    \$payload = collect([]);\n    foreach (\$pages as \$payload) {\n        Gadget::create(\$payload->json());\n    }\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'json() on a variable also written by destructuring' => ['use Illuminate\\Support\\Facades\\Http;', "public function store(array \$pair)\n{\n    \$payload = Http::get('https://example.test/parts');\n    [\$payload] = \$pair;\n    Gadget::create(\$payload->json());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'json() on a variable bound by reference' => ['use Illuminate\\Support\\Facades\\Http;', "public function store(array \$pair)\n{\n    \$payload = Http::get('https://example.test/parts');\n    \$alias = &\$payload;\n    Gadget::create(\$payload->json());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'json() in a scope that calls extract()' => ['use Illuminate\\Support\\Facades\\Http;', "public function store(array \$vars)\n{\n    \$payload = Http::get('https://example.test/parts');\n    extract(\$vars);\n    Gadget::create(\$payload->json());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a variable resolved from the container facade' => ['use Illuminate\\Support\\Facades\\App;', "public function store()\n{\n    \$input = App::make('request');\n    Gadget::create(\$input->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a variable resolved with app()' => ['', "public function store()\n{\n    \$input = app('request');\n    Gadget::create(\$input->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a new request' => ['', "public function store()\n{\n    \$input = new Request();\n    Gadget::create(\$input->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a new project class extending FormRequest' => ['use App\\Http\\Forms\\GadgetForm;', "public function store()\n{\n    \$input = new GadgetForm();\n    Gadget::create(\$input->all());\n}", $gadgetForm, "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a variable whose chain starts on a variable' => ['', "public function store(\$client)\n{\n    \$input = \$client->current();\n    Gadget::create(\$input->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'attach() with the request bag' => ['', "public function store(Gadget \$gadget)\n{\n    \$gadget->parts()->attach(request()->all());\n}", [], 'Relationship attach() with unfiltered request data', Severity::High],
            'all() on a collection of a variable holding the request bag' => ['', "public function store(Request \$request)\n{\n    \$data = \$request->all();\n    \$batch = collect(\$data);\n    Gadget::insert(\$batch->all());\n}", [], "Static call to insert() {$unfiltered}", Severity::Critical],
            'all() on a collection of a variable holding a renamed request input' => ['', "public function store(Request \$r)\n{\n    \$data = \$r->input();\n    \$batch = collect(\$data);\n    Gadget::insert(\$batch->all());\n}", [], "Static call to insert() {$unfiltered}", Severity::Critical],
            'except() on a collection of a variable holding the request bag' => ['', "public function update(Request \$request, Gadget \$gadget)\n{\n    \$all = \$request->all();\n    \$data = collect(\$all);\n    \$gadget->update(\$data->except('id'));\n}", [], "Instance call to update() {$blacklist}", Severity::High],
            'all() on a Symfony input bag parameter' => ['use Symfony\\Component\\HttpFoundation\\InputBag;', "private function persist(InputBag \$bag)\n{\n    Gadget::create(\$bag->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a Symfony parameter bag parameter' => ['use Symfony\\Component\\HttpFoundation\\ParameterBag;', "private function persist(ParameterBag \$bag)\n{\n    Gadget::create(\$bag->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a new project class whose file is missing' => ['use App\\Http\\Forms\\GadgetForm;', "public function store()\n{\n    \$in = new GadgetForm();\n    Gadget::create(\$in->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a new project class extending a class under another project root' => ['use App\\Http\\Forms\\StoreGadget;', "public function store()\n{\n    \$in = new StoreGadget();\n    Gadget::create(\$in->all());\n}", ['composer.json' => '{"autoload": {"psr-4": {"App\\\\": "app/", "Support\\\\": "support/"}}}', 'app/Http/Forms/StoreGadget.php' => "<?php\n\nnamespace App\\Http\\Forms;\n\nuse Support\\Http\\BaseForm;\n\nclass StoreGadget extends BaseForm\n{\n}\n"], "Static call to create() {$unfiltered}", Severity::Critical],
            'nested key read from the request filling a model' => ['', "public function update(Request \$request, Gadget \$gadget)\n{\n    \$gadget->update(\$request->input('user.profile'));\n}", [], 'Nested mass assignment detected - may expose relationship data unintentionally', Severity::High],
            'nested key read from the request helper filling a model' => ['', "public function store(Gadget \$gadget)\n{\n    \$gadget->update(request()->input('a.b'));\n}", [], 'Nested mass assignment detected - may expose relationship data unintentionally', Severity::High],
            'json() on a response from an untyped client property' => ['', "private \$client;\n\npublic function import()\n{\n    \$res = \$this->client->get('parts');\n    Gadget::create(\$res->json());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a value a container parameter makes' => ['use Illuminate\\Foundation\\Application;', "public function store(Application \$app)\n{\n    \$in = \$app->make('request');\n    Gadget::create(\$in->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a value an untyped parameter returns' => ['', "public function store(\$client)\n{\n    \$in = \$client->get('x');\n    Gadget::create(\$in->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a vendor interface parameter' => ['use Acme\\Payments\\Gateway;', "public function store(Gateway \$gateway)\n{\n    Gadget::create(\$gateway->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a value a container contract parameter makes' => ['use Illuminate\\Contracts\\Foundation\\Application;', "public function store(Application \$app)\n{\n    \$in = \$app->make('request');\n    Gadget::create(\$in->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a value a container class parameter makes' => ['use Illuminate\\Container\\Container;', "public function store(Container \$container)\n{\n    \$in = \$container->make('request');\n    Gadget::create(\$in->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a value a promoted container property makes' => ['use Illuminate\\Container\\Container;', "public function __construct(private Container \$container) {}\n\npublic function store()\n{\n    \$in = \$this->container->make('request');\n    Gadget::create(\$in->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on the request a router parameter returns' => ['use Illuminate\\Routing\\Router;', "public function store(Router \$router)\n{\n    \$in = \$router->getCurrentRequest();\n    Gadget::create(\$in->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on the request an event parameter holds' => ['use Illuminate\\Routing\\Events\\RouteMatched;', "public function handle(RouteMatched \$event)\n{\n    \$in = \$event->request;\n    Gadget::create(\$in->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on the request a URL generator parameter returns' => ['use Illuminate\\Routing\\UrlGenerator;', "public function store(UrlGenerator \$url)\n{\n    \$in = \$url->getRequest();\n    Gadget::create(\$in->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a value the facade application makes' => ['', "public function store()\n{\n    \$in = \\Illuminate\\Support\\Facades\\Facade::getFacadeApplication()->make('request');\n    Gadget::create(\$in->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a collection of the request app() resolves' => ['', "public function store()\n{\n    \$data = collect(app('request')->all());\n    Gadget::insert(\$data->all());\n}", [], "Static call to insert() {$unfiltered}", Severity::Critical],
            'except() on a new collection of the request the App facade makes' => ["use Illuminate\\Support\\Collection;\nuse Illuminate\\Support\\Facades\\App;", "public function update(Gadget \$gadget)\n{\n    \$data = new Collection(App::make('request')->all());\n    \$gadget->update(\$data->except('id'));\n}", [], "Instance call to update() {$blacklist}", Severity::High],
            'all() on a collection of the request resolve() returns' => ['', "public function store()\n{\n    \$data = collect(resolve(Request::class)->input());\n    Gadget::insert(\$data->all());\n}", [], "Static call to insert() {$unfiltered}", Severity::Critical],
            'all() on a collection made from the request app() resolves' => ['use Illuminate\\Support\\Collection;', "public function store()\n{\n    \$data = Collection::make(app('request')->all());\n    Gadget::insert(\$data->all());\n}", [], "Static call to insert() {$unfiltered}", Severity::Critical],
            'all() on the request tapped from app()' => ['', "public function store()\n{\n    \$data = tap(app('request'));\n    Gadget::create(\$data->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'nested key read from the request app() resolves' => ['', "public function update(Gadget \$gadget)\n{\n    \$gadget->update(app('request')->input('user.profile'));\n}", [], 'Nested mass assignment detected - may expose relationship data unintentionally', Severity::High],
            'nested key read from the request helper in another case' => ['', "public function update(Gadget \$gadget)\n{\n    \$gadget->update(Request()->input('user.profile'));\n}", [], 'Nested mass assignment detected - may expose relationship data unintentionally', Severity::High],
            'all() on the request the Route facade returns' => ['use Illuminate\\Support\\Facades\\Route;', "public function store()\n{\n    \$in = Route::getCurrentRequest();\n    Gadget::create(\$in->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on the request the global Route alias returns' => ['', "public function store()\n{\n    \$in = \\Route::getCurrentRequest();\n    Gadget::create(\$in->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on the request the URL facade returns' => ['use Illuminate\\Support\\Facades\\URL;', "public function store()\n{\n    \$in = URL::getRequest();\n    Gadget::create(\$in->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on the request url() returns' => ['', "public function store()\n{\n    \$in = url()->getRequest();\n    Gadget::create(\$in->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on the value a user helper returns' => ['', "public function store()\n{\n    \$in = current_request();\n    Gadget::create(\$in->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a form request captured statically' => ['use App\\Http\\Forms\\GadgetForm;', "public function store()\n{\n    \$in = GadgetForm::capture();\n    Gadget::create(\$in->all());\n}", $gadgetForm, "Static call to create() {$unfiltered}", Severity::Critical],
            'nested key read from the request through optional()' => ['', "public function update(Gadget \$gadget)\n{\n    \$gadget->update(optional(request())->input('user.profile'));\n}", [], 'Nested mass assignment detected - may expose relationship data unintentionally', Severity::High],
            'nested key read from the request through tap()' => ['', "public function update(Gadget \$gadget)\n{\n    \$gadget->update(tap(request())->input('a.b'));\n}", [], 'Nested mass assignment detected - may expose relationship data unintentionally', Severity::High],
            'nested key read from the request through with()' => ['', "public function update(Request \$request, Gadget \$gadget)\n{\n    \$gadget->update(with(\$request)->input('a.b'));\n}", [], 'Nested mass assignment detected - may expose relationship data unintentionally', Severity::High],
            'nested key read from the request an internal function hands back' => ['', "public function update(Gadget \$gadget)\n{\n    \$gadget->update(current([request()])->input('user.profile'));\n}", [], 'Nested mass assignment detected - may expose relationship data unintentionally', Severity::High],
            'nested key read from the value a user helper returns' => ['', "public function update(Gadget \$gadget)\n{\n    \$gadget->update(current_request()->input('user.profile'));\n}", [], 'Nested mass assignment detected - may expose relationship data unintentionally', Severity::High],
            'all() on a collection of the request the Route facade returns' => ['', "public function store()\n{\n    \$data = collect(\\Illuminate\\Support\\Facades\\Route::getCurrentRequest()->all());\n    Gadget::create(\$data->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a collection of the raw request body' => ['', "public function store()\n{\n    \$data = collect(json_decode(file_get_contents('php://input'), true));\n    Gadget::create(\$data->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a collection of the filtered post input' => ['', "public function store()\n{\n    \$data = collect(filter_input_array(INPUT_POST));\n    Gadget::create(\$data->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a collection of a user helper value' => ['', "public function store()\n{\n    \$data = collect(payload_from_request());\n    Gadget::create(\$data->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a collection merged with the request' => ['', "public function store()\n{\n    \$rows = collect([]);\n    \$rows = \$rows->merge(\\Route::getCurrentRequest()->all());\n    Gadget::insert(\$rows->all());\n}", [], "Static call to insert() {$unfiltered}", Severity::Critical],
            'all() on a new fluent of the request' => ['use Illuminate\\Support\\Fluent;', "public function store()\n{\n    \$fluent = new Fluent(\\Route::getCurrentRequest()->all());\n    Gadget::create(\$fluent->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a collection made statically from the request' => ['', "public function store()\n{\n    \$data = \\Illuminate\\Support\\Collection::make(\\Route::getCurrentRequest()->all());\n    Gadget::create(\$data->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on the first element of a collection' => ['', "public function store()\n{\n    \$req = collect([\\Route::getCurrentRequest()])->first();\n    Gadget::create(\$req->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on the default a collection element read falls back to' => ['', "public function store()\n{\n    \$req = collect([])->first(null, fn () => request());\n    Gadget::create(\$req->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a collection of values a helper named as a callable reads' => ['', "public function store()\n{\n    \$data = collect(array_map('request', ['label']));\n    Gadget::create(\$data->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a collection of an array-typed parameter' => ['', "private function seed(array \$items)\n{\n    \$rows = collect(\$items);\n    Gadget::insert(\$rows->all());\n}", [], "Static call to insert() {$unfiltered}", Severity::Critical],
            'all() on a parameter of a class with magic accessors' => ['use Acme\\Payments\\Envelope;', "public function store(Envelope \$envelope)\n{\n    Gadget::create(\$envelope->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'except() beside all() on a local collection in a union' => ['', "public function update(Request \$request, Gadget \$gadget)\n{\n    \$rows = collect([['label' => 'a']]);\n    \$gadget->update(\$request->except('id') + \$rows->all());\n}", [], "Instance call to update() {$blacklist}", Severity::High],
            'except() beside all() on a local collection in array_merge' => ['', "public function update(Request \$request, Gadget \$gadget)\n{\n    \$rows = collect([['label' => 'a']]);\n    \$gadget->update(array_merge(\$request->except('id'), \$rows->all()));\n}", [], "Instance call to update() {$blacklist}", Severity::High],
            'all() on the request call_user_func() returns' => ['', "public function store()\n{\n    \$req = call_user_func('request');\n    Gadget::create(\$req->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'nested key read from the request call_user_func() returns' => ['', "public function update(Gadget \$gadget)\n{\n    \$gadget->update(['a' => call_user_func('request')->input('a.b')]);\n}", [], 'Nested mass assignment detected - may expose relationship data unintentionally', Severity::High],
            'all() on a variable an eval() may write' => ['', "public function store()\n{\n    \$req = collect();\n    eval('\$req = request();');\n    Gadget::create(\$req->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a variable passed to a method that may write it' => ['', "public function store()\n{\n    \$req = collect();\n    \$this->bind(\$req);\n    Gadget::create(\$req->all());\n}\n\nprivate function bind(&\$out)\n{\n    \$out = request();\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a collection filled from the request by index' => ['', "public function store(Request \$request)\n{\n    \$data = collect();\n    foreach (\$request->all() as \$key => \$value) {\n        \$data[\$key] = \$value;\n    }\n    Gadget::create(\$data->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a collection filled from the request with put()' => ['', "public function store(Request \$request)\n{\n    \$data = collect();\n    foreach (\$request->all() as \$key => \$value) {\n        \$data->put(\$key, \$value);\n    }\n    Gadget::create(\$data->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a collection flat-mapped through a closure reading the request' => ['', "public function store(Request \$request)\n{\n    \$data = collect(['label'])->flatMap(fn (\$key) => \$request->input(\$key));\n    Gadget::create(\$data->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a collection of what a reducing closure returns' => ['', "public function store()\n{\n    \$data = collect(array_reduce([1], fn () => request(), null));\n    Gadget::create(\$data->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a collection mapped through a facade method callable' => ['use Illuminate\\Support\\Facades\\Request as In;', "public function store()\n{\n    \$data = collect(array_map([In::class, 'input'], ['label']));\n    Gadget::create(\$data->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a collection mapped through an input-reading callable' => ['', "public function store()\n{\n    \$data = collect(array_map('filter_input_array', [INPUT_POST]));\n    Gadget::create(\$data->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a collection reassigned from itself' => ['', "public function seed()\n{\n    \$rows = collect([['a' => 1]]);\n    \$rows = \$rows->filter();\n    Gadget::insert(\$rows->all());\n}", [], "Static call to insert() {$unfiltered}", Severity::Critical],
            'all() on a collection getOrPut() fills from the request' => ['', "public function store(Request \$request)\n{\n    \$rows = collect([]);\n    \$rows->getOrPut(0, \$request->all());\n    Gadget::insert(\$rows->all());\n}", [], "Static call to insert() {$unfiltered}", Severity::Critical],
            'all() on a collection a when() callback fills' => ['', "public function store(Request \$request)\n{\n    \$rows = collect([]);\n    \$rows->when(true, fn (\$c) => \$c->push(\$request->all()));\n    Gadget::insert(\$rows->all());\n}", [], "Static call to insert() {$unfiltered}", Severity::Critical],
            'all() on a collection a tap() callback fills' => ['', "public function store(Request \$request)\n{\n    \$rows = collect([]);\n    \$rows->tap(function (\$c) use (\$request) { \$c->push(\$request->all()); });\n    Gadget::insert(\$rows->all());\n}", [], "Static call to insert() {$unfiltered}", Severity::Critical],
            'all() on a collection a pipe() callback fills' => ['', "public function store(Request \$request)\n{\n    \$rows = collect([]);\n    \$rows->pipe(fn (\$c) => \$c->push(\$request->all()));\n    Gadget::insert(\$rows->all());\n}", [], "Static call to insert() {$unfiltered}", Severity::Critical],
            'all() on a collection an arrow function fills' => ['', "public function store(Request \$request)\n{\n    \$rows = collect([]);\n    \$add = fn () => \$rows->push(\$request->all());\n    \$add();\n    Gadget::insert(\$rows->all());\n}", [], "Static call to insert() {$unfiltered}", Severity::Critical],
            'all() on a collection reached through compact()' => ['', "public function store(Request \$request)\n{\n    \$rows = collect([]);\n    \$vars = compact('rows');\n    \$vars['rows']->push(\$request->all());\n    Gadget::insert(\$rows->all());\n}", [], "Static call to insert() {$unfiltered}", Severity::Critical],
            'all() on a collection reached through get_defined_vars()' => ['', "public function store(Request \$request)\n{\n    \$rows = collect([]);\n    get_defined_vars()['rows']->push(\$request->all());\n    Gadget::insert(\$rows->all());\n}", [], "Static call to insert() {$unfiltered}", Severity::Critical],
            'all() on a collection another collection\'s each() fills' => ['', "public function store(Request \$request)\n{\n    \$rows = collect();\n    collect(\$request->input('items'))->each(fn (\$item) => \$rows->push(\$item));\n    Gadget::insert(\$rows->all());\n}", [], "Static call to insert() {$unfiltered}", Severity::Critical],
            'all() on a collection a macro may fill' => ['', "public function store()\n{\n    \$rows = collect([]);\n    \$rows->fromRequest();\n    Gadget::insert(\$rows->all());\n}", [], "Static call to insert() {$unfiltered}", Severity::Critical],
            'all() on a new object a read-named method loads from the request' => ['use App\\Support\\Bag;', "public function store()\n{\n    \$bag = new Bag();\n    \$bag->input();\n    Gadget::create(\$bag->all());\n}", ['app/Support/Bag.php' => "<?php\n\nnamespace App\\Support;\n\nclass Bag\n{\n    private array \$data = [];\n\n    public function input(): void { \$this->data = request()->all(); }\n\n    public function all(): array { return \$this->data; }\n}\n"], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a new object a method loads from the request' => ['use App\\Support\\Bag;', "public function store(Request \$request)\n{\n    \$bag = new Bag();\n    \$bag->load(\$request->all());\n    Gadget::create(\$bag->all());\n}", ['app/Support/Bag.php' => "<?php\n\nnamespace App\\Support;\n\nclass Bag\n{\n    private array \$data = [];\n\n    public function load(array \$data): void { \$this->data = \$data; }\n\n    public function all(): array { return \$this->data; }\n}\n"], "Static call to create() {$unfiltered}", Severity::Critical],
            'except() on the request beside a closed literal-key array' => ['', "public function update(Request \$request, Gadget \$gadget)\n{\n    \$gadget->update(\$request->except('id') + ['meta' => request('meta')]);\n}", [], "Instance call to update() {$blacklist}", Severity::High],
            'all() on the request beside a closed literal-key array' => ['', "public function update(Request \$request, Gadget \$gadget)\n{\n    \$gadget->update(\$request->all() + ['k' => 1]);\n}", [], "Instance call to update() {$unfiltered}", Severity::Critical],
            'a closed literal-key array beside all() on the request' => ['', "public function update(Request \$request, Gadget \$gadget)\n{\n    \$gadget->update(['k' => request('k')] + \$request->all());\n}", [], "Instance call to update() {$unfiltered}", Severity::Critical],
            'updateOrCreate() with a data object filter and a request value' => ['use App\\Data\\ProfileForm;', "public function store(ProfileForm \$form)\n{\n    Gadget::updateOrCreate(\$form->except('id'), request('payload'));\n}", [], "Static call to updateOrCreate() {$unfiltered}", Severity::Critical],
            'all() on a parameter aliasing a trait method as __get' => ['use App\\Directory\\Carrier;', "public function store(Carrier \$carrier)\n{\n    Gadget::create(\$carrier->all());\n}", ['app/Directory/Carrier.php' => "<?php\n\nnamespace App\\Directory;\n\nclass Carrier\n{\n    use Peeks { peek as __get; }\n}\n", 'app/Directory/Peeks.php' => "<?php\n\nnamespace App\\Directory;\n\ntrait Peeks\n{\n    public function peek(\$key) {}\n}\n"], "Static call to create() {$unfiltered}", Severity::Critical],
            'nested key read from what array_reduce() calls back' => ['', "public function update(Gadget \$gadget)\n{\n    \$gadget->update(array_reduce([1], 'request')->input('user.profile'));\n}", [], 'Nested mass assignment detected - may expose relationship data unintentionally', Severity::High],
            'nested key read from the flashed old input' => ['', "public function update(Gadget \$gadget)\n{\n    \$gadget->update(session()->get('_old_input.user'));\n}", [], 'Nested mass assignment detected - may expose relationship data unintentionally', Severity::High],
            'relationship sync() with request data beside a kept array' => ['', "public function store(Request \$request, Gadget \$gadget, array \$keep)\n{\n    \$gadget->parts()->sync(['5' => \$request->all()] + \$keep);\n}", [], 'Relationship sync() with unfiltered request data', Severity::High],
            'all() on a collection read before its only assignment' => ['', "public function seed()\n{\n    Gadget::insert(\$rows->all());\n    \$rows = collect([]);\n}", [], "Static call to insert() {$unfiltered}", Severity::Critical],
            'spread of the request beside a literal-key value' => ['', "public function update(Request \$request, Gadget \$gadget)\n{\n    \$gadget->update([...\$request->all(), 'k' => 1]);\n}", [], "Instance call to update() {$unfiltered}", Severity::Critical],
            'the request under a dynamic key' => ['', "public function update(Request \$request, Gadget \$gadget, \$column)\n{\n    \$gadget->update([\$column => \$request->all()]);\n}", [], "Instance call to update() {$unfiltered}", Severity::Critical],
            'spread of the request filter beside a literal-key request value' => ['', "public function update(Request \$request, Gadget \$gadget)\n{\n    \$gadget->update([...\$request->except('id'), 'meta' => request('meta')]);\n}", [], "Instance call to update() {$blacklist}", Severity::High],
            'all() on what a response promise callback returns' => ['use Illuminate\\Support\\Facades\\Http;', "public function import()\n{\n    \$res = Http::get('https://example.test/items')->then(fn (\$response) => request());\n    Gadget::create(\$res->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on what a response promise callback held in a variable returns' => ['use Illuminate\\Support\\Facades\\Http;', "public function import(\$callback)\n{\n    \$res = Http::get('https://example.test/items')->then(\$callback);\n    Gadget::create(\$res->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'json() on a response a faked client builds from the request' => ['use Illuminate\\Support\\Facades\\Http;', "public function import()\n{\n    \$res = Http::fake(fn () => Http::response(request()->all()))->get('https://example.test/items');\n    Gadget::create(\$res->json());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a session store parameter' => ['use Illuminate\\Session\\SymfonySessionDecorator;', "public function restore(SymfonySessionDecorator \$session)\n{\n    Gadget::create(\$session->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'create() on the request indexed back out of a literal array' => ['', "public function store(Request \$request)\n{\n    Gadget::create(['attrs' => \$request->all()]['attrs']);\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a by-reference non-request parameter' => ['use Acme\\Payments\\Customer;', "public function store(Customer &\$customer)\n{\n    Gadget::create(\$customer->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'static create() on a vendor SDK class keeps master\'s verdict' => ['use Acme\\Payments\\Customer;', "public function store(Request \$request)\n{\n    Customer::create(\$request->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'fill() on a plain project class parameter keeps master\'s verdict' => ['use App\\Support\\Preferences;', "public function save(Request \$request, Preferences \$prefs)\n{\n    \$prefs->fill(\$request->all());\n}", [], "Instance call to fill() {$unfiltered}", Severity::Critical],
            'fill() on a plain project class built inline keeps master\'s verdict' => ['use App\\Support\\Preferences;', "public function save(Request \$request)\n{\n    (new Preferences())->fill(\$request->all());\n}", [], "Instance call to fill() {$unfiltered}", Severity::Critical],
            'all() on a vendor class parameter whose trait cannot be read' => ['use Acme\\Payments\\Ledger;', "public function store(Ledger \$ledger)\n{\n    Gadget::create(\$ledger->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a vendor class parameter only a classmap provides' => ['use Acme\\Legacy\\Customer;', "public function store(Customer \$customer)\n{\n    Gadget::create(\$customer->all());\n}", ['vendor/composer/installed.json' => '{"packages": [{"name": "acme/legacy", "install-path": "../acme/legacy", "autoload": {"classmap": ["src/"]}}]}', 'vendor/acme/legacy/src/Customer.php' => "<?php\n\nnamespace Acme\\Legacy;\n\nclass Customer {}\n"], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a vendor class parameter with a malformed installed.json' => ['use Acme\\Payments\\Customer;', "public function store(Customer \$customer)\n{\n    Gadget::create(\$customer->all());\n}", ['vendor/composer/installed.json' => '{"packages": '], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a vendor class parameter with no installed.json' => ['use Acme\\Payments\\Customer;', "public function store(Customer \$customer)\n{\n    Gadget::create(\$customer->all());\n}", ['vendor/composer/installed.json' => null], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a form request sharing its file with a same-named plain class' => ['use App\\Billing\\Ledger;', "public function store(Ledger \$ledger)\n{\n    Gadget::create(\$ledger->all());\n}", ['app/Billing/Ledger.php' => "<?php\n\nnamespace App\\Billing\\Legacy {\n    class Ledger {}\n}\n\nnamespace App\\Billing {\n    use Illuminate\\Foundation\\Http\\FormRequest;\n\n    class Ledger extends FormRequest {}\n}\n"], "Static call to create() {$unfiltered}", Severity::Critical],
            'insert() of a row list with the request as a keyed row' => ['', "public function store(Request \$request, array \$rows)\n{\n    Gadget::insert([...\$rows, 'new' => \$request->all()]);\n}", [], "Static call to insert() {$unfiltered}", Severity::Critical],
            'builder insert() of a row list with the request as a keyed row' => ['use Illuminate\\Support\\Facades\\DB;', "public function store(Request \$request, array \$rows)\n{\n    DB::table('gadgets')->insert([...\$rows, 'new' => \$request->all()]);\n}", [], "Query builder call to insert() {$unfiltered}", Severity::Critical],
            'the request indexed back out of an array union' => ['', "public function store(Request \$request)\n{\n    Gadget::create((['a' => \$request->all()] + [])['a']);\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'the request indexed back out of a ternary' => ['', "public function store(Request \$request, bool \$flag)\n{\n    Gadget::create((\$flag ? ['a' => \$request->all()] : [])['a']);\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on what a client when() callback given as an array callable returns' => ['use Illuminate\\Support\\Facades\\Http;', "public function store()\n{\n    \$in = Http::withToken('t')->when(true, [Request::class, 'capture']);\n    Gadget::create(\$in->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on what a client when() callback given as a string callable returns' => ['use Illuminate\\Support\\Facades\\Http;', "public function store()\n{\n    \$in = Http::withToken('t')->when(true, 'Illuminate\\\\Http\\\\Request::capture');\n    Gadget::create(\$in->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a Livewire form parameter' => ['use App\\Livewire\\Forms\\PostForm;', "public function save(PostForm \$form)\n{\n    Gadget::create(\$form->all());\n}", ['app/Livewire/Forms/PostForm.php' => "<?php\n\nnamespace App\\Livewire\\Forms;\n\nuse Livewire\\Form;\n\nclass PostForm extends Form\n{\n}\n"], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a variable only ever assigned from itself' => ['', "public function store()\n{\n    \$rows = \$rows->filter();\n    Gadget::create(\$rows->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on variables that only reassign each other' => ['', "public function store()\n{\n    \$a = collect([]);\n    \$b = \$a->values();\n    \$a = \$b->values();\n    \$b = request();\n    Gadget::create(\$a->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'all() on a value the container property makes' => ['use Illuminate\\Foundation\\Application;', "private Application \$app;\n\npublic function store()\n{\n    \$in = \$this->app->make('request');\n    Gadget::create(\$in->all());\n}", [], "Static call to create() {$unfiltered}", Severity::Critical],
            'sync() with the request bag' => ['', "public function store(Request \$request, Gadget \$gadget)\n{\n    \$gadget->parts()->sync(\$request->all());\n}", [], 'Relationship sync() with unfiltered request data', Severity::High],
        ];
    }

    /**
     * @dataProvider stillTheRequestProvider
     *
     * @param  array<string, string|null>  $files
     */
    #[DataProvider('stillTheRequestProvider')]
    public function test_still_detects_the_request_reaching_a_sink(string $uses, string $method, array $files, string $message, Severity $severity): void
    {
        $result = $this->analyzeFixtureController($method, $uses, [...self::PLAIN_PROJECT_CLASSES, ...$files]);

        $this->assertIssueCount(1, $result);
        $this->assertSame($message, $result->getIssues()[0]->message);
        $this->assertSame($severity, $result->getIssues()[0]->severity);
    }

    public function test_still_detects_an_unqualified_class_in_the_global_namespace(): void
    {
        $tempDir = $this->createTempDirectory([
            'routes/web.php' => "<?php\n\nRoute::post('/widgets', function () {\n    Widget::create(request()->all());\n});\n",
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertIssueCount(1, $result);
        $this->assertSame('Static call to create() with unfiltered request data may result in mass assignment vulnerability', $result->getIssues()[0]->message);
    }

    public function test_passes_a_collection_of_literals_assigned_in_top_level_code(): void
    {
        $tempDir = $this->createTempDirectory([
            'app/Models/Gadget.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class Gadget extends Model { protected $fillable = ["label"]; }',
            'database/seed.php' => "<?php\n\nuse App\\Models\\Gadget;\n\n\$batch = collect([['label' => 'a']]);\nGadget::insert(\$batch->all());\n",
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $this->assertPassed($analyzer->analyze());
    }

    public function test_a_class_spelled_in_two_cases_gets_the_same_verdict_in_either_file_order(): void
    {
        $controller = static fn (string $name, string $type): string => "<?php\n\nnamespace App\\Http\\Controllers;\n\nuse App\\Models\\Gadget;\n\nclass {$name}\n{\n    public function save({$type} \$prefs)\n    {\n        Gadget::create(\$prefs->all());\n    }\n}\n";
        $counts = [];

        foreach ([['\\app\\Support\\Preferences', '\\App\\Support\\Preferences'], ['\\App\\Support\\Preferences', '\\app\\Support\\Preferences']] as [$first, $second]) {
            $tempDir = $this->createTempDirectory([
                ...self::PLAIN_PROJECT_CLASSES,
                'app/Http/Controllers/A.php' => $controller('A', $first),
                'app/Http/Controllers/B.php' => $controller('B', $second),
            ]);

            $analyzer = $this->createAnalyzer();
            $analyzer->setBasePath($tempDir);
            $analyzer->setPaths(['.']);

            $counts[] = count($analyzer->analyze()->getIssues());
        }

        $this->assertSame($counts[0], $counts[1]);
    }

    public function test_a_long_chain_gets_the_same_verdict_whatever_other_sinks_read_it(): void
    {
        $chain = "    \$v0 = collect([]);\n";
        for ($i = 1; $i <= 12; $i++) {
            $chain .= "    \$v{$i} = collect(\$v".($i - 1).");\n";
        }
        $insert = "    Gadget::insert(\$v12->all());\n";
        $create = "    Gadget::create(\$v6->all());\n";

        $inserts = [];
        foreach (['', $create.$insert, $insert.$create] as $sinks) {
            $sinks = $sinks === '' ? $insert : $sinks;
            $result = $this->analyzeFixtureController("public function seed()\n{\n{$chain}{$sinks}}");
            $inserts[] = count(array_filter($result->getIssues(), static fn ($issue): bool => str_contains($issue->message, 'insert()')));
        }

        $this->assertSame([$inserts[0], $inserts[0], $inserts[0]], $inserts);
    }

    public function test_reads_a_deep_diamond_of_traits_in_bounded_time(): void
    {
        $files = [
            'app/Diamond/Svc.php' => "<?php\n\nnamespace App\\Diamond;\n\nclass Svc\n{\n    use L0A, L0B;\n}\n",
        ];
        for ($i = 0; $i <= 18; $i++) {
            foreach (['A', 'B'] as $side) {
                $uses = $i < 18 ? '    use L'.($i + 1).'A, L'.($i + 1)."B;\n" : '';
                $files["app/Diamond/L{$i}{$side}.php"] = "<?php\n\nnamespace App\\Diamond;\n\ntrait L{$i}{$side}\n{\n{$uses}}\n";
            }
        }

        $before = getrusage();
        $result = $this->analyzeFixtureController("public function store(Svc \$svc)\n{\n    Gadget::create(\$svc->all());\n}", 'use App\\Diamond\\Svc;', $files);
        $after = getrusage();

        $this->assertIsArray($before);
        $this->assertIsArray($after);
        $cpu = ($after['ru_utime.tv_sec'] - $before['ru_utime.tv_sec']) + ($after['ru_utime.tv_usec'] - $before['ru_utime.tv_usec']) / 1e6;

        $this->assertPassed($result);
        $this->assertLessThan(2.0, $cpu);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function topLevelGlobalProvider(): array
    {
        return [
            'written through global in a function the script calls' => ["<?php\n\nuse App\\Models\\Gadget;\n\nfunction load_rows(): void\n{\n    global \$rows;\n    \$rows = request();\n}\n\n\$rows = collect([]);\nload_rows();\nGadget::insert(\$rows->all());\n"],
            'written through \$GLOBALS in a function' => ["<?php\n\nuse App\\Models\\Gadget;\n\nfunction load_rows(): void\n{\n    \$GLOBALS['rows'] = request();\n}\n\n\$rows = collect([]);\nload_rows();\nGadget::insert(\$rows->all());\n"],
            'read before its only assignment' => ["<?php\n\nuse App\\Models\\Gadget;\n\nGadget::insert(\$rows->all());\n\$rows = collect([]);\n"],
        ];
    }

    /** @dataProvider topLevelGlobalProvider */
    #[DataProvider('topLevelGlobalProvider')]
    public function test_still_detects_a_top_level_variable_others_may_set(string $script): void
    {
        $result = $this->analyzeFixtureController("public function noop()\n{\n}", '', ['scripts/rows.php' => $script]);

        $this->assertIssueCount(1, $result);
        $this->assertSame('Static call to insert() with unfiltered request data may result in mass assignment vulnerability', $result->getIssues()[0]->message);
    }

    public function test_a_trait_spelled_in_two_cases_gets_the_same_verdict_in_either_file_order(): void
    {
        $class = static fn (string $name, string $trait): string => "<?php\n\nnamespace App\\Billing;\n\nclass {$name}\n{\n    use {$trait};\n}\n";
        $controller = static fn (string $name, string $type): string => "<?php\n\nnamespace App\\Http\\Controllers;\n\nuse App\\Models\\Gadget;\n\nclass {$name}\n{\n    public function save(\\App\\Billing\\{$type} \$target)\n    {\n        Gadget::create(\$target->all());\n    }\n}\n";
        $counts = [];

        foreach ([['Lower', 'Upper'], ['Upper', 'Lower']] as [$first, $second]) {
            $tempDir = $this->createTempDirectory([
                'app/Billing/Quiet.php' => "<?php\n\nnamespace App\\Billing;\n\ntrait Quiet\n{\n}\n",
                'app/Billing/Lower.php' => $class('Lower', '\\app\\Billing\\Quiet'),
                'app/Billing/Upper.php' => $class('Upper', '\\App\\Billing\\Quiet'),
                'app/Http/Controllers/A.php' => $controller('A', $first),
                'app/Http/Controllers/B.php' => $controller('B', $second),
            ]);

            $analyzer = $this->createAnalyzer();
            $analyzer->setBasePath($tempDir);
            $analyzer->setPaths(['.']);

            $counts[] = count($analyzer->analyze()->getIssues());
        }

        $this->assertSame($counts[0], $counts[1]);
    }

    public function test_many_reads_of_one_variable_are_judged_in_bounded_time(): void
    {
        $reads = str_repeat("    Gadget::create(\$row->all());\n", 6000);

        $before = getrusage();
        $result = $this->analyzeFixtureController("public function seed(\$row)\n{\n{$reads}}");
        $after = getrusage();

        $this->assertIsArray($before);
        $this->assertIsArray($after);
        $cpu = ($after['ru_utime.tv_sec'] - $before['ru_utime.tv_sec']) + ($after['ru_utime.tv_usec'] - $before['ru_utime.tv_usec']) / 1e6;

        $this->assertIssueCount(6000, $result);
        $this->assertLessThan(15.0, $cpu);
    }

    public function test_many_reads_of_one_local_collection_are_judged_in_bounded_time(): void
    {
        $reads = str_repeat("    Gadget::create(\$row->all());\n", 6000);

        $before = getrusage();
        $result = $this->analyzeFixtureController("public function seed()\n{\n    \$row = collect(['label' => 'a']);\n{$reads}}");
        $after = getrusage();

        $this->assertIsArray($before);
        $this->assertIsArray($after);
        $cpu = ($after['ru_utime.tv_sec'] - $before['ru_utime.tv_sec']) + ($after['ru_utime.tv_usec'] - $before['ru_utime.tv_usec']) / 1e6;

        $this->assertPassed($result);
        $this->assertLessThan(15.0, $cpu);
    }

    public function test_case_variant_request_helper_keeps_masters_verdict(): void
    {
        // This pins master's behaviour, not correctness: Request() and REQUEST() are the
        // request helper, which master's case-sensitive match also misses.
        $this->assertPassed($this->analyzeFixtureController("public function store()\n{\n    Gadget::create(Request()->toArray());\n}"));
        $this->assertPassed($this->analyzeFixtureController("public function store()\n{\n    Gadget::create(REQUEST()->collect()->all());\n}"));
    }

    public function test_a_long_chain_of_traits_is_analyzed_and_leaves_the_class_unknown(): void
    {
        $files = [
            'app/Directory/Deep.php' => "<?php\n\nnamespace App\\Directory;\n\nclass Deep\n{\n    use T0;\n}\n",
        ];
        for ($i = 0; $i < 400; $i++) {
            $uses = $i < 399 ? '    use T'.($i + 1).";\n" : '';
            $files["app/Directory/T{$i}.php"] = "<?php\n\nnamespace App\\Directory;\n\ntrait T{$i}\n{\n{$uses}}\n";
        }

        $result = $this->analyzeFixtureController("public function store(Request \$request, Deep \$deep)\n{\n    Gadget::create(\$deep->all());\n    Gadget::create(\$request->all());\n}", 'use App\\Directory\\Deep;', $files);

        $this->assertFailed($result);
        $this->assertIssueCount(2, $result);
    }

    public function test_many_reads_of_a_large_literal_collection_are_judged_in_bounded_time(): void
    {
        $rows = implode(', ', array_fill(0, 2000, "['label' => 'a']"));
        $reads = str_repeat("    Gadget::create(\$rows->all());\n", 2000);

        $before = getrusage();
        $result = $this->analyzeFixtureController("public function seed()\n{\n    \$rows = collect([{$rows}]);\n{$reads}}");
        $after = getrusage();

        $this->assertIsArray($before);
        $this->assertIsArray($after);
        $cpu = ($after['ru_utime.tv_sec'] - $before['ru_utime.tv_sec']) + ($after['ru_utime.tv_usec'] - $before['ru_utime.tv_usec']) / 1e6;

        $this->assertPassed($result);
        $this->assertLessThan(7.5, $cpu);
    }

    public function test_a_deep_trait_reached_at_two_depths_gets_the_same_verdict_in_either_call_order(): void
    {
        $files = [
            'app/Directory/Near.php' => "<?php\n\nnamespace App\\Directory;\n\nclass Near\n{\n    use T10;\n}\n",
            'app/Directory/Far.php' => "<?php\n\nnamespace App\\Directory;\n\nclass Far\n{\n    use T0;\n}\n",
        ];
        for ($i = 0; $i <= 40; $i++) {
            $uses = $i < 40 ? '    use T'.($i + 1).";\n" : '';
            $files["app/Directory/T{$i}.php"] = "<?php\n\nnamespace App\\Directory;\n\ntrait T{$i}\n{\n{$uses}}\n";
        }

        $counts = [];
        foreach ([['n', 'f'], ['f', 'n']] as [$first, $second]) {
            $method = "public function save(Near \$n, Far \$f)\n{\n    Gadget::create(\${$first}->all());\n    Gadget::create(\${$second}->all());\n}";
            $counts[] = count($this->analyzeFixtureController($method, "use App\\Directory\\Far;\nuse App\\Directory\\Near;", $files)->getIssues());
        }

        $this->assertSame($counts[0], $counts[1]);
    }

    public function test_a_vendor_class_with_a_deep_expression_in_a_method_body_is_read_without_error(): void
    {
        $concat = implode(' . ', array_fill(0, 600, "'a'"));
        $files = self::vendorFixture([...self::VENDOR_CLASSES, 'Acme\\Payments\\Concatenator' => "class Concatenator\n{\n    public function label(): string\n    {\n        return {$concat};\n    }\n}"]);

        $tempDir = $this->createTempDirectory([
            'app/Models/Gadget.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class Gadget extends Model { protected $fillable = ["label"]; }',
            'app/Http/Controllers/FixtureController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nuse Acme\\Payments\\Concatenator;\nuse App\\Models\\Gadget;\n\nclass FixtureController\n{\n    public function store(Concatenator \$concatenator)\n    {\n        Gadget::create(\$concatenator->all());\n    }\n}\n",
            ...$files,
        ]);

        // vendor/ is excluded as the published config excludes it, so only the chain walk
        // reads the vendor class.
        $analyzer = new MassAssignmentAnalyzer($this->parser);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);
        $analyzer->setExcludePatterns(['vendor/*']);

        $this->assertPassed($analyzer->analyze());
    }

    /**
     * @return array<string, array{array<string, string>}>
     */
    public static function deepProjectDeclarationProvider(): array
    {
        $concat = implode(' . ', array_fill(0, 600, "'a'"));

        return [
            'a request class' => [[
                'app/Support/Deep.php' => "<?php\n\nnamespace App\\Support;\n\nuse Illuminate\\Foundation\\Http\\FormRequest;\n\nclass Deep extends FormRequest\n{\n    public function label(): string\n    {\n        return {$concat};\n    }\n}\n",
            ]],
            'a class whose trait reads magic properties' => [[
                'app/Support/Deep.php' => "<?php\n\nnamespace App\\Support;\n\nclass Deep\n{\n    use DeepAccess;\n}\n",
                'app/Support/DeepAccess.php' => "<?php\n\nnamespace App\\Support;\n\ntrait DeepAccess\n{\n    public function __get(\$key)\n    {\n        return {$concat};\n    }\n}\n",
            ]],
        ];
    }

    /**
     * @dataProvider deepProjectDeclarationProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('deepProjectDeclarationProvider')]
    public function test_a_project_declaration_with_a_deep_expression_is_read_without_error(array $files): void
    {
        $tempDir = $this->createTempDirectory([
            'app/Models/Gadget.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class Gadget extends Model { protected $fillable = ["label"]; }',
            'app/Http/Controllers/FixtureController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nuse App\\Models\\Gadget;\nuse App\\Support\\Deep;\nuse Illuminate\\Http\\Request;\n\nclass FixtureController\n{\n    public function store(Deep \$deep, Request \$request)\n    {\n        Gadget::create(\$deep->all());\n        Gadget::create(\$request->all());\n    }\n}\n",
            ...$files,
        ]);

        // Only the chain walk reads app/Support; the analyzed paths leave it out.
        $analyzer = new MassAssignmentAnalyzer($this->parser);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app/Http', 'app/Models']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertIssueCount(2, $result);
    }

    public function test_a_long_chain_of_aliased_variables_is_analyzed_and_stays_flagged(): void
    {
        $lines = ['    $v0 = collect([]);'];
        for ($i = 1; $i <= 150; $i++) {
            $lines[] = "    \$v{$i} = \$v".($i - 1).';';
        }
        $lines[] = '    Gadget::create($v150->all());';

        $result = $this->analyzeFixtureController("public function seed()\n{\n".implode("\n", $lines)."\n}");

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame('Static call to create() with unfiltered request data may result in mass assignment vulnerability', $result->getIssues()[0]->message);
    }

    /**
     * The fixture declares App\ as its only PSR-4 root unless $files replaces composer.json, or
     * removes it with null.
     *
     * @param  array<string, string|null>  $files
     */
    private function analyzeFixtureController(string $method, string $uses = '', array $files = []): ResultInterface
    {
        $code = "<?php\n\nnamespace App\\Http\\Controllers;\n\nuse App\\Models\\Gadget;\nuse Illuminate\\Http\\Request;\n{$uses}\n\nclass FixtureController\n{\n{$method}\n}\n";

        $tempDir = $this->createTempDirectory(array_filter([
            'app/Models/Gadget.php' => '<?php namespace App\\Models; use Illuminate\\Database\\Eloquent\\Model; class Gadget extends Model { protected $fillable = ["label"]; public function parts() { return $this->belongsToMany(Part::class); } }',
            'app/Http/Controllers/FixtureController.php' => $code,
            ...self::FIXTURE_COMPOSER,
            ...self::vendorFixture(self::VENDOR_CLASSES),
            ...$files,
        ], static fn (?string $contents): bool => $contents !== null));

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        return $analyzer->analyze();
    }
}
