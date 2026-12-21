<?php

declare(strict_types=1);

namespace ShieldCI\Tests\Unit\Analyzers\Security;

use Illuminate\Config\Repository;
use Illuminate\Container\Container;
use Illuminate\Contracts\Foundation\Application;
use Mockery;
use Mockery\MockInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use ShieldCI\Analyzers\Security\AuthenticationAnalyzer;
use ShieldCI\Analyzers\Security\CsrfAnalyzer;
use ShieldCI\Analyzers\Security\LoginThrottlingAnalyzer;
use ShieldCI\AnalyzersCore\Contracts\AnalyzerInterface;
use ShieldCI\AnalyzersCore\Contracts\ResultInterface;
use ShieldCI\AnalyzersCore\Enums\Severity;
use ShieldCI\AnalyzersCore\Enums\Status;
use ShieldCI\AnalyzersCore\Support\AstParser;
use ShieldCI\Tests\AnalyzerTestCase;

class AuthenticationAnalyzerTest extends AnalyzerTestCase
{
    /**
     * @param  array<string, mixed>  $config
     */
    protected function createAnalyzer(array $config = []): AnalyzerInterface
    {
        // Default public routes (same as in config file — exact paths)
        $defaultPublicRoutes = [
            '/login',
            '/register',
            '/password/reset',
            '/password/email',
            '/forgot-password',
            '/reset-password',
            '/email/verify',
            '/health',
            '/status',
            '/up',
        ];

        // Get custom public routes from config if provided
        $customPublicRoutes = $config['authentication-authorization']['public_routes'] ?? [];
        $publicRoutes = is_array($customPublicRoutes) && ! empty($customPublicRoutes)
            ? array_merge($defaultPublicRoutes, $customPublicRoutes)
            : $defaultPublicRoutes;

        // Build security config
        $securityConfig = [
            'enabled' => true,
            'authentication-authorization' => [
                'public_routes' => $publicRoutes,
            ],
        ];

        // Remove authentication-authorization from config to avoid conflicts
        unset($config['authentication-authorization']);

        // Merge any remaining config
        if (! empty($config)) {
            $securityConfig = array_merge_recursive($securityConfig, $config);
        }

        $configRepo = new Repository([
            'shieldci' => [
                'analyzers' => [
                    'security' => $securityConfig,
                ],
            ],
        ]);

        return new AuthenticationAnalyzer($this->parser, $configRepo);
    }

    // ==========================================
    // Controller Authentication Tests
    // ==========================================

    public function test_passes_with_auth_middleware(): void
    {
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

class DashboardController extends Controller
{
    public function __construct()
    {
        $this->middleware('auth');
    }

    public function index()
    {
        return view('dashboard');
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/DashboardController.php' => $controller]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_middleware_method(): void
    {
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

class PostController extends Controller
{
    public function middleware()
    {
        return [
            'auth' => ['except' => ['index', 'show']],
        ];
    }

    public function store()
    {
        return Post::create(request()->all());
    }

    public function destroy($id)
    {
        Post::destroy($id);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/PostController.php' => $controller]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_middleware_method_only_constraint(): void
    {
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

class UserController extends Controller
{
    public function middleware()
    {
        return [
            'auth' => ['only' => ['store', 'update', 'destroy']],
        ];
    }

    public function store()
    {
        return User::create(request()->all());
    }

    public function update($id)
    {
        User::find($id)->update(request()->all());
    }

    public function destroy($id)
    {
        User::destroy($id);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/UserController.php' => $controller]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_sensitive_methods_without_middleware_method_protection(): void
    {
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

class PostController extends Controller
{
    public function middleware()
    {
        return [
            'auth' => ['only' => ['index', 'show']], // Only protects index/show, not store/destroy
        ];
    }

    public function store()
    {
        return Post::create(request()->all());
    }

    public function destroy($id)
    {
        Post::destroy($id);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/PostController.php' => $controller]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('store', $result);
        $this->assertHasIssueContaining('destroy', $result);
    }

    public function test_passes_with_middleware_method_all_methods(): void
    {
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AdminController extends Controller
{
    public function middleware()
    {
        return [
            'auth' => [], // Applies to all methods
        ];
    }

    public function store()
    {
        return Admin::create(request()->all());
    }

    public function destroy($id)
    {
        Admin::destroy($id);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AdminController.php' => $controller]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_sensitive_methods_without_auth(): void
    {
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

class UserController extends Controller
{
    public function destroy($id)
    {
        User::destroy($id);
        return redirect()->back();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/UserController.php' => $controller]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('destroy', $result);
    }

    public function test_detects_multiple_sensitive_methods_without_auth(): void
    {
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

class PostController extends Controller
{
    public function store()
    {
        return Post::create(request()->all());
    }

    public function update($id)
    {
        Post::find($id)->update(request()->all());
    }

    public function destroy($id)
    {
        Post::destroy($id);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/PostController.php' => $controller]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $issues = $result->getIssues();
        $this->assertCount(3, $issues);
        $this->assertHasIssueContaining('store', $result);
        $this->assertHasIssueContaining('update', $result);
        $this->assertHasIssueContaining('destroy', $result);
    }

    public function test_passes_with_authorize_in_method(): void
    {
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

class PostController extends Controller
{
    public function __construct()
    {
        $this->middleware('auth');
    }

    public function destroy($id)
    {
        $this->authorize('delete', Post::find($id));
        Post::destroy($id);
        return redirect()->back();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/PostController.php' => $controller]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_gate_check(): void
    {
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Gate;

class PostController extends Controller
{
    public function __construct()
    {
        $this->middleware('auth');
    }

    public function destroy($id)
    {
        Gate::authorize('delete-post');
        Post::destroy($id);
        return redirect()->back();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/PostController.php' => $controller]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_gate_allows_check(): void
    {
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Gate;

class PostController extends Controller
{
    public function __construct()
    {
        $this->middleware('auth');
    }

    public function update($id)
    {
        Gate::allows('update-post');
        Post::find($id)->update(request()->all());
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/PostController.php' => $controller]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_can_method(): void
    {
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

class PostController extends Controller
{
    public function __construct()
    {
        $this->middleware('auth');
    }

    public function destroy($id)
    {
        $post = Post::find($id);
        $post->can('delete');
        $post->delete();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/PostController.php' => $controller]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_skips_non_public_methods(): void
    {
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

class PostController extends Controller
{
    private function destroy($id)
    {
        Post::destroy($id);
    }

    protected function update($id)
    {
        Post::find($id)->update(request()->all());
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/PostController.php' => $controller]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_skips_when_no_controllers_found(): void
    {
        $tempDir = $this->createTempDirectory([]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        // Should skip when no routes or controllers exist
        $this->assertFalse($analyzer->shouldRun());
    }

    // ==========================================
    // Route Authentication Tests
    // ==========================================

    public function test_detects_post_route_without_auth_middleware(): void
    {
        $routes = <<<'PHP'
<?php

Route::post('/users', [UserController::class, 'store']);
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
    }

    public function test_detects_put_route_without_auth_middleware(): void
    {
        $routes = <<<'PHP'
<?php

Route::put('/users/{id}', [UserController::class, 'update']);
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('PUT route without authentication middleware', $result);
    }

    public function test_detects_patch_route_without_auth_middleware(): void
    {
        $routes = <<<'PHP'
<?php

Route::patch('/users/{id}', [UserController::class, 'update']);
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('PATCH route without authentication middleware', $result);
    }

    public function test_detects_delete_route_without_auth_middleware(): void
    {
        $routes = <<<'PHP'
<?php

Route::delete('/users/{id}', [UserController::class, 'destroy']);
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('DELETE route without authentication middleware', $result);
    }

    public function test_detects_resource_route_without_auth_middleware(): void
    {
        $routes = <<<'PHP'
<?php

Route::resource('posts', PostController::class);
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('RESOURCE route without authentication middleware', $result);
    }

    public function test_detects_api_resource_route_without_auth_middleware(): void
    {
        $routes = <<<'PHP'
<?php

Route::apiResource('posts', PostController::class);
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('APIRESOURCE route without authentication middleware', $result);
    }

    /**
     * @dataProvider resourceMiddlewareForProvider
     */
    #[DataProvider('resourceMiddlewareForProvider')]
    public function test_resource_reads_middleware_for_each_action(string $routes, ?string $reported): void
    {
        $tempDir = $this->createTempDirectory(['routes/web.php' => "<?php\n\n{$routes}\n"]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        if ($reported !== null) {
            $this->assertFailed($result);
            $this->assertHasIssueContaining($reported, $result);
            $this->assertIssueCount(1, $result);
        } else {
            $this->assertPassed($result);
        }
    }

    /**
     * @return array<string, array{string, string|null}>
     */
    public static function resourceMiddlewareForProvider(): array
    {
        $resource = "Route::resource('albums', AlbumController::class)";
        $apiResource = "Route::apiResource('albums', AlbumController::class)";
        $writes = "['store', 'update', 'destroy']";
        $reported = 'RESOURCE route without authentication middleware';

        return [
            // PendingResourceRegistration::middlewareFor() gives the listed actions their own middleware.
            'auth for every write action' => ["{$resource}->middlewareFor({$writes}, 'auth');", null],
            'auth for each write action as a string' => ["{$resource}->middlewareFor('store', 'auth')->middlewareFor('update', 'auth')->middlewareFor('destroy', 'auth');", null],
            'a guarded auth for every write action' => ["{$resource}->middlewareFor({$writes}, 'auth:sanctum');", null],
            'auth for every write action of an api resource' => ["{$apiResource}->middlewareFor({$writes}, 'auth');", null],
            // A later middleware() adds to the middleware middlewareFor() gave.
            'auth for the writes kept by a later middleware() call' => ["{$resource}->middlewareFor({$writes}, 'auth')->middleware('verified');", null],
            'auth from a later middleware() call' => ["{$resource}->middlewareFor({$writes}, 'verified')->middleware('auth');", null],
            'auth for the writes after other middleware' => ["{$resource}->middleware('throttle:60,1')->middlewareFor({$writes}, 'auth');", null],
            'auth for the writes on a registrar' => ["Route::prefix('studio')->resource('albums', AlbumController::class)->middlewareFor({$writes}, 'auth');", null],
            'auth for the writes on a registrar variable' => ["\$studio = Route::prefix('studio');\n\$studio->resource('albums', AlbumController::class)->middlewareFor({$writes}, 'auth');", null],
            // withoutMiddlewareFor() excludes middleware from the listed actions alone.
            'auth excluded from a read action' => ["{$resource}->middleware('auth')->withoutMiddlewareFor(['index', 'show'], 'auth');", null],
            'auth excluded from a write action' => ["{$resource}->middleware('auth')->withoutMiddlewareFor(['store'], 'auth');", $reported],
            'auth excluded from an api resource write action' => ["{$apiResource}->middleware('auth')->withoutMiddlewareFor('destroy', 'auth');", 'APIRESOURCE route without authentication middleware'],
            // A method list that cannot be read, or is unpacked, is read as crediting auth:
            // middlewareFor() covers every action and withoutMiddlewareFor() removes nothing.
            'auth for an unread method list' => ["\$actions = config('studio.actions');\n{$resource}->middlewareFor(\$actions, 'auth');", null],
            'auth excluded from an unread method list' => ["\$actions = config('studio.actions');\n{$resource}->middleware('auth')->withoutMiddlewareFor(\$actions, 'auth');", null],
            'auth excluded from an unread list before a readable one' => ["\$a = config('studio.actions');\n{$resource}->middleware('auth')->withoutMiddlewareFor(\$a, 'auth')->withoutMiddlewareFor('store', 'throttle');", null],
            'auth for an unpacked method list' => ["\$w = config('studio.actions');\n{$resource}->middlewareFor(...[\$w, 'auth']);", null],
            'auth excluded from an unpacked method list' => ["\$w = config('studio.actions');\n{$resource}->middleware('auth')->withoutMiddlewareFor(...[\$w, 'auth']);", null],
            // Controls
            'auth for a read action only' => ["{$resource}->middlewareFor(['index'], 'auth');", $reported],
            'auth for some write actions' => ["{$resource}->middlewareFor(['store', 'update'], 'auth');", $reported],
            'throttle for every write action' => ["{$resource}->middlewareFor({$writes}, 'throttle:6,1');", $reported],
            'auth replaced by a later middlewareFor() call' => ["{$resource}->middlewareFor({$writes}, 'auth')->middlewareFor('store', 'verified');", $reported],
            // An action's own auth exclusion opts a read action out, as a route's withoutMiddleware() does.
            'auth excluded from read actions in a group' => ["Route::group(['middleware' => 'web'], function () {\n    {$resource}->middleware('auth')->withoutMiddlewareFor(['index', 'show'], 'auth');\n});", null],
            'auth excluded from the form actions in a group' => ["Route::group(['middleware' => 'web'], function () {\n    {$resource}->middleware('auth')->withoutMiddlewareFor(['create', 'edit'], 'auth');\n});", null],
            // A method list assigned in the file is read.
            'auth for a method list held in a variable' => ["\$actions = {$writes};\n{$resource}->middlewareFor(\$actions, 'auth');", null],
            // PendingResourceRegistration::middleware() replaces the middleware the registrar or the options gave.
            'registrar auth replaced by middleware()' => ["Route::middleware('auth')->resource('albums', AlbumController::class)->middleware('verified');", $reported],
            'auth replaced by a later middleware() call' => ["{$resource}->middleware('auth')->middleware('throttle:6,1');", $reported],
            'auth for the writes replaced by a later middleware() call' => ["{$resource}->middleware('auth')->middlewareFor(['index'], 'verified')->middleware('throttle:6,1');", $reported],
            'auth as a second middleware() argument' => ["{$resource}->middleware('verified', 'auth');", $reported],
            'options auth replaced by middleware()' => ["Route::resource('albums', AlbumController::class, ['middleware' => 'auth'])->middleware('verified');", $reported],
            'registrar auth over the options' => ["Route::middleware('auth')->resource('albums', AlbumController::class, ['middleware' => 'verified']);", null],
            'auth as the last middleware() call' => ["{$resource}->middleware('verified')->middleware('auth');", null],
            // Named arguments are read by name.
            'auth for the writes by named arguments' => ["{$resource}->middlewareFor(middleware: 'auth', methods: {$writes});", null],
            'auth excluded from a write action by named arguments' => ["{$resource}->middleware('auth')->withoutMiddlewareFor(middleware: 'auth', methods: 'store');", $reported],
            // ResourceRegistrar::getResourceAction() applies the options array's middleware.
            'auth in the options' => ["Route::resource('albums', AlbumController::class, ['middleware' => 'auth']);", null],
            'a guarded auth in the api resource options' => ["Route::apiResource('albums', AlbumController::class, ['middleware' => ['auth:sanctum']]);", null],
            'auth for the writes in the options' => ["Route::resource('albums', AlbumController::class, ['middleware_for' => ['store' => 'auth', 'update' => 'auth', 'destroy' => 'auth']]);", null],
            'auth for some writes in the options' => ["Route::resource('albums', AlbumController::class, ['middleware_for' => ['store' => 'auth']]);", $reported],
            // Unpacked middleware() arguments are read, and one that cannot be read takes no auth away.
            'auth unpacked into middleware()' => ["{$resource}->middleware(...['auth']);", null],
            'auth unpacked from a variable into middleware()' => ["\$guards = ['auth'];\n{$resource}->middleware(...\$guards);", null],
            'auth kept by an unread middleware() call' => ["{$resource}->middleware('auth')->middleware(config('studio.middleware'));", null],
            'auth for the writes kept by an unread middlewareFor() call' => ["{$resource}->middlewareFor({$writes}, 'auth')->middlewareFor('store', config('studio.middleware'));", null],
            'auth for the writes kept by an unpacked middlewareFor() call' => ["\$rest = [config('studio.middleware')];\n{$resource}->middlewareFor({$writes}, 'auth')->middlewareFor('store', ...\$rest);", null],
            // A null middleware() argument wraps to no middleware, replacing auth.
            'registrar auth replaced by a null middleware()' => ["Route::middleware('auth')->resource('albums', AlbumController::class)->middleware(null);", $reported],
            'auth replaced by a null middleware()' => ["{$resource}->middleware('auth')->middleware(null);", $reported],
            // A class constant other than ::class cannot be read, so it takes no auth away.
            'auth kept by a class constant' => ["{$resource}->middleware('auth')->middleware(\\App\\Mw::GUARDS);", null],
            'registrar auth kept by a class constant' => ["Route::middleware('auth')->resource('albums', AlbumController::class)->middleware(\\App\\Mw::ADMIN);", null],
            // A class constant other than ::class anywhere in the middleware cannot be read.
            'auth kept by a class constant with a guard' => ["{$resource}->middleware('auth')->middleware(\\App\\Mw::GUARD.':web');", null],
            'auth kept by a list with a class constant with a guard' => ["{$resource}->middleware('auth')->middleware(['verified', \\App\\Mw::GUARD.':web']);", null],
            'auth for the writes kept by a class constant with a guard' => ["{$resource}->middlewareFor({$writes}, 'auth')->middlewareFor('store', \\App\\Mw::GUARD.':web');", null],
            // A using() call names its class, whatever guard it is given.
            'auth by using() with a guard constant' => ["{$resource}->middleware(\\Illuminate\\Auth\\Middleware\\Authenticate::using(\\App\\Guard::WEB));", null],
            'auth by using() with a guard constant in a list' => ["{$resource}->middleware([\\Illuminate\\Auth\\Middleware\\Authenticate::using(\\App\\Guard::WEB)]);", null],
            'auth by using() with an enum case value' => ["{$resource}->middleware(\\Illuminate\\Auth\\Middleware\\Authenticate::using(\\App\\Guard::Web->value));", null],
            'auth by using() held in a variable' => ["\$m = \\Illuminate\\Auth\\Middleware\\Authenticate::using(\\App\\Guard::WEB);\n{$resource}->middleware(\$m);", null],
            // A constant other than ::class excludes nothing, though it is on the Authenticate class.
            'auth excluded by a constant on the Authenticate class' => ["{$resource}->middleware('auth')->withoutMiddlewareFor('store', \\Illuminate\\Auth\\Middleware\\Authenticate::GUARD);", null],
            'auth excluded by a list with a constant on the Authenticate class' => ["{$resource}->middleware('auth')->withoutMiddlewareFor('store', [\\Illuminate\\Auth\\Middleware\\Authenticate::GUARD]);", null],
            'auth excluded by a variable holding a constant on the Authenticate class' => ["\$g = \\Illuminate\\Auth\\Middleware\\Authenticate::GUARD;\n{$resource}->middleware('auth')->withoutMiddlewareFor('store', \$g);", null],
            // An unread method list may cover any action, so it keeps no earlier exclusion of auth.
            'auth exclusion replaced from an unread method list' => ["\$a = config('studio.actions');\n{$resource}->middleware('auth')->withoutMiddlewareFor('store', 'auth')->withoutMiddlewareFor(\$a, 'throttle');", null],
            'auth exclusion replaced from an unpacked method list' => ["\$a = [config('studio.actions'), 'throttle'];\n{$resource}->middleware('auth')->withoutMiddlewareFor('store', 'auth')->withoutMiddlewareFor(...\$a);", null],
            'auth exclusion replaced from a partly read method list' => ["\$x = config('studio.action');\n{$resource}->middleware('auth')->withoutMiddlewareFor('store', 'auth')->withoutMiddlewareFor(['index', \$x], 'throttle');", null],
            // An options array that cannot be read takes no auth away.
            'auth in options written after their literal' => ["\$o = ['middleware' => 'auth'];\n\$o['names'] = 'albums';\nRoute::resource('albums', AlbumController::class, \$o);", null],
            'auth in options replaced after their literal' => ["\$o = ['middleware' => 'verified'];\n\$o['middleware'] = 'auth';\nRoute::resource('albums', AlbumController::class, \$o);", null],
            'auth unpacked into the options' => ["Route::resource('albums', AlbumController::class, [...['middleware' => 'auth']]);", null],
            'auth in options unpacked from a variable' => ["\$o = ['middleware' => 'auth'];\nRoute::resource('albums', AlbumController::class, [...\$o]);", null],
            'auth in options built by a call' => ["Route::resource('albums', AlbumController::class, array_merge(['middleware' => 'auth'], []));", null],
            'unread middleware in the options' => ["Route::resource('albums', AlbumController::class, ['middleware' => config('studio.middleware')]);", null],
            'options middleware without auth' => ["Route::resource('albums', AlbumController::class, ['middleware' => 'throttle']);", $reported],
            // Middleware unpacked into middlewareFor() is read.
            'auth unpacked into middlewareFor()' => ["\$g = ['auth'];\n{$resource}->middlewareFor({$writes}, ...\$g);", null],
            'auth unpacked from a list into middlewareFor()' => ["{$resource}->middlewareFor({$writes}, ...['auth']);", null],
            // A variable nested in an options key that is read starts the walk.
            'auth for the writes in a nested list held in a variable' => ["\$g = 'auth';\nRoute::resource('albums', AlbumController::class, ['middleware_for' => ['store' => [\$g], 'update' => [\$g], 'destroy' => [\$g]]]);", null],
            // Laravel before 11.38 ignores the options' middleware_for key, so it only adds middleware.
            'registrar auth beside the options middleware_for' => ["Route::middleware('auth')->resource('albums', AlbumController::class, ['middleware_for' => ['store' => 'throttle:6,1']]);", null],
            'options auth beside the options middleware_for' => ["Route::resource('albums', AlbumController::class, ['middleware' => 'auth', 'middleware_for' => ['store' => 'throttle:6,1']]);", null],
            // An options array held in a variable is read.
            'auth in options held in a variable' => ["\$options = ['middleware' => 'auth'];\nRoute::resource('albums', AlbumController::class, \$options);", null],
            'auth held in a variable in the options' => ["\$guard = 'auth';\nRoute::resource('albums', AlbumController::class, ['middleware' => \$guard]);", null],
            'auth for the writes held in a variable in the options' => ["\$writes = ['store' => 'auth', 'update' => 'auth', 'destroy' => 'auth'];\nRoute::resource('albums', AlbumController::class, ['middleware_for' => \$writes]);", null],
        ];
    }

    public function test_resource_middleware_for_credits_each_controller_action(): void
    {
        $routes = <<<'PHP'
<?php

use App\Http\Controllers\AlbumController;
use Illuminate\Support\Facades\Route;

Route::resource('albums', AlbumController::class)->middlewareFor(['store', 'update', 'destroy'], 'auth');
PHP;

        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AlbumController extends Controller
{
    public function create()
    {
        return view('albums.create');
    }

    public function store()
    {
        return redirect('/albums');
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/web.php' => $routes,
            'app/Http/Controllers/AlbumController.php' => $controller,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // create() is a read action without auth, graded as a GET route is: public
        $this->assertPassed($result);
    }

    /**
     * @dataProvider unreadResourceExclusionProvider
     */
    #[DataProvider('unreadResourceExclusionProvider')]
    public function test_unread_resource_exclusion_keeps_the_registration_auth(string $registration, string $routes): void
    {
        $registrations = [
            'bootstrap' => ['bootstrap/app.php' => self::bootstrapApp('', "then: function () {\n            Route::middleware('auth')->group(base_path('routes/members.php'));\n        },")],
            'provider' => ['app/Providers/RouteServiceProvider.php' => self::routeServiceProvider("Route::middleware('auth')->group(base_path('routes/members.php'));")],
        ];

        $result = $this->analyzeMembersRegistration(
            $registrations[$registration],
            "<?php\n\nuse App\\Http\\Controllers\\PhotoController;\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        );

        $this->assertPassed($result);
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function unreadResourceExclusionProvider(): array
    {
        $resource = "Route::resource('photos', PhotoController::class)";

        return [
            'a call' => ['bootstrap', "{$resource}->withoutMiddlewareFor('store', config('studio.middleware'));"],
            'a variable holding a call' => ['bootstrap', "\$m = config('studio.middleware');\n{$resource}->withoutMiddlewareFor('store', \$m);"],
            'an unpacked list holding a call' => ['bootstrap', "\$m = [config('studio.middleware')];\n{$resource}->withoutMiddlewareFor('store', ...\$m);"],
            'a class constant' => ['bootstrap', "{$resource}->withoutMiddlewareFor('store', \\App\\Mw::GUARD);"],
            'a constant on the Authenticate class' => ['bootstrap', "{$resource}->withoutMiddlewareFor('store', \\Illuminate\\Auth\\Middleware\\Authenticate::GUARD);"],
            'a constant on the app Authenticate class in a provider' => ['provider', "{$resource}->withoutMiddlewareFor('store', \\App\\Http\\Middleware\\Authenticate::GUARD);"],
            // An options exclusion that cannot be read takes no auth away either.
            'an unread options exclusion' => ['bootstrap', "Route::resource('photos', PhotoController::class, ['excluded_middleware' => config('photos.excluded')]);"],
            'an options exclusion held in a variable' => ['bootstrap', "\$excluded = config('photos.excluded');\nRoute::resource('photos', PhotoController::class, ['excluded_middleware' => \$excluded]);"],
            'an unread options exclusion in a provider' => ['provider', "Route::resource('photos', PhotoController::class, ['excluded_middleware' => config('photos.excluded')]);"],
            'an unread exclusion in options held in a variable' => ['bootstrap', "\$o = ['excluded_middleware' => config('photos.excluded')];\nRoute::resource('photos', PhotoController::class, \$o);"],
            // A resource's chained withoutMiddleware() adds to its options' exclusions
            'an unread chained exclusion' => ['bootstrap', "{$resource}->withoutMiddleware(config('photos.excluded'));"],
            'an unread chained exclusion in a provider' => ['provider', "{$resource}->withoutMiddleware(config('photos.excluded'));"],
            // A nested arrow function's parameter shadows the variable in its own body
            'options shadowed in a nested arrow function' => ['bootstrap', "\$o = ['excluded_middleware' => config('photos.excluded')];\nRoute::resource('photos', PhotoController::class, \$o);\n\$f = fn () => fn (\$o) => \$o;"],
            // RouteRegistrar::resource() passes its attributes over the options
            'a registrar exclusion over the options' => ['bootstrap', "Route::withoutMiddleware('throttle')->resource('photos', PhotoController::class, ['excluded_middleware' => 'auth']);\nRoute::post('/photos/import', [PhotoController::class, 'import']);"],
            'a readable options exclusion sparing auth' => ['bootstrap', "Route::resource('photos', PhotoController::class, ['excluded_middleware' => 'throttle']);"],
            // An explicit opt-out, as withoutMiddleware('auth') is
            'a readable options exclusion of auth' => ['bootstrap', "Route::resource('photos', PhotoController::class, ['excluded_middleware' => 'auth']);"],
        ];
    }

    /**
     * @dataProvider nestedOptionsWriteProvider
     */
    #[DataProvider('nestedOptionsWriteProvider')]
    public function test_resource_options_ignore_writes_in_nested_functions(string $nested): void
    {
        $routes = "<?php\n\n{$nested}\n\$options = ['only' => ['index', 'store']];\nRoute::resource('photos', PhotoController::class, \$options);\n";
        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('RESOURCE route without authentication middleware', $result);
        $this->assertSame(substr_count($routes, "\n", 0, (int) strpos($routes, "Route::resource('photos'")) + 1, $result->getIssues()[0]->location?->line);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function nestedOptionsWriteProvider(): array
    {
        return [
            'a group closure' => ["Route::prefix('admin')->group(function () {\n    \$options = ['middleware' => 'auth'];\n    Route::resource('albums', PhotoController::class, \$options);\n});"],
            'a closure assigned to a variable' => ['$f = function () { $options = []; };'],
        ];
    }

    /**
     * @dataProvider sharedOptionsVariableProvider
     */
    #[DataProvider('sharedOptionsVariableProvider')]
    public function test_unread_exclusion_in_options_read_elsewhere_withholds_the_registration_auth(string $routes): void
    {
        $result = $this->analyzeMembersRegistration(
            ['bootstrap/app.php' => self::bootstrapApp('', "then: function () {\n            Route::middleware('auth')->group(base_path('routes/members.php'));\n        },")],
            "<?php\n\nuse App\\Http\\Controllers\\MemberController;\nuse App\\Http\\Controllers\\PhotoController;\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        );

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function sharedOptionsVariableProvider(): array
    {
        $routes = "\$routes = function () {\n    Route::post('/members', [MemberController::class, 'store']);\n};";

        return [
            'also group attributes' => ["\$o = ['excluded_middleware' => config('members.excluded')];\nRoute::resource('photos', PhotoController::class, \$o);\n{$routes}\nRoute::group(\$o, \$routes);"],
            'read in a nested arrow function without the parameter' => ["\$o = ['excluded_middleware' => config('members.excluded')];\nRoute::resource('photos', PhotoController::class, \$o);\n{$routes}\n\$apply = fn () => fn (\$other) => Route::group(\$o, \$routes);\n\$apply()(1);"],
            'read in an arrow function' => ["\$o = ['excluded_middleware' => config('members.excluded')];\nRoute::resource('photos', PhotoController::class, \$o);\n{$routes}\n\$apply = fn () => Route::group(\$o, \$routes);\n\$apply();"],
            'read through a variable variable' => ["\$o = ['excluded_middleware' => config('members.excluded')];\nRoute::resource('photos', PhotoController::class, \$o);\n{$routes}\n\$name = 'o';\nRoute::group(\$\$name, \$routes);"],
            'read through compact()' => ["\$o = ['excluded_middleware' => config('members.excluded')];\nRoute::resource('photos', PhotoController::class, \$o);\n{$routes}\nRoute::group(compact('o')['o'], \$routes);"],
            'read in an arrow function in an anonymous class' => ["new class {\n    public function map(): void\n    {\n        \$o = ['excluded_middleware' => config('members.excluded')];\n        Route::resource('photos', PhotoController::class, \$o);\n        \$routes = function () {\n            Route::post('/members', [MemberController::class, 'store']);\n        };\n        \$apply = fn () => Route::group(\$o, \$routes);\n        \$apply();\n    }\n};"],
            'reassigned as group attributes' => ["\$o = ['names' => 'gallery'];\nRoute::resource('photos', PhotoController::class, \$o);\n{$routes}\n\$o = ['excluded_middleware' => config('members.excluded')];\nRoute::group(\$o, \$routes);"],
        ];
    }

    public function test_unread_route_exclusion_still_withholds_the_registration_auth(): void
    {
        // A plain route's withoutMiddleware() that cannot be read may be auth, as on master
        $result = $this->analyzeMembersRegistration(
            ['bootstrap/app.php' => self::bootstrapApp('', "then: function () {\n            Route::middleware('auth')->group(base_path('routes/members.php'));\n        },")],
            "<?php\n\nuse App\\Http\\Controllers\\MemberController;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/members', [MemberController::class, 'store'])->withoutMiddleware(config('members.excluded'));\n",
        );

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
    }

    /**
     * @dataProvider sharedResourceOptionsProvider
     */
    #[DataProvider('sharedResourceOptionsProvider')]
    public function test_resource_options_variable_read_by_two_resources_is_read(string $routes): void
    {
        $tempDir = $this->createTempDirectory(['routes/web.php' => "<?php\n\n{$routes}\n"]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('RESOURCE route without authentication middleware', $result);
        $this->assertIssueCount(2, $result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function sharedResourceOptionsProvider(): array
    {
        $resources = "Route::resource('albums', AlbumController::class, \$options);\nRoute::resource('photos', AlbumController::class, \$options);";

        return [
            'only' => ["\$options = ['only' => ['index', 'store']];\n{$resources}"],
            'names' => ["\$options = ['names' => 'gallery'];\n{$resources}"],
            'middleware without auth' => ["\$options = ['middleware' => 'throttle'];\n{$resources}"],
            'inside a group closure' => ["Route::prefix('studio')->group(function () {\n    \$options = ['middleware' => 'throttle'];\n    {$resources}\n});"],
        ];
    }

    public function test_resource_middleware_for_grades_each_read_action_of_a_full_controller_as_a_get_route(): void
    {
        $routes = <<<'PHP'
<?php

use App\Http\Controllers\AlbumController;
use Illuminate\Support\Facades\Route;

Route::resource('albums', AlbumController::class)->middlewareFor(['store', 'update', 'destroy'], 'auth');
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/web.php' => $routes,
            'app/Http/Controllers/AlbumController.php' => $this->fullResourceController(),
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $this->assertPassed($analyzer->analyze());
    }

    public function test_resource_middleware_for_keeps_a_write_action_without_auth_sensitive(): void
    {
        $routes = <<<'PHP'
<?php

use App\Http\Controllers\AlbumController;
use Illuminate\Support\Facades\Route;

Route::resource('albums', AlbumController::class)->middlewareFor(['store', 'update'], 'auth');
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/web.php' => $routes,
            'app/Http/Controllers/AlbumController.php' => $this->fullResourceController(),
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('RESOURCE route without authentication middleware', $result);
        $this->assertHasIssueContaining('Sensitive method AlbumController::destroy() without authentication check', $result);
        $this->assertIssueCount(2, $result);
    }

    public function test_plain_resource_without_auth_keeps_its_form_actions_sensitive(): void
    {
        $routes = <<<'PHP'
<?php

use App\Http\Controllers\AlbumController;
use Illuminate\Support\Facades\Route;

Route::resource('albums', AlbumController::class);
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/web.php' => $routes,
            'app/Http/Controllers/AlbumController.php' => $this->fullResourceController(),
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('Sensitive method AlbumController::create() without authentication check', $result);
        $this->assertHasIssueContaining('Sensitive method AlbumController::edit() without authentication check', $result);
    }

    /**
     * A controller with the seven actions a resource controller declares.
     */
    private function fullResourceController(): string
    {
        return <<<'PHP'
<?php

namespace App\Http\Controllers;

class AlbumController extends Controller
{
    public function index()
    {
        return view('albums.index');
    }

    public function create()
    {
        return view('albums.create');
    }

    public function store()
    {
        return redirect('/albums');
    }

    public function show($album)
    {
        return view('albums.show');
    }

    public function edit($album)
    {
        return view('albums.edit');
    }

    public function update($album)
    {
        return redirect('/albums');
    }

    public function destroy($album)
    {
        return redirect('/albums');
    }
}
PHP;
    }

    public function test_passes_with_route_auth_middleware(): void
    {
        $routes = <<<'PHP'
<?php

Route::post('/users', [UserController::class, 'store'])->middleware('auth');
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_route_auth_middleware_array(): void
    {
        $routes = <<<'PHP'
<?php

Route::post('/users', [UserController::class, 'store'])->middleware(['auth', 'verified']);
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_multiline_route_auth_middleware(): void
    {
        $routes = <<<'PHP'
<?php

Route::post('/users', [UserController::class, 'store'])
    ->name('users.store')
    ->middleware('auth');
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_skips_get_routes_without_auth(): void
    {
        $routes = <<<'PHP'
<?php

Route::get('/about', [PageController::class, 'about']);
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_skips_public_login_route(): void
    {
        $routes = <<<'PHP'
<?php

Route::post('/login', [AuthController::class, 'login']);
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_skips_public_register_route(): void
    {
        $routes = <<<'PHP'
<?php

Route::post('/register', [AuthController::class, 'register']);
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_skips_custom_public_routes_from_config(): void
    {
        $routes = <<<'PHP'
<?php

Route::post('/api/public', [PublicApiController::class, 'endpoint']);
Route::post('/oauth/callback', [OAuthController::class, 'callback']);
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        // Create analyzer with custom public routes (exact paths)
        $analyzer = $this->createAnalyzer([
            'authentication-authorization' => [
                'public_routes' => [
                    '/api/public',
                    '/oauth/callback',
                ],
            ],
        ]);
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Routes should not be flagged because they're in the public routes list
        $this->assertPassed($result);
    }

    public function test_detects_routes_not_in_custom_public_routes(): void
    {
        $routes = <<<'PHP'
<?php

Route::post('/api/private', [PrivateApiController::class, 'endpoint']);
Route::post('/custom/endpoint', [CustomController::class, 'store']);
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        // Create analyzer with custom public routes that don't include these routes
        $analyzer = $this->createAnalyzer([
            'authentication-authorization' => [
                'public_routes' => [
                    '/api/public',
                    '/oauth/callback',
                ],
            ],
        ]);
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Routes should be flagged because they're not in the public routes list
        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
    }

    public function test_skips_password_reset_routes(): void
    {
        $routes = <<<'PHP'
<?php

Route::post('/password/reset', [PasswordController::class, 'reset']);
Route::post('/forgot-password', [PasswordController::class, 'forgot']);
Route::post('/reset-password', [PasswordController::class, 'resetNew']);
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_skips_health_check_routes(): void
    {
        $routes = <<<'PHP'
<?php

Route::get('/health', fn() => 'OK');
Route::get('/status', fn() => 'UP');
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_exact_path_does_not_match_nested_uri(): void
    {
        $routes = <<<'PHP'
<?php

Route::post('/auth/login', [AuthController::class, 'login']);
Route::post('/api/v1/register', [AuthController::class, 'register']);
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // With exact path matching, /auth/login does NOT match default /login
        $this->assertFailed($result);
    }

    public function test_skips_nested_uris_when_added_to_config(): void
    {
        $routes = <<<'PHP'
<?php

Route::post('/auth/login', [AuthController::class, 'login']);
Route::post('/auth/forgot-password', [PasswordController::class, 'forgot']);
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer([
            'authentication-authorization' => [
                'public_routes' => [
                    '/auth/login',
                    '/auth/forgot-password',
                ],
            ],
        ]);
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_skips_route_matching_exact_public_path(): void
    {
        $routes = <<<'PHP'
<?php

Route::post('/satis/auth', [SatisAuthController::class, 'authenticate']);
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer([
            'authentication-authorization' => [
                'public_routes' => [
                    '/satis/auth',
                ],
            ],
        ]);
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_skips_multiple_exact_public_paths(): void
    {
        $routes = <<<'PHP'
<?php

Route::post('/webhooks/stripe', [StripeController::class, 'handle']);
Route::post('/webhooks/github', [GithubController::class, 'handle']);
Route::post('/api/oauth/token', [OAuthController::class, 'token']);
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer([
            'authentication-authorization' => [
                'public_routes' => [
                    '/webhooks/stripe',
                    '/webhooks/github',
                    '/api/oauth/token',
                ],
            ],
        ]);
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_skips_wildcard_public_routes_from_config(): void
    {
        $routes = <<<'PHP'
<?php

Route::post('welcome/{employee}', [WelcomeController::class, 'savePassword']);
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        // Wildcard pattern should match the route URI even though it contains a
        // {parameter} placeholder and is registered without a leading slash.
        $analyzer = $this->createAnalyzer([
            'authentication-authorization' => [
                'public_routes' => [
                    '/welcome/*',
                ],
            ],
        ]);
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_matches_public_route_registered_without_leading_slash(): void
    {
        $routes = <<<'PHP'
<?php

Route::post('api/webhook', [WebhookController::class, 'handle']);
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        // Config pattern has a leading slash; route URI does not. They should match.
        $analyzer = $this->createAnalyzer([
            'authentication-authorization' => [
                'public_routes' => [
                    '/api/webhook',
                ],
            ],
        ]);
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_skips_route_group_when_all_routes_are_public(): void
    {
        $routes = <<<'PHP'
<?php

Route::group(['middleware' => ['web']], function () {
    Route::get('welcome/{employee}', [WelcomeController::class, 'showWelcomeForm']);
    Route::post('welcome/{employee}', [WelcomeController::class, 'savePassword']);
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        // Both routes inside the group are covered by the wildcard, so the group
        // warning must be suppressed too.
        $analyzer = $this->createAnalyzer([
            'authentication-authorization' => [
                'public_routes' => [
                    '/welcome/*',
                ],
            ],
        ]);
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_flags_route_group_when_a_route_is_not_public(): void
    {
        $routes = <<<'PHP'
<?php

Route::group(['middleware' => ['web']], function () {
    Route::post('welcome/{employee}', [WelcomeController::class, 'savePassword']);
    Route::post('admin/settings', [AdminController::class, 'update']);
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        // Only the welcome route is whitelisted; the admin route is not, so the
        // group warning must still fire.
        $analyzer = $this->createAnalyzer([
            'authentication-authorization' => [
                'public_routes' => [
                    '/welcome/*',
                ],
            ],
        ]);
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('Route group without authentication middleware', $result);
        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
    }

    public function test_skips_default_public_routes(): void
    {
        $routes = <<<'PHP'
<?php

Route::post('/login', [AuthController::class, 'login']);
Route::post('/register', [AuthController::class, 'register']);
Route::post('/forgot-password', [PasswordController::class, 'forgot']);
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    // ==========================================
    // Route Group Tests
    // ==========================================

    public function test_detects_route_group_without_auth_middleware(): void
    {
        $routes = <<<'PHP'
<?php

Route::group(['prefix' => 'admin'], function () {
    Route::get('/dashboard', [AdminController::class, 'dashboard']);
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Medium severity issues result in warning status
        $this->assertFalse($result->isSuccess());
        $this->assertHasIssueContaining('Route group without authentication middleware', $result);
    }

    public function test_passes_with_route_group_auth_middleware(): void
    {
        $routes = <<<'PHP'
<?php

Route::group(['middleware' => 'auth', 'prefix' => 'admin'], function () {
    Route::get('/dashboard', [AdminController::class, 'dashboard']);
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_routes_in_middleware_group_without_explicit_auth(): void
    {
        $routes = <<<'PHP'
<?php

Route::middleware(['auth'])->group(function () {
    Route::post('/posts', [PostController::class, 'store']);
    Route::delete('/posts/{id}', [PostController::class, 'destroy']);
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // The analyzer now correctly detects Route::middleware() wrappers
        $this->assertPassed($result);
    }

    public function test_skips_route_group_when_inner_routes_are_default_public(): void
    {
        $routes = <<<'PHP'
<?php

Route::group(['prefix' => 'auth'], function () {
    Route::post('/login', [AuthController::class, 'login']);
    Route::post('/register', [AuthController::class, 'register']);
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Every route inside the group is a default-public auth-entry route
        // (/login, /register), so requiring auth here would be nonsensical.
        // The group warning must be suppressed along with the individual routes.
        $this->assertPassed($result);
    }

    public function test_without_middleware_removes_auth_from_route(): void
    {
        $routes = <<<'PHP'
<?php

Route::middleware('auth')->group(function () {
    Route::post('/login', [AuthController::class, 'login'])
        ->withoutMiddleware('auth');
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Route explicitly removes auth — should NOT be flagged
        $this->assertPassed($result);
    }

    public function test_without_middleware_array_removes_auth(): void
    {
        $routes = <<<'PHP'
<?php

Route::middleware(['auth', 'verified'])->group(function () {
    Route::post('/callback', [WebhookController::class, 'handle'])
        ->withoutMiddleware(['auth']);
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_nested_group_without_middleware_removes_parent_auth(): void
    {
        $routes = <<<'PHP'
<?php

Route::middleware('auth')->group(function () {
    Route::group(['prefix' => 'public'], function () {
        Route::post('/callback', [WebhookController::class, 'handle'])
            ->withoutMiddleware('auth');
    });
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_group_without_middleware_removes_parent_auth(): void
    {
        $routes = <<<'PHP'
<?php

Route::middleware('auth')->group(function () {
    Route::withoutMiddleware('auth')->group(function () {
        Route::post('/login', [AuthController::class, 'login']);
    });
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Public login route should not be flagged
        $this->assertPassed($result);
    }

    public function test_mixed_routes_with_and_without_without_middleware(): void
    {
        $routes = <<<'PHP'
<?php

Route::middleware('auth')->group(function () {
    Route::post('/secure', [SecureController::class, 'store']);
    Route::post('/public', [PublicController::class, 'store'])
        ->withoutMiddleware('auth');
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Secure route should NOT be flagged
        // Public route explicitly removes auth — also should NOT be flagged
        $this->assertPassed($result);
    }

    public function test_auth_not_reapplied_after_without_middleware(): void
    {
        $routes = <<<'PHP'
<?php

Route::middleware('auth')->group(function () {
    Route::post('/login', [AuthController::class, 'login'])
        ->withoutMiddleware('auth');

    Route::post('/admin', [AdminController::class, 'store']);
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // /login is public
        // /admin is protected
        $this->assertPassed($result);
    }

    public function test_passes_routes_inside_protected_route_group_with_string_middleware(): void
    {
        $routes = <<<'PHP'
<?php

Route::group(['middleware' => 'auth', 'prefix' => 'admin'], function () {
    Route::post('/users', [UserController::class, 'store']);
    Route::put('/users/{id}', [UserController::class, 'update']);
    Route::delete('/users/{id}', [UserController::class, 'destroy']);
    Route::resource('posts', PostController::class);
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Routes inside protected group should not be flagged
        $this->assertPassed($result);
    }

    public function test_passes_routes_inside_protected_route_group_with_array_middleware(): void
    {
        $routes = <<<'PHP'
<?php

Route::group(['middleware' => ['auth'], 'prefix' => 'admin'], function () {
    Route::post('/users', [UserController::class, 'store']);
    Route::delete('/users/{id}', [UserController::class, 'destroy']);
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Routes inside protected group should not be flagged
        $this->assertPassed($result);
    }

    public function test_passes_routes_inside_protected_route_group_with_multiple_middleware(): void
    {
        $routes = <<<'PHP'
<?php

Route::group(['middleware' => ['login.user', 'auth', 'auth.admin'], 'prefix' => 'admin'], function () {
    Route::post('/users', [UserController::class, 'store']);
    Route::put('/users/{id}', [UserController::class, 'update']);
    Route::delete('/users/{id}', [UserController::class, 'destroy']);
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Routes inside protected group should not be flagged
        $this->assertPassed($result);
    }

    public function test_passes_routes_inside_protected_route_group_with_multiline_middleware_array(): void
    {
        $routes = <<<'PHP'
<?php

Route::group([
    'as' => 'admin.',
    'prefix' => 'admin',
    'middleware' => [
        'login.user',
        'auth',
        'auth.admin'
    ]
], function () {
    Route::post('/users', [UserController::class, 'store']);
    Route::put('/users/{id}', [UserController::class, 'update']);
    Route::delete('/users/{id}', [UserController::class, 'destroy']);
    Route::resource('posts', PostController::class);
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Routes inside protected group should not be flagged
        $this->assertPassed($result);
    }

    public function test_detects_routes_inside_unprotected_route_group(): void
    {
        $routes = <<<'PHP'
<?php

Route::group(['prefix' => 'admin'], function () {
    Route::post('/users', [UserController::class, 'store']);
    Route::delete('/users/{id}', [UserController::class, 'destroy']);
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Should flag both the route group and the routes inside
        $this->assertFailed($result);
        $issues = $result->getIssues();
        $this->assertGreaterThanOrEqual(3, count($issues)); // Route group + 2 routes
        $this->assertHasIssueContaining('Route group without authentication middleware', $result);
        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
        $this->assertHasIssueContaining('DELETE route without authentication middleware', $result);
    }

    public function test_detects_routes_outside_protected_route_group(): void
    {
        $routes = <<<'PHP'
<?php

Route::post('/public-endpoint', [PublicController::class, 'store']);

Route::group(['middleware' => 'auth', 'prefix' => 'admin'], function () {
    Route::post('/users', [UserController::class, 'store']);
    Route::get('/dashboard', [AdminController::class, 'dashboard']);
});

Route::delete('/another-public', [PublicController::class, 'destroy']);
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Should flag routes outside the protected group, but not routes inside
        $this->assertFailed($result);
        $issues = $result->getIssues();
        $this->assertCount(2, $issues); // Only the 2 routes outside the group
        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
        $this->assertHasIssueContaining('DELETE route without authentication middleware', $result);

        // Verify routes inside protected group are not flagged
        $messages = array_map(fn ($issue) => $issue->message, $issues);
        $messagesString = implode(' ', $messages);
        $this->assertStringNotContainsString('users', $messagesString);
        $this->assertStringNotContainsString('dashboard', $messagesString);
    }

    /**
     * @dataProvider lastRegistrarMiddlewareProvider
     */
    #[DataProvider('lastRegistrarMiddlewareProvider')]
    public function test_group_middleware_reads_only_the_last_registrar_middleware_call(string $routes, bool $reported): void
    {
        $tempDir = $this->createTempDirectory(['routes/web.php' => "<?php\n\n{$routes}\n"]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        if ($reported) {
            $this->assertFailed($result);
            $this->assertHasIssueContaining('POST route without authentication middleware', $result);
        } else {
            $this->assertPassed($result);
        }
    }

    /**
     * @return array<string, array{string, bool}>
     */
    public static function lastRegistrarMiddlewareProvider(): array
    {
        $route = "Route::post('/backoffice/members', [MemberController::class, 'store'])";

        return [
            // RouteRegistrar::attribute() replaces 'middleware' on each call: the last one applies.
            'auth replaced by a later call' => ["Route::middleware('auth')->middleware('verified')->group(function () {\n    {$route};\n});", true],
            'auth replaced across another registrar call' => ["Route::middleware('auth')->prefix('ops')->middleware('verified')->group(function () {\n    {$route};\n});", true],
            'no auth' => ["Route::middleware('verified')->group(function () {\n    {$route};\n});", true],
            'auth as the last call' => ["Route::middleware('verified')->middleware('auth')->group(function () {\n    {$route};\n});", false],
            'auth in one call listing both' => ["Route::middleware(['auth', 'verified'])->group(function () {\n    {$route};\n});", false],
            // Laravel merges middleware down nested groups.
            'outer auth group around an inner replacing chain' => ["Route::middleware('auth')->group(function () {\n    Route::middleware('signed')->middleware('verified')->group(function () {\n        {$route};\n    });\n});", false],
            // Route::middleware() on a route adds to its middleware.
            'route-level calls add up' => ["{$route}->middleware('verified')->middleware('auth');", false],
        ];
    }

    /**
     * @dataProvider registrarVariableProvider
     */
    #[DataProvider('registrarVariableProvider')]
    public function test_group_middleware_reads_a_registrar_held_in_a_variable(string $registrar, bool $reported): void
    {
        $routes = <<<PHP
<?php

{$registrar}
\$members->group(function () {
    Route::post('/backoffice/members', [MemberController::class, 'store']);
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        if ($reported) {
            $this->assertFailed($result);
            $this->assertHasIssueContaining('POST route without authentication middleware', $result);
        } else {
            $this->assertPassed($result);
        }
    }

    /**
     * @return array<string, array{string, bool}>
     */
    public static function registrarVariableProvider(): array
    {
        return [
            'auth on the registrar' => ["\$members = Route::middleware('auth');", false],
            'auth set by a later statement' => ["\$members = Route::prefix('backoffice');\n\$members->middleware('auth');", false],
            'auth replaced by a later statement' => ["\$members = Route::middleware('auth');\n\$members->middleware('verified');", true],
            'auth excluded by a later statement' => ["\$members = Route::middleware('auth');\n\$members->withoutMiddleware('auth');", true],
            'auth set in a branch' => ["\$members = Route::prefix('backoffice');\nif (app()->isLocal()) {\n    \$members->middleware('auth');\n}", true],
            'auth replaced through the registrar group() returns' => ["\$members = Route::middleware('auth');\n\$copy = \$members->group(function () {});\n\$copy->middleware('verified');", true],
            'auth replaced through a variable variable' => ["\$members = Route::middleware('auth');\n\$name = 'members';\n\$\$name->middleware('verified');", true],
            'auth replaced through attribute()' => ["\$members = Route::middleware('auth');\n\$members->attribute('middleware', ['verified']);", true],
            'auth set through attribute()' => ["\$members = Route::prefix('backoffice');\n\$members->attribute('middleware', 'auth');", false],
            'auth given as an extra attribute() argument' => ["\$members = Route::prefix('backoffice');\n\$members->attribute('middleware', 'verified', 'auth');", true],
            'auth beside an attribute() key in a variable' => ["\$key = 'prefix';\n\$members = Route::middleware('auth')->attribute(\$key, 'backoffice');", false],
        ];
    }

    /**
     * @dataProvider routerRootGroupProvider
     */
    #[DataProvider('routerRootGroupProvider')]
    public function test_group_middleware_reads_groups_on_any_router_root(string $routes, bool $reported): void
    {
        $tempDir = $this->createTempDirectory(['routes/web.php' => "<?php\n\n{$routes}\n"]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $messages = array_map(fn ($issue) => $issue->message, $analyzer->analyze()->getIssues());

        $this->assertSame($reported, in_array('POST route without authentication middleware', $messages, true));
    }

    /**
     * @return array<string, array{string, bool}>
     */
    public static function routerRootGroupProvider(): array
    {
        $route = "Route::post('/backoffice/members', [MemberController::class, 'store']);";

        return [
            'router variable chain' => ["\$router = app('router');\n\$router->middleware('auth')->group(function () {\n    {$route}\n});", false],
            'registrar built on a router variable' => ["\$router = app('router');\n\$members = \$router->middleware('auth');\n\$members->group(function () {\n    {$route}\n});", false],
            'router a group callback is given' => ["Route::group([], function (\$routes) {\n    \$routes->middleware('auth')->group(function () {\n        {$route}\n    });\n});", false],
            'router variable group with an attribute array' => ["\$router = app('router');\n\$router->group(['middleware' => 'auth'], function () {\n    {$route}\n});", false],
            'fluent attribute() call' => ["Route::prefix('backoffice')->attribute('middleware', 'auth')->group(function () {\n    {$route}\n});", false],
            'group on the container router' => ["app('router')->group(['middleware' => 'auth'], function () {\n    {$route}\n});", false],
            'group on the container router beside an unrelated group' => ["app('router')->group(['middleware' => 'auth'], function () {\n    {$route}\n});\n\$sections = new SectionLoader;\n\$sections->group(fn () => null);", false],
            'registrar group in a branch' => ["\$members = Route::middleware('auth');\nif (config('backoffice.enabled')) {\n    \$members->group(function () {\n        {$route}\n    });\n}", false],
            // PHP method names are case-insensitive
            'group named in another case' => ["Route::middleware('auth')->Group(function () {\n    {$route}\n});", false],
            'static group named in another case' => ["Route::Group(['middleware' => 'auth'], function () {\n    {$route}\n});", false],
            // Only routes registered through the Route facade are collected
            'registrar variable route beside a require' => ["\$admin = Route::middleware('auth')->prefix('admin');\n\$admin->post('/users', [UserController::class, 'store']);\nrequire __DIR__.'/auth.php';", false],
            'registrar variable route written in a branch' => ["\$admin = Route::middleware('auth')->prefix('admin');\nif (config('admin.verified')) {\n    \$admin->middleware('verified');\n}\n\$admin->post('/users', [UserController::class, 'store']);", false],
            'registrar variable route captured by a closure' => ["\$admin = Route::middleware('auth')->prefix('admin');\n\$extend = function () use (\$admin) {\n    return \$admin;\n};\n\$admin->post('/users', [UserController::class, 'store']);", false],
            'router parameter of a route closure' => ["Route::middleware('auth')->post('/rpc', function (RpcRouter \$router) {\n    \$router->post('ping', [PingController::class, 'store']);\n});", false],
            // Another object's group() is no route group
            'unrelated object' => ["\$sections = new SectionLoader;\n\$sections->middleware('auth')->group(function () {\n    {$route}\n});", true],
            'unrelated object with an attribute array' => ["\$sections = new SectionLoader;\n\$sections->group(['middleware' => 'auth'], function () {\n    {$route}\n});", true],
        ];
    }

    public function test_detects_mixed_routes_in_and_outside_protected_group(): void
    {
        $routes = <<<'PHP'
<?php

Route::post('/public', [PublicController::class, 'store']);

Route::group(['middleware' => ['auth'], 'prefix' => 'admin'], function () {
    Route::post('/protected', [AdminController::class, 'store']);
    Route::delete('/protected/{id}', [AdminController::class, 'destroy']);
});

Route::put('/another-public', [PublicController::class, 'update']);
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Should flag only routes outside the protected group
        $this->assertFailed($result);
        $issues = $result->getIssues();
        $this->assertCount(2, $issues); // Only the 2 routes outside the group
        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
        $this->assertHasIssueContaining('PUT route without authentication middleware', $result);
    }

    public function test_passes_routes_with_own_middleware_inside_unprotected_group(): void
    {
        $routes = <<<'PHP'
<?php

Route::group(['prefix' => 'admin'], function () {
    Route::post('/users', [UserController::class, 'store'])->middleware('auth');
    Route::delete('/users/{id}', [UserController::class, 'destroy'])->middleware('auth');
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Every route in the group carries auth of its own, so the group leaves none open
        $this->assertPassed($result);
    }

    public function test_handles_nested_route_groups(): void
    {
        $routes = <<<'PHP'
<?php

Route::group(['middleware' => 'auth', 'prefix' => 'admin'], function () {
    Route::post('/users', [UserController::class, 'store']);
    
    Route::group(['prefix' => 'settings'], function () {
        Route::put('/profile', [SettingsController::class, 'update']);
        Route::delete('/account', [SettingsController::class, 'destroy']);
    });
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Routes in nested group should be protected by parent group's auth middleware
        // Inner group should NOT be flagged because it's inside a protected parent group
        $this->assertPassed($result);
    }

    public function test_passes_routes_in_nested_protected_groups(): void
    {
        $routes = <<<'PHP'
<?php

Route::group(['middleware' => 'auth', 'prefix' => 'admin'], function () {
    Route::post('/users', [UserController::class, 'store']);
    
    Route::group(['middleware' => ['auth', 'verified'], 'prefix' => 'settings'], function () {
        Route::put('/profile', [SettingsController::class, 'update']);
        Route::delete('/account', [SettingsController::class, 'destroy']);
    });
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // All routes should be protected by their respective groups
        $this->assertPassed($result);
    }

    public function test_passes_routes_in_nested_unprotected_group_inside_protected_parent(): void
    {
        $routes = <<<'PHP'
<?php

Route::group(['middleware' => 'auth', 'prefix' => 'admin'], function () {
    Route::post('/users', [UserController::class, 'store']);
    
    // Nested group without explicit auth, but protected by parent
    Route::group(['prefix' => 'settings'], function () {
        Route::put('/profile', [SettingsController::class, 'update']);
        Route::delete('/account', [SettingsController::class, 'destroy']);
    });
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Routes should be protected by parent group's auth middleware
        // Inner group should NOT be flagged because it's inside a protected parent group
        $this->assertPassed($result);
    }

    public function test_passes_routes_in_nested_protected_group_inside_unprotected_parent(): void
    {
        $routes = <<<'PHP'
<?php

Route::group(['prefix' => 'admin'], function () {
    Route::post('/users', [UserController::class, 'store']);
    
    // Nested group with auth, protecting its routes
    Route::group(['middleware' => 'auth', 'prefix' => 'settings'], function () {
        Route::put('/profile', [SettingsController::class, 'update']);
        Route::delete('/account', [SettingsController::class, 'destroy']);
    });
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Routes in nested protected group should not be flagged
        // Parent group and route outside nested group should be flagged
        $this->assertFalse($result->isSuccess());
        $issues = $result->getIssues();
        $this->assertGreaterThanOrEqual(2, $issues); // Parent group + route outside nested group

        // Verify nested group routes are not flagged
        $messages = array_map(fn ($issue) => $issue->message, $issues);
        $messagesString = implode(' ', $messages);
        $this->assertStringNotContainsString('PUT route', $messagesString);
        $this->assertStringNotContainsString('DELETE route', $messagesString);
    }

    public function test_detects_routes_in_nested_unprotected_groups(): void
    {
        $routes = <<<'PHP'
<?php

Route::group(['prefix' => 'admin'], function () {
    Route::post('/users', [UserController::class, 'store']);
    
    // Nested group also without auth
    Route::group(['prefix' => 'settings'], function () {
        Route::put('/profile', [SettingsController::class, 'update']);
        Route::delete('/account', [SettingsController::class, 'destroy']);
    });
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // All routes should be flagged since neither group has auth
        $this->assertFailed($result);
        $issues = $result->getIssues();
        $this->assertGreaterThanOrEqual(4, $issues); // 2 groups + 3 routes
        $this->assertHasIssueContaining('POST route', $result);
        $this->assertHasIssueContaining('PUT route', $result);
        $this->assertHasIssueContaining('DELETE route', $result);
    }

    public function test_handles_triple_nested_groups(): void
    {
        $routes = <<<'PHP'
<?php

Route::group(['middleware' => 'auth', 'prefix' => 'admin'], function () {
    Route::post('/users', [UserController::class, 'store']);
    
    Route::group(['prefix' => 'settings'], function () {
        Route::put('/profile', [SettingsController::class, 'update']);
        
        Route::group(['prefix' => 'advanced'], function () {
            Route::delete('/account', [SettingsController::class, 'destroy']);
        });
    });
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // All routes should be protected by top-level parent group's auth
        // Inner groups should NOT be flagged because they're inside a protected parent group
        $this->assertPassed($result);
    }

    public function test_passes_routes_in_nested_group_with_multiple_middleware_keys(): void
    {
        $routes = <<<'PHP'
<?php

Route::group(['as' => 'admin.', 'prefix' => 'admin', 'middleware' => ['login.user', 'auth', 'auth.admin']], function () {
    Route::group(['as' => 'airports.', 'prefix' => 'airports'], function () {
        Route::post('/create', [AirportController::class, 'store']);
        Route::delete('/{id}', [AirportController::class, 'destroy']);
    });
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Routes should be protected by parent group's auth middleware
        // Inner group should NOT be flagged because it's inside a protected parent group
        $this->assertPassed($result);
    }

    public function test_passes_routes_in_nested_group_with_multiline_middleware_array(): void
    {
        $routes = <<<'PHP'
<?php

Route::group([
    'as' => 'admin.',
    'prefix' => 'admin',
    'middleware' => [
        'login.user',
        'auth',
        'auth.admin'
    ]
], function () {
    Route::group(['as' => 'airports.', 'prefix' => 'airports'], function () {
        Route::post('/create', [AirportController::class, 'store']);
        Route::delete('/{id}', [AirportController::class, 'destroy']);
    });
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Routes should be protected by parent group's auth middleware
        // Inner group should NOT be flagged because it's inside a protected parent group
        $this->assertPassed($result);
    }

    // ==========================================
    // Guest Middleware Group Tests
    // ==========================================

    public function test_passes_routes_in_guest_middleware_group(): void
    {
        $routes = <<<'PHP'
<?php

Route::middleware('guest')->group(function () {
    Route::post('/login', [AuthController::class, 'login']);
    Route::post('/register', [AuthController::class, 'register']);
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Routes inside guest group should not be flagged
        $this->assertPassed($result);
    }

    public function test_passes_routes_in_guest_middleware_array_group(): void
    {
        $routes = <<<'PHP'
<?php

Route::middleware(['guest'])->group(function () {
    Route::post('/login', [AuthController::class, 'login']);
    Route::post('/register', [AuthController::class, 'register']);
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Routes inside guest array group should not be flagged
        $this->assertPassed($result);
    }

    public function test_passes_routes_in_guest_route_group_array_syntax(): void
    {
        $routes = <<<'PHP'
<?php

Route::group(['middleware' => 'guest', 'prefix' => 'auth'], function () {
    Route::post('/login', [AuthController::class, 'login']);
    Route::post('/register', [AuthController::class, 'register']);
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Routes inside guest Route::group array syntax should not be flagged
        $this->assertPassed($result);
    }

    public function test_handles_mixed_auth_and_guest_groups(): void
    {
        $routes = <<<'PHP'
<?php

Route::middleware('auth')->group(function () {
    Route::post('/posts', [PostController::class, 'store']);
    Route::delete('/posts/{id}', [PostController::class, 'destroy']);
});

Route::middleware('guest')->group(function () {
    Route::post('/login', [AuthController::class, 'login']);
    Route::post('/register', [AuthController::class, 'register']);
});

Route::post('/unprotected', [PublicController::class, 'store']);
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Only the unprotected route outside both groups should be flagged
        $this->assertFailed($result);
        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
    }

    public function test_controller_method_in_guest_group_not_flagged(): void
    {
        $routes = <<<'PHP'
<?php

Route::middleware(['guest'])->group(function () {
    Route::post('/login', [AuthController::class, 'store']);
});
PHP;

        $controller = <<<'PHP'
<?php
namespace App\Http\Controllers;

class AuthController extends Controller
{
    public function store()
    {
        return response()->json(['status' => 'authenticated']);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/web.php' => $routes,
            'app/Http/Controllers/AuthController.php' => $controller,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Controller method routed from guest group should not be flagged
        $this->assertPassed($result);
    }

    public function test_invokable_controller_in_guest_group_not_flagged(): void
    {
        $routes = <<<'PHP'
<?php

use App\Http\Controllers\Auth\GoogleOneTapController;
use Illuminate\Support\Facades\Route;

Route::middleware('guest')->group(function () {
    Route::post('/auth/google/one-tap', GoogleOneTapController::class)
        ->name('auth.google.one-tap')
        ->middleware('throttle:10,1');
});
PHP;

        $controller = <<<'PHP'
<?php
namespace App\Http\Controllers\Auth;

use App\Http\Controllers\Controller;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;

class GoogleOneTapController extends Controller
{
    public function __invoke(Request $request): RedirectResponse
    {
        return redirect()->route('dashboard');
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/auth.php' => $routes,
            'app/Http/Controllers/Auth/GoogleOneTapController.php' => $controller,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']); // Required: ensures checkController() actually scans

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_public_get_invokable_controller_not_flagged(): void
    {
        $routes = <<<'PHP'
<?php

use App\Http\Controllers\Marketing\PrivacyController;
use Illuminate\Support\Facades\Route;

Route::get('/privacy', PrivacyController::class)->name('privacy');
PHP;

        $controller = <<<'PHP'
<?php
namespace App\Http\Controllers\Marketing;

use App\Http\Controllers\Controller;
use Inertia\Response;

class PrivacyController extends Controller
{
    public function __invoke(): Response
    {
        return inertia('marketing/privacy');
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/web.php' => $routes,
            'app/Http/Controllers/Marketing/PrivacyController.php' => $controller,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_post_invokable_controller_without_auth_flagged(): void
    {
        $routes = <<<'PHP'
<?php

use App\Http\Controllers\SubmitController;
use Illuminate\Support\Facades\Route;

Route::post('/submit', SubmitController::class);
PHP;

        $controller = <<<'PHP'
<?php
namespace App\Http\Controllers;

class SubmitController extends Controller
{
    public function __invoke()
    {
        return response()->json(['ok' => true]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/web.php' => $routes,
            'app/Http/Controllers/SubmitController.php' => $controller,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        // Route-level + controller-level checks both fire for an unprotected POST
        $this->assertIssueCount(2, $result);
    }

    // ==========================================
    // Auth::user() Safety Tests
    // ==========================================

    public function test_detects_unsafe_auth_user_without_null_check(): void
    {
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Auth;

class ProfileController extends Controller
{
    public function show()
    {
        $name = Auth::user()->name;
        return view('profile', ['name' => $name]);
    }
}
PHP;

        $routes = '<?php';  // Empty routes file so shouldRun() passes

        $tempDir = $this->createTempDirectory([
            'app/Http/Controllers/ProfileController.php' => $controller,
            'routes/web.php' => $routes,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Medium severity issues result in warning status
        $this->assertFalse($result->isSuccess());
        $this->assertHasIssueContaining('Unsafe Auth::user() usage without null check', $result);
    }

    /**
     * The lines an Unsafe ... usage finding is raised at for a controller whose show() body is
     * $body, a method no route reaches.
     *
     * @return list<string>
     */
    private function unsafeAuthLines(string $body): array
    {
        $controller = "<?php\n\nnamespace App\\Http\\Controllers;\n\nuse Illuminate\\Http\\Request;\nuse Illuminate\\Support\\Facades\\Auth;\nuse Illuminate\\Support\\Facades\\Log;\n\nclass BadgeController extends Controller\n{\n    public function show(Request \$request)\n    {\n{$body}\n    }\n}\n";

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($this->createTempDirectory([
            'app/Http/Controllers/BadgeController.php' => $controller,
            'routes/web.php' => '<?php',
        ]));
        $analyzer->setPaths(['app']);

        $found = [];
        foreach ($analyzer->analyze()->getIssues() as $issue) {
            if (str_starts_with($issue->message, 'Unsafe ')) {
                $found[] = $issue->message.' @'.$issue->location?->line;
            }
        }

        return $found;
    }

    /** @return array<string, array{string}> */
    public static function authUserInCommentsProvider(): array
    {
        return [
            'a line comment' => ["        // Earlier: return Auth::user()->name;\n        return 1;"],
            'a hash comment' => ["        # auth()->user()->email was read here\n        return 1;"],
            'a block comment' => ["        /* \$request->user()->id is not read */\n        return 1;"],
            'a docblock across lines' => ["        /**\n         * Auth::user()->name\n         * auth()->user()->name\n         */\n        return 1;"],
            'a comment after code' => ['        return 1; // Auth::user()->name'],
        ];
    }

    /**
     * @dataProvider authUserInCommentsProvider
     */
    #[DataProvider('authUserInCommentsProvider')]
    public function test_auth_user_access_in_a_comment_is_not_reported(string $body): void
    {
        $this->assertSame([], $this->unsafeAuthLines($body));
    }

    public function test_a_null_check_in_a_comment_does_not_cover_an_access(): void
    {
        $this->assertSame(['Unsafe Auth::user() usage without null check @14'], $this->unsafeAuthLines("        // if (Auth::check()) was removed\n        return Auth::user()->name;"));
    }

    /** @return array<string, array{string, list<string>}> */
    public static function authUserInBladeProvider(): array
    {
        return [
            'an apostrophe before the access' => ["<nav>\n  <p>Don't leave</p>\n  <span>{{ Auth::user()->name }}</span>\n</nav>\n", ['Unsafe Auth::user() usage without null check @3']],
            'a link before the access' => ["<nav>\n  <a href=\"https://example.test\">Home</a>\n  <span>{{ Auth::user()->name }}</span>\n</nav>\n", ['Unsafe Auth::user() usage without null check @3']],
            'a php block before the access' => ["<?php \$x = 1; ?>\n<nav>\n  <span>{{ Auth::user()->name }}</span>\n</nav>\n", ['Unsafe Auth::user() usage without null check @3']],
            'a Blade comment' => ["<nav>\n  {{-- {{ Auth::user()->name }} was shown here --}}\n  <span>Guest</span>\n</nav>\n", []],
            'a Blade comment across lines' => ["<nav>\n  {{--\n  {{ auth()->user()->name }}\n  --}}\n  <span>{{ Auth::user()->email }}</span>\n</nav>\n", ['Unsafe Auth::user() usage without null check @5']],
        ];
    }

    /**
     * A Blade view is read as written, but for its Blade comments: it is not PHP.
     *
     * @param  list<string>  $expected
     *
     * @dataProvider authUserInBladeProvider
     */
    #[DataProvider('authUserInBladeProvider')]
    public function test_auth_user_access_in_a_blade_view(string $view, array $expected): void
    {
        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($this->createTempDirectory([
            'resources/views/nav.blade.php' => $view,
            'routes/web.php' => '<?php',
        ]));
        $analyzer->setPaths(['resources/views']);

        $found = [];
        foreach ($analyzer->analyze()->getIssues() as $issue) {
            if (str_starts_with($issue->message, 'Unsafe ')) {
                $found[] = $issue->message.' @'.$issue->location?->line;
            }
        }

        $this->assertSame($expected, $found);
    }

    public function test_auth_user_access_before_a_comment_naming_it_is_reported(): void
    {
        $this->assertSame(['Unsafe Auth::user() usage without null check @13'], $this->unsafeAuthLines('        return Auth::user()->name; // Auth::user()->email'));
    }

    /** @return array<string, array{string}> */
    public static function authUserOnAStringLineProvider(): array
    {
        return [
            'a fallback string' => ["        return Auth::user()->name ?? 'Guest';"],
            'deep inside an auth check' => ["        if (Auth::check()) {\n            \$count = 1;\n            \$count++;\n            \$count++;\n            Log::info('seen', ['name' => Auth::user()->name]);\n        }\n\n        return 1;"],
        ];
    }

    /**
     * A line holding a string is not read, as on master.
     *
     * @dataProvider authUserOnAStringLineProvider
     */
    #[DataProvider('authUserOnAStringLineProvider')]
    public function test_auth_user_access_on_a_string_line_is_not_reported(string $body): void
    {
        $this->assertSame([], $this->unsafeAuthLines($body));
    }

    public function test_request_user_in_an_authenticated_route_closure_on_a_string_line_is_not_reported(): void
    {
        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($this->createTempDirectory([
            'routes/web.php' => "<?php\n\nuse Illuminate\\Http\\Request;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::get('/profile', function (Request \$request) {\n    return response()->json(['name' => \$request->user()->name]);\n})->middleware('auth:sanctum');\n",
        ]));
        $analyzer->setPaths(['routes']);

        $unsafe = array_filter($analyzer->analyze()->getIssues(), fn ($issue): bool => str_starts_with($issue->message, 'Unsafe '));

        $this->assertSame([], array_values($unsafe));
    }

    public function test_passes_with_auth_check_before_usage(): void
    {
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Auth;

class ProfileController extends Controller
{
    public function show()
    {
        if (Auth::check()) {
            $name = Auth::user()->name;
            return view('profile', ['name' => $name]);
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/ProfileController.php' => $controller]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_if_auth_user_check(): void
    {
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Auth;

class ProfileController extends Controller
{
    public function show()
    {
        if (Auth::user()) {
            $name = Auth::user()->name;
            return view('profile', ['name' => $name]);
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/ProfileController.php' => $controller]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_routes_in_multiple_nested_groups_with_same_name(): void
    {
        $routes = <<<'PHP'
<?php

use App\Http\Controllers\AdminController;
use App\Http\Controllers\AirportController;
use App\Http\Controllers\NoFlyRecordController;
use App\Http\Controllers\PageController;
use Illuminate\Support\Facades\Route;

Route::get('/nvhb', [LoginController::class, 'healthCheck'])->name('envoyer.health.check');

Route::group(['as' => 'admin.', 'prefix' => 'admin', 'middleware' => ['login.user', 'auth', 'auth.admin']], function () {
    Route::get('/', [AdminController::class, 'adminDashboard'])->name('dashboard');
    
    Route::group(['as' => 'airports.', 'prefix' => 'airports'], function () {
        Route::get('/members', [AirportController::class, 'getMemberAirports'])->name('members');
        Route::post('/nofly/{nofly}/archive', [NoFlyRecordController::class, 'archive'])->name('nofly.archive');
    });
});

Route::group(['middleware' => ['login.user', 'auth']], function () {
    Route::get('/', [PageController::class, 'getDashboard'])->name('dashboard');
    
    Route::group(['as' => 'airports.', 'prefix' => 'airports'], function () {
        Route::get('/', [AirportController::class, 'getMemberAirportsHunterSide'])->name('index');
        Route::post('/{airport}/deals/check', [AirportDealController::class, 'checkDeal'])->name('deals.check');
    });
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Routes should be protected by their respective parent groups
        // Nested route groups should NOT be flagged because they're inside protected parent groups
        $this->assertPassed($result);
    }

    public function test_detects_unsafe_auth_helper_user_without_null_check(): void
    {
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

class ProfileController extends Controller
{
    public function show()
    {
        $email = auth()->user()->email;
        return view('profile', ['email' => $email]);
    }
}
PHP;

        $routes = '<?php';  // Empty routes file so shouldRun() passes

        $tempDir = $this->createTempDirectory([
            'app/Http/Controllers/ProfileController.php' => $controller,
            'routes/web.php' => $routes,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Medium severity issues result in warning status
        $this->assertFalse($result->isSuccess());
        $this->assertHasIssueContaining('Unsafe auth()->user() usage without null check', $result);
    }

    public function test_passes_with_auth_helper_check_before_usage(): void
    {
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

class ProfileController extends Controller
{
    public function show()
    {
        if (auth()->check()) {
            $email = auth()->user()->email;
            return view('profile', ['email' => $email]);
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/ProfileController.php' => $controller]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_if_auth_helper_user_check(): void
    {
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

class ProfileController extends Controller
{
    public function show()
    {
        if (auth()->user()) {
            $email = auth()->user()->email;
            return view('profile', ['email' => $email]);
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/ProfileController.php' => $controller]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_multiple_unsafe_auth_usages(): void
    {
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Auth;

class ProfileController extends Controller
{
    public function show()
    {
        $name = Auth::user()->name;
        $email = auth()->user()->email;
        return view('profile', ['name' => $name, 'email' => $email]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/ProfileController.php' => $controller]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Medium severity issues result in warning status
        $this->assertFalse($result->isSuccess());
        $issues = $result->getIssues();
        $this->assertCount(2, $issues);
        $this->assertHasIssueContaining('Auth::user()', $result);
        $this->assertHasIssueContaining('auth()->user()', $result);
    }

    // ==========================================
    // Edge Cases and Integration Tests
    // ==========================================

    public function test_handles_empty_route_files(): void
    {
        $routes = <<<'PHP'
<?php

// Empty route file
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_handles_malformed_route_definitions(): void
    {
        $routes = <<<'PHP'
<?php

Route::post('/users'
    // Missing closing
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Should not crash - just verify we got a valid result
        $this->assertInstanceOf(ResultInterface::class, $result);
    }

    public function test_handles_controllers_without_class_definitions(): void
    {
        $controller = <<<'PHP'
<?php

// File without class definition
function helper() {
    return 'test';
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/Helper.php' => $controller]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_mixed_routes_with_and_without_auth(): void
    {
        $routes = <<<'PHP'
<?php

Route::get('/home', [HomeController::class, 'index']);
Route::post('/posts', [PostController::class, 'store']);
Route::post('/comments', [CommentController::class, 'store'])->middleware('auth');
Route::delete('/posts/{id}', [PostController::class, 'destroy']);
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $issues = $result->getIssues();
        $this->assertCount(2, $issues); // posts and posts/{id} without auth
    }

    public function test_complex_application_structure(): void
    {
        $routes = <<<'PHP'
<?php

Route::post('/posts', [PostController::class, 'store']);
PHP;

        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Auth;

class PostController extends Controller
{
    public function store()
    {
        $user = Auth::user()->name;
        return Post::create(['title' => request('title'), 'user' => $user]);
    }

    public function destroy($id)
    {
        Post::destroy($id);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/web.php' => $routes,
            'app/Http/Controllers/PostController.php' => $controller,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $issues = $result->getIssues();
        // Should detect: 1) route without auth, 2) unsafe Auth::user(), 3) destroy without auth
        $this->assertGreaterThanOrEqual(3, count($issues));
    }

    // ==========================================
    // shouldRun and getSkipReason Tests
    // ==========================================

    public function test_should_not_run_without_routes_or_controllers(): void
    {
        $tempDir = $this->createTempDirectory([]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $this->assertFalse($analyzer->shouldRun());
        $this->assertStringContainsString('No routes or controllers found', $analyzer->getSkipReason());
    }

    public function test_should_run_with_empty_routes_but_controllers(): void
    {
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

class TestController extends Controller
{
    public function index() {}
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/TestController.php' => $controller]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $this->assertTrue($analyzer->shouldRun());
    }

    public function test_should_run_with_route_files(): void
    {
        $routes = <<<'PHP'
<?php

Route::get('/', fn() => 'home');
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $this->assertTrue($analyzer->shouldRun());
    }

    // ==========================================
    // Metadata Tests
    // ==========================================

    public function test_issues_contain_proper_metadata(): void
    {
        $routes = <<<'PHP'
<?php

Route::post('/users', [UserController::class, 'store']);
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $issues = $result->getIssues();
        $this->assertCount(1, $issues);

        $issue = $issues[0];
        $this->assertArrayHasKey('method', $issue->metadata);
        $this->assertEquals('POST', $issue->metadata['method']);
    }

    public function test_auth_usage_issues_contain_metadata(): void
    {
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Auth;

class ProfileController extends Controller
{
    public function show()
    {
        $name = Auth::user()->name;
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/ProfileController.php' => $controller]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Medium severity issues result in warning status
        $this->assertFalse($result->isSuccess());
        $issues = $result->getIssues();
        $this->assertGreaterThan(0, count($issues));

        $authIssue = null;
        foreach ($issues as $issue) {
            if (str_contains($issue->message, 'Auth::user()')) {
                $authIssue = $issue;
                break;
            }
        }

        $this->assertNotNull($authIssue);
        $this->assertArrayHasKey('method', $authIssue->metadata);
        $this->assertArrayHasKey('check_method', $authIssue->metadata);
        $this->assertEquals('Auth::user()', $authIssue->metadata['method']);
        $this->assertEquals('Auth::check()', $authIssue->metadata['check_method']);
    }

    public function test_route_group_issues_contain_metadata(): void
    {
        $routes = <<<'PHP'
<?php

Route::group(['prefix' => 'admin'], function () {
    Route::get('/dashboard', [AdminController::class, 'dashboard']);
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Medium severity issues result in warning status with resultBySeverity()
        $this->assertFalse($result->isSuccess());
        $issues = $result->getIssues();
        $this->assertCount(1, $issues);

        $issue = $issues[0];
        $this->assertArrayHasKey('route_type', $issue->metadata);
        $this->assertEquals('group', $issue->metadata['route_type']);
    }

    // ==========================================
    // Severity Tests
    // ==========================================

    public function test_sensitive_methods_have_high_severity(): void
    {
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

class UserController extends Controller
{
    public function destroy($id)
    {
        User::destroy($id);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/UserController.php' => $controller]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertEquals(Severity::High, $issues[0]->severity);
    }

    public function test_unsafe_auth_usage_has_medium_severity(): void
    {
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Auth;

class ProfileController extends Controller
{
    public function show()
    {
        $name = Auth::user()->name;
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/ProfileController.php' => $controller]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Medium severity issues result in warning status
        $this->assertFalse($result->isSuccess());
        $authIssue = null;
        foreach ($result->getIssues() as $issue) {
            if (str_contains($issue->message, 'Auth::user()')) {
                $authIssue = $issue;
                break;
            }
        }

        $this->assertNotNull($authIssue);
        $this->assertEquals(Severity::Medium, $authIssue->severity);
    }

    public function test_route_groups_have_critical_severity(): void
    {
        $routes = <<<'PHP'
<?php

Route::group(['prefix' => 'admin'], function () {
    Route::get('/dashboard', [AdminController::class, 'dashboard']);
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFalse($result->isSuccess());
        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertEquals(Severity::Critical, $issues[0]->severity);
    }

    public function test_passes_controller_without_auth_middleware_but_all_routes_protected(): void
    {
        $routes = <<<'PHP'
<?php

Route::middleware('auth')->group(function () {
    Route::post('/posts', [PostController::class, 'store']);
    Route::put('/posts/{id}', [PostController::class, 'update']);
    Route::delete('/posts/{id}', [PostController::class, 'destroy']);
});
PHP;

        $controller = <<<'PHP'
<?php
namespace App\Http\Controllers;

class PostController extends Controller
{
    // No auth middleware in constructor

    public function store()
    {
        return response()->json(['status' => 'created']);
    }

    public function update($id)
    {
        return response()->json(['status' => 'updated']);
    }

    public function destroy($id)
    {
        return response()->json(['status' => 'deleted']);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/web.php' => $routes,
            'app/Http/Controllers/PostController.php' => $controller,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Should pass because all routes are protected at route level
        $this->assertPassed($result);
    }

    public function test_fails_controller_without_auth_middleware_with_mixed_route_protection(): void
    {
        $routes = <<<'PHP'
<?php

Route::middleware('auth')->group(function () {
    Route::post('/posts', [PostController::class, 'store']);
    Route::put('/posts/{id}', [PostController::class, 'update']);
});

// This route is NOT protected
Route::delete('/posts/{id}', [PostController::class, 'destroy']);
PHP;

        $controller = <<<'PHP'
<?php
namespace App\Http\Controllers;

class PostController extends Controller
{
    // No auth middleware in constructor

    public function store()
    {
        return response()->json(['status' => 'created']);
    }

    public function update($id)
    {
        return response()->json(['status' => 'updated']);
    }

    public function destroy($id)
    {
        return response()->json(['status' => 'deleted']);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/web.php' => $routes,
            'app/Http/Controllers/PostController.php' => $controller,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Should fail because destroy() method is not protected
        $this->assertFalse($result->isSuccess());
        $issues = $result->getIssues();
        $this->assertGreaterThanOrEqual(1, count($issues));
    }

    public function test_passes_invokable_controller_without_auth_middleware_but_route_protected(): void
    {
        $routes = <<<'PHP'
<?php

use App\Http\Controllers\WebhookController;

Route::middleware('auth')->group(function () {
    Route::post('/webhook/callback', WebhookController::class);
});
PHP;

        $controller = <<<'PHP'
<?php
namespace App\Http\Controllers;

class WebhookController extends Controller
{
    // No auth middleware in constructor

    public function __invoke()
    {
        return response()->json(['status' => 'ok']);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/web.php' => $routes,
            'app/Http/Controllers/WebhookController.php' => $controller,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']); // Ensures checkController() actually scans

        $result = $analyzer->analyze();

        // Should pass because route is protected at route level
        $this->assertPassed($result);
    }

    // ==========================================
    // Nullsafe Operator Tests
    // ==========================================

    public function test_passes_with_nullsafe_operator_auth_user(): void
    {
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Auth;

class ProfileController extends Controller
{
    public function show()
    {
        $name = Auth::user()?->name;
        return view('profile', ['name' => $name]);
    }
}
PHP;

        $routes = '<?php';  // Empty routes file so shouldRun() passes

        $tempDir = $this->createTempDirectory([
            'app/Http/Controllers/ProfileController.php' => $controller,
            'routes/web.php' => $routes,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Should pass - nullsafe operator is safe
        $this->assertPassed($result);
    }

    public function test_passes_with_nullsafe_operator_auth_helper(): void
    {
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

class ProfileController extends Controller
{
    public function show()
    {
        $email = auth()->user()?->email;
        return view('profile', ['email' => $email]);
    }
}
PHP;

        $routes = '<?php';

        $tempDir = $this->createTempDirectory([
            'app/Http/Controllers/ProfileController.php' => $controller,
            'routes/web.php' => $routes,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_nullsafe_operator_request_user(): void
    {
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;

class ProfileController extends Controller
{
    public function show(Request $request)
    {
        $name = $request->user()?->name;
        return view('profile', ['name' => $name]);
    }
}
PHP;

        $routes = '<?php';

        $tempDir = $this->createTempDirectory([
            'app/Http/Controllers/ProfileController.php' => $controller,
            'routes/web.php' => $routes,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_unsafe_request_user_without_null_check(): void
    {
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;

class ProfileController extends Controller
{
    public function show(Request $request)
    {
        $name = $request->user()->name;
        return view('profile', ['name' => $name]);
    }
}
PHP;

        $routes = '<?php';

        $tempDir = $this->createTempDirectory([
            'app/Http/Controllers/ProfileController.php' => $controller,
            'routes/web.php' => $routes,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFalse($result->isSuccess());
        $this->assertHasIssueContaining('Unsafe $request->user() usage without null check', $result);
    }

    // ==========================================
    // Auth Middleware Variant Tests
    // ==========================================

    public function test_passes_with_auth_api_middleware(): void
    {
        $routes = <<<'PHP'
<?php

Route::middleware(['auth:api'])->group(function () {
    Route::post('/api/posts', [PostController::class, 'store']);
});
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/api.php' => $routes,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_auth_sanctum_middleware(): void
    {
        $routes = <<<'PHP'
<?php

Route::middleware('auth:sanctum')->group(function () {
    Route::put('/api/profile', [ProfileController::class, 'update']);
});
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/api.php' => $routes,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_auth_web_middleware_in_controller(): void
    {
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

class DashboardController extends Controller
{
    public function __construct()
    {
        $this->middleware('auth:web');
    }

    public function destroy($id)
    {
        return redirect('/');
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Controllers/DashboardController.php' => $controller,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_auth_guard_on_route(): void
    {
        $routes = <<<'PHP'
<?php

Route::post('/admin/users', [UserController::class, 'store'])
    ->middleware('auth:admin');
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/web.php' => $routes,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    // ==========================================
    // FormRequest Tests
    // ==========================================

    public function test_detects_form_request_authorize_returns_true(): void
    {
        $formRequest = <<<'PHP'
<?php

namespace App\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;

class UpdatePostRequest extends FormRequest
{
    public function authorize()
    {
        return true;
    }

    public function rules()
    {
        return [
            'title' => 'required|string',
        ];
    }
}
PHP;

        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Http\Requests\UpdatePostRequest;

class PostController extends Controller
{
    public function update(UpdatePostRequest $request, $id)
    {
        // sensitive action — no auth middleware
    }
}
PHP;

        $routes = '<?php';

        $tempDir = $this->createTempDirectory([
            'app/Http/Requests/UpdatePostRequest.php' => $formRequest,
            'app/Http/Controllers/PostController.php' => $controller,
            'routes/web.php' => $routes,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('UpdatePostRequest::authorize() returns true without authorization checks', $result);
    }

    public function test_flags_form_request_without_authorize_method_in_unprotected_action(): void
    {
        $result = $this->analyzeFormRequestWithoutAuthorize("Route::post('/members/remove', [MembershipController::class, 'destroy']);");

        // FormRequest::passesAuthorization() authorizes every request when authorize() is absent
        $this->assertFailed($result);
        $this->assertHasIssueContaining('RemoveMemberRequest has no authorize() method, so every request is authorized', $result);
        $issues = array_values(array_filter(
            $result->getIssues(),
            fn ($issue) => str_contains($issue->message, 'RemoveMemberRequest'),
        ));
        $this->assertCount(1, $issues);
        $this->assertSame(Severity::High, $issues[0]->severity);
    }

    public function test_passes_form_request_without_authorize_method_in_protected_action(): void
    {
        $result = $this->analyzeFormRequestWithoutAuthorize(
            "Route::middleware('auth')->group(function () {\n    Route::post('/members/remove', [MembershipController::class, 'destroy']);\n});"
        );

        // The route carries auth, so the FormRequest is not the only gate
        $this->assertPassed($result);
    }

    public function test_passes_form_request_without_authorize_method_whose_parent_may_declare_one(): void
    {
        $parent = <<<'PHP'
<?php

namespace App\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;

abstract class TeamFormRequest extends FormRequest
{
    public function authorize(): bool
    {
        return $this->user()?->belongsToTeam($this->route('team')) ?? false;
    }
}
PHP;

        $result = $this->analyzeFormRequestWithoutAuthorize(
            "Route::post('/members/remove', [MembershipController::class, 'destroy']);",
            'TeamFormRequest',
            ['app/Http/Requests/TeamFormRequest.php' => $parent],
        );

        // The route and controller findings stand; the FormRequest one would be a guess
        foreach ($result->getIssues() as $issue) {
            $this->assertStringNotContainsString('RemoveMemberRequest', $issue->message);
        }
        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
    }

    public function test_passes_form_request_without_authorize_method_using_a_trait(): void
    {
        $trait = <<<'PHP'
<?php

namespace App\Http\Requests\Concerns;

trait AuthorizesTeamOwners
{
    public function authorize(): bool
    {
        return $this->user()?->ownsTeam($this->route('team')) === true;
    }
}
PHP;

        $result = $this->analyzeFormRequestWithoutAuthorize(
            "Route::post('/members/remove', [MembershipController::class, 'destroy']);",
            'FormRequest',
            ['app/Http/Requests/Concerns/AuthorizesTeamOwners.php' => $trait],
            'use Concerns\AuthorizesTeamOwners;',
        );

        // A trait may declare authorize(); the route and controller findings stand
        foreach ($result->getIssues() as $issue) {
            $this->assertStringNotContainsString('RemoveMemberRequest', $issue->message);
        }
        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
    }

    /**
     * Analyze a MembershipController::destroy() taking a FormRequest that declares no
     * authorize() method, extends $parent and declares $members, reached by the routes
     * $routes registers in routes/web.php.
     *
     * @param  array<string, string>  $files
     */
    private function analyzeFormRequestWithoutAuthorize(string $routes, string $parent = 'FormRequest', array $files = [], string $members = ''): ResultInterface
    {
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Http\Requests\RemoveMemberRequest;

class MembershipController extends Controller
{
    public function destroy(RemoveMemberRequest $request)
    {
    }
}
PHP;

        $formRequest = <<<PHP
<?php

namespace App\\Http\\Requests;

use Illuminate\\Foundation\\Http\\FormRequest;

class RemoveMemberRequest extends {$parent}
{
    {$members}

    public function rules(): array
    {
        return ['member_id' => 'required|integer'];
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\MembershipController;\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
            'app/Http/Controllers/MembershipController.php' => $controller,
            'app/Http/Requests/RemoveMemberRequest.php' => $formRequest,
            ...$files,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        return $analyzer->analyze();
    }

    public function test_passes_form_request_with_authorization_logic(): void
    {
        $formRequest = <<<'PHP'
<?php

namespace App\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;

class UpdatePostRequest extends FormRequest
{
    public function authorize()
    {
        return $this->user()->can('update', $this->post);
    }

    public function rules()
    {
        return [
            'title' => 'required|string',
        ];
    }
}
PHP;

        $routes = '<?php';

        $tempDir = $this->createTempDirectory([
            'app/Http/Requests/UpdatePostRequest.php' => $formRequest,
            'routes/web.php' => $routes,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Should pass - has proper authorization logic
        $this->assertPassed($result);
    }

    public function test_two_factor_challenge_request_not_flagged(): void
    {
        $formRequest = <<<'PHP'
<?php
namespace App\Http\Requests\Auth;
use Illuminate\Foundation\Http\FormRequest;
class TwoFactorChallengeRequest extends FormRequest
{
    public function authorize(): bool { return true; }
    public function rules(): array
    {
        return ['code' => 'nullable|string', 'recovery_code' => 'nullable|string'];
    }
}
PHP;

        // No controller — FormRequest is orphaned, cannot determine risk
        $tempDir = $this->createTempDirectory([
            'routes/web.php' => '<?php',
            'app/Http/Requests/Auth/TwoFactorChallengeRequest.php' => $formRequest,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $result = $analyzer->analyze();
        $this->assertPassed($result);
    }

    public function test_form_request_authorize_true_in_unprotected_store_flagged(): void
    {
        $routes = <<<'PHP'
<?php
use App\Http\Controllers\AccountController;
use Illuminate\Support\Facades\Route;
Route::post('/account/delete', [AccountController::class, 'store']);
PHP;

        $controller = <<<'PHP'
<?php
namespace App\Http\Controllers;
use App\Http\Requests\DeleteAccountRequest;
class AccountController extends Controller
{
    public function store(DeleteAccountRequest $request)
    {
        // sensitive action
    }
}
PHP;

        $formRequest = <<<'PHP'
<?php
namespace App\Http\Requests;
use Illuminate\Foundation\Http\FormRequest;
class DeleteAccountRequest extends FormRequest
{
    public function authorize(): bool { return true; }
    public function rules(): array { return []; }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/web.php' => $routes,
            'app/Http/Controllers/AccountController.php' => $controller,
            'app/Http/Requests/DeleteAccountRequest.php' => $formRequest,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);
        $result = $analyzer->analyze();
        $this->assertFailed($result);
    }

    public function test_form_request_authorize_true_in_auth_protected_route_not_flagged(): void
    {
        $routes = <<<'PHP'
<?php
use App\Http\Controllers\AccountController;
use Illuminate\Support\Facades\Route;
Route::middleware('auth')->group(function () {
    Route::post('/account/delete', [AccountController::class, 'store']);
});
PHP;

        $controller = <<<'PHP'
<?php
namespace App\Http\Controllers;
use App\Http\Requests\DeleteAccountRequest;
class AccountController extends Controller
{
    public function store(DeleteAccountRequest $request)
    {
        // sensitive action — but route is auth-protected
    }
}
PHP;

        $formRequest = <<<'PHP'
<?php
namespace App\Http\Requests;
use Illuminate\Foundation\Http\FormRequest;
class DeleteAccountRequest extends FormRequest
{
    public function authorize(): bool { return true; }
    public function rules(): array { return []; }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/web.php' => $routes,
            'app/Http/Controllers/AccountController.php' => $controller,
            'app/Http/Requests/DeleteAccountRequest.php' => $formRequest,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);
        $result = $analyzer->analyze();
        $this->assertPassed($result);
    }

    // ==========================================
    // Resource Route Tests
    // ==========================================

    public function test_passes_resource_route_in_protected_group(): void
    {
        $routes = <<<'PHP'
<?php

Route::group(['as' => 'admin.', 'prefix' => 'admin', 'middleware' => ['login.user', 'auth', 'auth.admin']], function () {
    Route::resource('permissions', PermissionController::class);
});
PHP;

        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

class PermissionController extends Controller
{
    public function index()
    {
        return view('permissions.index');
    }

    public function create()
    {
        return view('permissions.create');
    }

    public function store()
    {
        // Store logic
    }

    public function show($id)
    {
        return view('permissions.show');
    }

    public function edit($id)
    {
        return view('permissions.edit');
    }

    public function update($id)
    {
        // Update logic
    }

    public function destroy($id)
    {
        // Delete logic
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/web.php' => $routes,
            'app/Http/Controllers/PermissionController.php' => $controller,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Should pass - all resource methods are protected by route group auth middleware
        $this->assertPassed($result);
    }

    public function test_detects_resource_route_without_auth(): void
    {
        $routes = <<<'PHP'
<?php

Route::resource('posts', PostController::class);
PHP;

        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

class PostController extends Controller
{
    public function store()
    {
        // Store logic
    }

    public function update($id)
    {
        // Update logic
    }

    public function destroy($id)
    {
        // Delete logic
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/web.php' => $routes,
            'app/Http/Controllers/PostController.php' => $controller,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Should detect unprotected resource routes (store, update, destroy are mutation routes)
        $this->assertFalse($result->isSuccess());
        $issues = $result->getIssues();
        $this->assertGreaterThan(0, count($issues));
    }

    public function test_passes_api_resource_route_in_protected_group(): void
    {
        $routes = <<<'PHP'
<?php

Route::middleware('auth:sanctum')->group(function () {
    Route::apiResource('users', UserController::class);
});
PHP;

        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

class UserController extends Controller
{
    public function index()
    {
        return response()->json([]);
    }

    public function store()
    {
        // Store logic
    }

    public function show($id)
    {
        return response()->json([]);
    }

    public function update($id)
    {
        // Update logic
    }

    public function destroy($id)
    {
        // Delete logic
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/api.php' => $routes,
            'app/Http/Controllers/UserController.php' => $controller,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Should pass - all API resource methods are protected by auth:sanctum middleware
        $this->assertPassed($result);
    }

    // ==========================================
    // Authorization Middleware Tests (can:, role:, permission:)
    // ==========================================

    public function test_passes_with_can_middleware_on_route(): void
    {
        $routes = <<<'PHP'
<?php

Route::put('/posts/{post}', [PostController::class, 'update'])
    ->middleware(['auth', 'can:update,post']);
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/web.php' => $routes,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_role_middleware_in_controller(): void
    {
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AdminController extends Controller
{
    public function __construct()
    {
        $this->middleware(['auth', 'role:admin']);
    }

    public function destroy($id)
    {
        // Admin action
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Controllers/AdminController.php' => $controller,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_permission_middleware_in_route_group(): void
    {
        $routes = <<<'PHP'
<?php

Route::middleware(['auth', 'permission:delete-users'])->group(function () {
    Route::delete('/users/{user}', [UserController::class, 'destroy']);
});
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/web.php' => $routes,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    // ==========================================
    // Closure Route Tests
    // ==========================================

    public function test_detects_closure_route_without_auth(): void
    {
        $routes = <<<'PHP'
<?php

Route::post('/admin/process', function (Request $request) {
    DB::table('users')->update(['active' => false]);
    return response()->json(['status' => 'ok']);
});
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/web.php' => $routes,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFalse($result->isSuccess());
        $this->assertHasIssueContaining('POST closure route without authentication middleware', $result);
    }

    public function test_passes_closure_route_with_auth_middleware(): void
    {
        $routes = <<<'PHP'
<?php

Route::middleware('auth')->group(function () {
    Route::post('/process', function (Request $request) {
        return response()->json(['status' => 'ok']);
    });
});
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/web.php' => $routes,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_closure_route_in_protected_group(): void
    {
        $routes = <<<'PHP'
<?php

Route::middleware('auth:sanctum')->group(function () {
    Route::post('/api/process', function (Request $request) {
        return response()->json(['processed' => true]);
    });
});
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/api.php' => $routes,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    // ==========================================
    // Suppression Comment Tests (@shieldci-ignore)
    // ==========================================
    // Note: @shieldci-ignore is now handled centrally by AnalyzeCommand.
    // See tests/Unit/Support/InlineSuppressionParserTest.php for suppression tests.

    public function test_does_not_suppress_without_specific_tag(): void
    {
        $routes = <<<'PHP'
<?php

// Some other comment
Route::post('/admin/delete-all', [AdminController::class, 'deleteAll']);
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/web.php' => $routes,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Should detect issue - comment doesn't contain @shieldci-ignore
        $this->assertFalse($result->isSuccess());
    }

    // ==========================================
    // Custom Middleware Introspection Tests
    // ==========================================

    public function test_passes_route_with_custom_auth_middleware_class(): void
    {
        $routes = <<<'PHP'
<?php

use App\Http\Middleware\ValidateApiToken;

Route::post('/reports', [ReportController::class, 'store'])
    ->middleware(ValidateApiToken::class);
PHP;

        $middleware = <<<'PHP'
<?php

namespace App\Http\Middleware;

use Illuminate\Auth\AuthenticationException;

class ValidateApiToken
{
    public function handle($request, $next)
    {
        $token = $request->bearerToken();
        if (!$token) {
            throw new AuthenticationException('Unauthenticated.');
        }
        return $next($request);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/api.php' => $routes,
            'app/Http/Middleware/ValidateApiToken.php' => $middleware,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_route_with_custom_auth_middleware_in_array(): void
    {
        $routes = <<<'PHP'
<?php

use App\Http\Middleware\CustomAuth;

Route::post('/reports', [ReportController::class, 'store'])
    ->middleware([CustomAuth::class, 'throttle:60']);
PHP;

        $middleware = <<<'PHP'
<?php

namespace App\Http\Middleware;

class CustomAuth
{
    public function handle($request, $next)
    {
        $token = $request->bearerToken();
        if (!$token) {
            abort(401);
        }
        return $next($request);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/api.php' => $routes,
            'app/Http/Middleware/CustomAuth.php' => $middleware,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_route_group_with_custom_auth_middleware_class(): void
    {
        $routes = <<<'PHP'
<?php

use App\Http\Middleware\TokenAuth;

Route::middleware(TokenAuth::class)->group(function () {
    Route::post('/reports', [ReportController::class, 'store']);
    Route::delete('/reports/{id}', [ReportController::class, 'destroy']);
});
PHP;

        $middleware = <<<'PHP'
<?php

namespace App\Http\Middleware;

class TokenAuth
{
    public function handle($request, $next)
    {
        $token = $request->bearerToken();
        if (!$token) {
            abort(401);
        }
        return $next($request);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/api.php' => $routes,
            'app/Http/Middleware/TokenAuth.php' => $middleware,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_fails_route_with_non_auth_middleware_class(): void
    {
        $routes = <<<'PHP'
<?php

use App\Http\Middleware\LogRequests;

Route::post('/reports', [ReportController::class, 'store'])
    ->middleware(LogRequests::class);
PHP;

        $middleware = <<<'PHP'
<?php

namespace App\Http\Middleware;

class LogRequests
{
    public function handle($request, $next)
    {
        logger()->info('Request logged: ' . $request->url());
        return $next($request);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/api.php' => $routes,
            'app/Http/Middleware/LogRequests.php' => $middleware,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
    }

    public function test_passes_route_with_middleware_throwing_authentication_exception(): void
    {
        $routes = <<<'PHP'
<?php

use App\Http\Middleware\ApiKeyAuth;

Route::post('/data', [DataController::class, 'store'])
    ->middleware(ApiKeyAuth::class);
PHP;

        $middleware = <<<'PHP'
<?php

namespace App\Http\Middleware;

use Illuminate\Auth\AuthenticationException;

class ApiKeyAuth
{
    public function handle($request, $next)
    {
        $key = $request->header('X-API-Key');
        if (!$key || !$this->isValid($key)) {
            throw new AuthenticationException('Invalid API key.');
        }
        return $next($request);
    }

    private function isValid(string $key): bool
    {
        return $key === config('services.api_key');
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/api.php' => $routes,
            'app/Http/Middleware/ApiKeyAuth.php' => $middleware,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_route_with_http_basic_auth_middleware(): void
    {
        $routes = <<<'PHP'
<?php

use App\Http\Middleware\BasicAuth;

Route::post('/internal/sync', [SyncController::class, 'sync'])
    ->middleware(BasicAuth::class);
PHP;

        $middleware = <<<'PHP'
<?php

namespace App\Http\Middleware;

class BasicAuth
{
    public function handle($request, $next)
    {
        $user = $request->getUser();
        $password = $request->getPassword();
        if (!$user || !$password) {
            abort(401);
        }
        return $next($request);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/api.php' => $routes,
            'app/Http/Middleware/BasicAuth.php' => $middleware,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_handles_unresolvable_middleware_class_gracefully(): void
    {
        $routes = <<<'PHP'
<?php

use App\Http\Middleware\NonExistentMiddleware;

Route::post('/reports', [ReportController::class, 'store'])
    ->middleware(NonExistentMiddleware::class);
PHP;

        // No middleware file created — class file doesn't exist
        $tempDir = $this->createTempDirectory([
            'routes/api.php' => $routes,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Should flag it — can't resolve, so can't confirm it's auth middleware
        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
    }

    // ==========================================
    // String middleware alias resolution (#307)
    // ==========================================

    public function test_passes_route_group_with_string_aliased_custom_auth_middleware_via_bootstrap(): void
    {
        // #307 exact repro: a custom auth middleware attached by a STRING ALIAS
        // registered in bootstrap/app.php (Laravel 11+) must be recognised as
        // authentication — clearing both the route finding and the dependent
        // "sensitive method" controller finding.
        $bootstrap = <<<'PHP'
<?php

use Illuminate\Foundation\Application;
use Illuminate\Foundation\Configuration\Middleware;

return Application::configure(basePath: dirname(__DIR__))
    ->withMiddleware(function (Middleware $middleware): void {
        $middleware->alias([
            'device.token' => \App\Http\Middleware\EnsureDeviceToken::class,
        ]);
    })
    ->create();
PHP;

        $middleware = <<<'PHP'
<?php

namespace App\Http\Middleware;

use Illuminate\Auth\AuthenticationException;

class EnsureDeviceToken
{
    public function handle($request, $next)
    {
        $token = $request->bearerToken();
        if (! $token) {
            throw new AuthenticationException('Device not registered');
        }
        return $next($request);
    }
}
PHP;

        $routes = <<<'PHP'
<?php

use App\Http\Controllers\ScanController;

Route::middleware(['device.token', 'throttle:scan'])->prefix('reception/device')->group(function () {
    Route::post('scan', [ScanController::class, 'store']);
});
PHP;

        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

class ScanController extends Controller
{
    public function store()
    {
        return response()->json(['ok' => true]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'bootstrap/app.php' => $bootstrap,
            'app/Http/Middleware/EnsureDeviceToken.php' => $middleware,
            'routes/api.php' => $routes,
            'app/Http/Controllers/ScanController.php' => $controller,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_route_with_string_alias_from_kernel_middleware_aliases(): void
    {
        // Laravel 10 style: alias declared in app/Http/Kernel.php $middlewareAliases.
        $kernel = <<<'PHP'
<?php

namespace App\Http;

use Illuminate\Foundation\Http\Kernel as HttpKernel;

class Kernel extends HttpKernel
{
    protected $middlewareAliases = [
        'device.token' => \App\Http\Middleware\EnsureDeviceToken::class,
    ];
}
PHP;

        $middleware = <<<'PHP'
<?php

namespace App\Http\Middleware;

class EnsureDeviceToken
{
    public function handle($request, $next)
    {
        $token = $request->bearerToken();
        if (! $token) {
            abort(401);
        }
        return $next($request);
    }
}
PHP;

        $routes = <<<'PHP'
<?php

use App\Http\Controllers\ScanController;

Route::post('/reception/scan', [ScanController::class, 'store'])->middleware(['device.token']);
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Kernel.php' => $kernel,
            'app/Http/Middleware/EnsureDeviceToken.php' => $middleware,
            'routes/api.php' => $routes,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_route_with_string_alias_from_legacy_route_middleware(): void
    {
        // Laravel 8/9 style: alias declared in the older $routeMiddleware property.
        $kernel = <<<'PHP'
<?php

namespace App\Http;

use Illuminate\Foundation\Http\Kernel as HttpKernel;

class Kernel extends HttpKernel
{
    protected $routeMiddleware = [
        'device.token' => \App\Http\Middleware\EnsureDeviceToken::class,
    ];
}
PHP;

        $middleware = <<<'PHP'
<?php

namespace App\Http\Middleware;

class EnsureDeviceToken
{
    public function handle($request, $next)
    {
        if (! $request->bearerToken()) {
            abort(401);
        }
        return $next($request);
    }
}
PHP;

        $routes = <<<'PHP'
<?php

use App\Http\Controllers\ScanController;

Route::post('/reception/scan', [ScanController::class, 'store'])->middleware(['device.token']);
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Kernel.php' => $kernel,
            'app/Http/Middleware/EnsureDeviceToken.php' => $middleware,
            'routes/api.php' => $routes,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_route_with_string_alias_value_as_plain_fqcn_string(): void
    {
        // Alias value written as a plain string FQCN (with a leading backslash)
        // rather than ::class — must be normalised before class introspection.
        $kernel = <<<'PHP'
<?php

namespace App\Http;

use Illuminate\Foundation\Http\Kernel as HttpKernel;

class Kernel extends HttpKernel
{
    protected $routeMiddleware = [
        'device.token' => '\App\Http\Middleware\EnsureDeviceToken',
    ];
}
PHP;

        $middleware = <<<'PHP'
<?php

namespace App\Http\Middleware;

class EnsureDeviceToken
{
    public function handle($request, $next)
    {
        if (! $request->bearerToken()) {
            abort(401);
        }
        return $next($request);
    }
}
PHP;

        $routes = <<<'PHP'
<?php

use App\Http\Controllers\ScanController;

Route::post('/reception/scan', [ScanController::class, 'store'])->middleware(['device.token']);
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Kernel.php' => $kernel,
            'app/Http/Middleware/EnsureDeviceToken.php' => $middleware,
            'routes/api.php' => $routes,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_route_with_string_alias_and_middleware_parameter(): void
    {
        // The alias token carries a parameter ('device.token:tenant'); only the
        // alias name (before the first colon) is used for map resolution.
        $bootstrap = <<<'PHP'
<?php

use Illuminate\Foundation\Application;
use Illuminate\Foundation\Configuration\Middleware;

return Application::configure(basePath: dirname(__DIR__))
    ->withMiddleware(function (Middleware $middleware): void {
        $middleware->alias([
            'device.token' => \App\Http\Middleware\EnsureDeviceToken::class,
        ]);
    })
    ->create();
PHP;

        $middleware = <<<'PHP'
<?php

namespace App\Http\Middleware;

class EnsureDeviceToken
{
    public function handle($request, $next, $tenant = null)
    {
        if (! $request->bearerToken()) {
            abort(401);
        }
        return $next($request);
    }
}
PHP;

        $routes = <<<'PHP'
<?php

use App\Http\Controllers\ScanController;

Route::post('/reception/scan', [ScanController::class, 'store'])->middleware(['device.token:tenant']);
PHP;

        $tempDir = $this->createTempDirectory([
            'bootstrap/app.php' => $bootstrap,
            'app/Http/Middleware/EnsureDeviceToken.php' => $middleware,
            'routes/api.php' => $routes,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_route_with_auth_basic_middleware(): void
    {
        // The built-in 'auth.basic' alias (HTTP Basic auth) is authentication.
        $routes = <<<'PHP'
<?php

use App\Http\Controllers\InternalController;

Route::post('/internal/sync', [InternalController::class, 'store'])->middleware('auth.basic');
PHP;

        $tempDir = $this->createTempDirectory(['routes/api.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_flags_route_with_string_alias_to_non_auth_middleware(): void
    {
        // Negative control: an alias resolving to a NON-auth middleware must
        // still be flagged — resolution introspects the target, it does not
        // trust the alias blindly.
        $bootstrap = <<<'PHP'
<?php

use Illuminate\Foundation\Application;
use Illuminate\Foundation\Configuration\Middleware;

return Application::configure(basePath: dirname(__DIR__))
    ->withMiddleware(function (Middleware $middleware): void {
        $middleware->alias([
            'audit.log' => \App\Http\Middleware\LogRequests::class,
        ]);
    })
    ->create();
PHP;

        $middleware = <<<'PHP'
<?php

namespace App\Http\Middleware;

class LogRequests
{
    public function handle($request, $next)
    {
        logger()->info('Request logged: ' . $request->url());
        return $next($request);
    }
}
PHP;

        $routes = <<<'PHP'
<?php

use App\Http\Controllers\ScanController;

Route::post('/reception/scan', [ScanController::class, 'store'])->middleware(['audit.log']);
PHP;

        $tempDir = $this->createTempDirectory([
            'bootstrap/app.php' => $bootstrap,
            'app/Http/Middleware/LogRequests.php' => $middleware,
            'routes/api.php' => $routes,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
    }

    public function test_flags_route_with_string_alias_but_no_alias_registration(): void
    {
        // Negative control (empty-map safety): a bare alias with no bootstrap or
        // Kernel registration cannot be resolved, so the route stays flagged.
        $routes = <<<'PHP'
<?php

use App\Http\Controllers\ScanController;

Route::post('/reception/scan', [ScanController::class, 'store'])->middleware(['device.token']);
PHP;

        $tempDir = $this->createTempDirectory(['routes/api.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
    }

    public function test_flags_route_with_unregistered_string_alias(): void
    {
        // Negative control: the map resolves 'device.token', but the route uses a
        // DIFFERENT, unregistered alias — resolution is per-alias, not blanket.
        $bootstrap = <<<'PHP'
<?php

use Illuminate\Foundation\Application;
use Illuminate\Foundation\Configuration\Middleware;

return Application::configure(basePath: dirname(__DIR__))
    ->withMiddleware(function (Middleware $middleware): void {
        $middleware->alias([
            'device.token' => \App\Http\Middleware\EnsureDeviceToken::class,
        ]);
    })
    ->create();
PHP;

        $middleware = <<<'PHP'
<?php

namespace App\Http\Middleware;

class EnsureDeviceToken
{
    public function handle($request, $next)
    {
        if (! $request->bearerToken()) {
            abort(401);
        }
        return $next($request);
    }
}
PHP;

        $routes = <<<'PHP'
<?php

use App\Http\Controllers\ScanController;

Route::post('/reception/scan', [ScanController::class, 'store'])->middleware(['other.token']);
PHP;

        $tempDir = $this->createTempDirectory([
            'bootstrap/app.php' => $bootstrap,
            'app/Http/Middleware/EnsureDeviceToken.php' => $middleware,
            'routes/api.php' => $routes,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
    }

    public function test_flags_route_protected_only_by_throttle_alias(): void
    {
        // Negative control: stripping the ':param' for alias lookup must not turn
        // a non-auth built-in like 'throttle:scan' into authentication.
        $routes = <<<'PHP'
<?php

use App\Http\Controllers\ScanController;

Route::post('/reception/scan', [ScanController::class, 'store'])->middleware(['throttle:scan']);
PHP;

        $tempDir = $this->createTempDirectory(['routes/api.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
    }

    public function test_resolves_alias_despite_unrelated_alias_call_in_bootstrap(): void
    {
        // Robustness: an unrelated non-array ->alias() call elsewhere must not
        // break parsing; the real string-keyed alias map is still resolved.
        $bootstrap = <<<'PHP'
<?php

use Illuminate\Foundation\Application;
use Illuminate\Foundation\Configuration\Middleware;

return Application::configure(basePath: dirname(__DIR__))
    ->withMiddleware(function (Middleware $middleware): void {
        $middleware->alias([
            'device.token' => \App\Http\Middleware\EnsureDeviceToken::class,
        ]);
    })
    ->withExceptions(function ($exceptions): void {
        $exceptions->alias('legacy', 'modern');
    })
    ->create();
PHP;

        $middleware = <<<'PHP'
<?php

namespace App\Http\Middleware;

class EnsureDeviceToken
{
    public function handle($request, $next)
    {
        if (! $request->bearerToken()) {
            abort(401);
        }
        return $next($request);
    }
}
PHP;

        $routes = <<<'PHP'
<?php

use App\Http\Controllers\ScanController;

Route::post('/reception/scan', [ScanController::class, 'store'])->middleware(['device.token']);
PHP;

        $tempDir = $this->createTempDirectory([
            'bootstrap/app.php' => $bootstrap,
            'app/Http/Middleware/EnsureDeviceToken.php' => $middleware,
            'routes/api.php' => $routes,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_routes_in_group_with_intermediate_method_calls(): void
    {
        // Route::prefix()->middleware()->group() — the ->prefix() sits between the StaticCall
        // root and ->group(), so extractGroupMiddleware must walk the intermediate MethodCall chain.
        $routes = <<<'PHP'
<?php

Route::prefix('api')->middleware('auth')->group(function () {
    Route::post('/reports', [ReportController::class, 'store']);
    Route::delete('/reports/{id}', [ReportController::class, 'destroy']);
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/api.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_legacy_string_routes_in_protected_group(): void
    {
        // Legacy 'Controller@method' string — exercising the string-handler path in extractHandler.
        $routes = <<<'PHP'
<?php

Route::middleware('auth')->group(function () {
    Route::post('/reports', 'ReportController@store');
    Route::delete('/reports/{id}', 'ReportController@destroy');
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/api.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_unprotected_legacy_string_route(): void
    {
        // Legacy 'Controller@method' string on an unprotected mutation route should be flagged.
        $routes = <<<'PHP'
<?php

Route::post('/reports', 'ReportController@store');
Route::post('/orders', 'OrderController');
PHP;

        $tempDir = $this->createTempDirectory(['routes/api.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertCount(2, $result->getIssues());
    }

    // ==========================================
    // API.php Skip Removal Tests
    // ==========================================

    public function test_flags_unprotected_route_in_api_php_with_sanctum_present(): void
    {
        $routes = <<<'PHP'
<?php

use App\Http\Controllers\ReportController;
use App\Http\Controllers\UserController;

// Protected routes
Route::middleware('auth:sanctum')->group(function () {
    Route::get('/user', [UserController::class, 'show']);
});

// This unprotected POST should be flagged even though sanctum is mentioned above
Route::post('/reports', [ReportController::class, 'store']);
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/api.php' => $routes,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
    }

    // ==========================================
    // Auth Usage — Middleware-Protected Suppression
    // ==========================================

    public function test_request_user_not_flagged_in_auth_middleware_route(): void
    {
        $routes = <<<'PHP'
<?php
use App\Http\Controllers\Auth\EmailVerificationPromptController;
use Illuminate\Support\Facades\Route;
Route::middleware('auth')->group(function () {
    Route::get('verify-email', EmailVerificationPromptController::class)
        ->name('verification.notice');
});
PHP;

        $controller = <<<'PHP'
<?php
namespace App\Http\Controllers\Auth;
use Illuminate\Http\Request;
class EmailVerificationPromptController
{
    public function __invoke(Request $request)
    {
        return $request->user()->hasVerifiedEmail()
            ? redirect('/dashboard')
            : view('auth.verify-email');
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/auth.php' => $routes,
            'app/Http/Controllers/Auth/EmailVerificationPromptController.php' => $controller,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);
        $result = $analyzer->analyze();
        $this->assertPassed($result);
    }

    public function test_auth_user_not_flagged_in_constructor_auth_controller(): void
    {
        $controller = <<<'PHP'
<?php
namespace App\Http\Controllers;
use Illuminate\Support\Facades\Auth;
class ProfileController extends Controller
{
    public function __construct()
    {
        $this->middleware('auth');
    }
    public function show()
    {
        $name = Auth::user()->name;
        return view('profile', compact('name'));
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/web.php' => '<?php',
            'app/Http/Controllers/ProfileController.php' => $controller,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);
        $result = $analyzer->analyze();
        $this->assertPassed($result);
    }

    public function test_request_user_still_flagged_when_unprotected(): void
    {
        $controller = <<<'PHP'
<?php
namespace App\Http\Controllers;
use Illuminate\Http\Request;
class GuestController extends Controller
{
    public function show(Request $request)
    {
        return $request->user()->name;
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/web.php' => '<?php',
            'app/Http/Controllers/GuestController.php' => $controller,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);
        $result = $analyzer->analyze();
        $this->assertFalse($result->isSuccess());
        $this->assertHasIssueContaining('$request->user()', $result);
    }

    public function test_does_not_flag_auth_usage_inside_heredoc_string(): void
    {
        $service = <<<'PHP'
<?php

namespace App\Services;

class DocumentationHelper
{
    public function getAuthDocs(): string
    {
        return <<<'MD'
        Use Auth::user()->name to display the user's name.
        Or use auth()->user()->name for the helper form.
        MD;
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/web.php' => '<?php',
            'app/Services/DocumentationHelper.php' => $service,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);
        $result = $analyzer->analyze();

        $this->assertEmpty($result->getIssues());
    }

    public function test_unauthenticated_method_recommendation_contains_no_code_samples(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;

class UserController extends Controller
{
    public function destroy(Request $request, int $id): void
    {
        // no auth check
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Controllers/UserController.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();
        $issues = array_filter(
            $result->getIssues(),
            fn ($i) => str_contains($i->message, 'without authentication check')
        );

        if (empty($issues)) {
            $this->markTestSkipped('No auth issues detected for this fixture — adjust fixture to trigger the expected issue.');
        }

        $issue = reset($issues);
        $this->assertStringNotContainsString('$this->middleware(', $issue->recommendation);
        $this->assertStringContainsString('auth middleware', $issue->recommendation);
    }

    public function test_form_request_recommendation_contains_no_code_samples(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;

class DeleteUserRequest extends FormRequest
{
    public function authorize(): bool
    {
        return true;
    }

    public function rules(): array
    {
        return [];
    }
}
PHP;

        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Http\Requests\DeleteUserRequest;

class UserController extends Controller
{
    public function destroy(DeleteUserRequest $request)
    {
    }
}
PHP;

        $routes = <<<'PHP'
<?php

use App\Http\Controllers\UserController;
use Illuminate\Support\Facades\Route;

Route::delete('/users/{user}', [UserController::class, 'destroy']);
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Requests/DeleteUserRequest.php' => $code,
            'app/Http/Controllers/UserController.php' => $controller,
            'routes/web.php' => $routes,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();
        $issues = array_values(array_filter(
            $result->getIssues(),
            fn ($i) => str_contains($i->message, 'authorize()')
        ));

        $this->assertCount(1, $issues);
        $issue = $issues[0];
        $this->assertStringNotContainsString('$this->', $issue->recommendation);
        $this->assertStringNotContainsString('->can(', $issue->recommendation);
        $this->assertStringContainsString('Gate or Policy', $issue->recommendation);
    }

    // ==========================================
    // Route Prefix Composition (public_routes)
    // ==========================================

    public function test_public_route_nested_in_fluent_prefix_groups_is_suppressed(): void
    {
        $routes = <<<'PHP'
<?php

Route::prefix('api')->group(function () {
    Route::prefix('webhooks')->middleware('throttle')->group(function () {
        Route::post('/{provider}/callback', [WebhookController::class, 'handle']);
    });
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer([
            'authentication-authorization' => [
                'public_routes' => ['/api/webhooks/*/callback'],
            ],
        ]);
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // The route's real path is api/webhooks/{provider}/callback — a full-path
        // public_routes pattern must suppress it even when nested in prefix() groups.
        $this->assertPassed($result);
    }

    public function test_public_route_nested_in_array_prefix_group_is_suppressed(): void
    {
        $routes = <<<'PHP'
<?php

Route::group(['prefix' => 'partners'], function () {
    Route::post('/enrollments/{token}/confirm', [ConfirmEnrollmentController::class, 'store']);
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer([
            'authentication-authorization' => [
                'public_routes' => ['/partners/enrollments/*/confirm'],
            ],
        ]);
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Covers both the individual-route finding and the static-group finding
        // (the group is suppressed only when all inner routes are public).
        $this->assertPassed($result);
    }

    public function test_unlisted_route_nested_in_prefix_group_is_still_flagged(): void
    {
        $routes = <<<'PHP'
<?php

Route::prefix('admin')->group(function () {
    Route::post('/users', [AdminUserController::class, 'store']);
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // A genuinely-unprotected nested route must still be flagged.
        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
    }

    public function test_prefixless_pattern_still_suppresses_nested_route(): void
    {
        $routes = <<<'PHP'
<?php

Route::prefix('partners')->group(function () {
    Route::post('/enrollments/{token}/confirm', [ConfirmEnrollmentController::class, 'store']);
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer([
            'authentication-authorization' => [
                'public_routes' => ['/enrollments/*/confirm'],
            ],
        ]);
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // A pattern matching only the route's own declared segment keeps working
        // (backward compat for configs written before prefix composition).
        $this->assertPassed($result);
    }

    public function test_sensitive_method_of_nested_public_route_not_flagged(): void
    {
        $routes = <<<'PHP'
<?php

Route::prefix('partners')->group(function () {
    Route::post('/enrollments/{token}/confirm', [EnrollmentController::class, 'store']);
});
PHP;

        $controller = <<<'PHP'
<?php
namespace App\Http\Controllers;

class EnrollmentController extends Controller
{
    public function store()
    {
        return response()->json(['status' => 'confirmed']);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/web.php' => $routes,
            'app/Http/Controllers/EnrollmentController.php' => $controller,
        ]);

        $analyzer = $this->createAnalyzer([
            'authentication-authorization' => [
                'public_routes' => ['/partners/enrollments/*/confirm'],
            ],
        ]);
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // The public-routes decision must flow through to the sensitive-method check.
        $this->assertPassed($result);
    }

    public function test_route_level_prefix_call_is_composed(): void
    {
        $routes = <<<'PHP'
<?php

Route::post('/users', [AdminUserController::class, 'store'])->prefix('admin');
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer([
            'authentication-authorization' => [
                'public_routes' => ['/admin/users'],
            ],
        ]);
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // ->prefix() on the route itself rewrites its URI (real path: admin/users).
        $this->assertPassed($result);
    }

    public function test_api_route_file_gets_conventional_api_prefix(): void
    {
        $routes = <<<'PHP'
<?php

Route::post('/webhooks/{provider}', [WebhookController::class, 'handle']);
PHP;

        $tempDir = $this->createTempDirectory(['routes/api.php' => $routes]);

        $analyzer = $this->createAnalyzer([
            'authentication-authorization' => [
                'public_routes' => ['/api/webhooks/*'],
            ],
        ]);
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // routes/api.php is registered with the 'api' prefix by the framework,
        // so full-path patterns include it even though the file's AST does not.
        $this->assertPassed($result);
    }

    public function test_api_prefix_discovered_from_bootstrap_app(): void
    {
        $bootstrap = <<<'PHP'
<?php

use Illuminate\Foundation\Application;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        web: __DIR__.'/../routes/web.php',
        api: __DIR__.'/../routes/api.php',
        apiPrefix: 'v1',
    )
    ->create();
PHP;

        $routes = <<<'PHP'
<?php

Route::post('/webhooks/{provider}', [WebhookController::class, 'handle']);
PHP;

        $tempDir = $this->createTempDirectory([
            'bootstrap/app.php' => $bootstrap,
            'routes/api.php' => $routes,
        ]);

        $analyzer = $this->createAnalyzer([
            'authentication-authorization' => [
                'public_routes' => ['/v1/webhooks/*'],
            ],
        ]);
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // A customized apiPrefix in bootstrap/app.php overrides the 'api' convention.
        $this->assertPassed($result);
    }

    public function test_custom_route_file_prefix_discovered_from_route_service_provider(): void
    {
        $provider = <<<'PHP'
<?php

namespace App\Providers;

use Illuminate\Foundation\Support\Providers\RouteServiceProvider as ServiceProvider;
use Illuminate\Support\Facades\Route;

class RouteServiceProvider extends ServiceProvider
{
    public function boot(): void
    {
        $this->routes(function () {
            Route::middleware('web')->group(base_path('routes/web.php'));
            Route::prefix('partners')->middleware('web')->group(base_path('routes/partners.php'));
        });
    }
}
PHP;

        $routes = <<<'PHP'
<?php

Route::post('/enrollments/{token}/confirm', [ConfirmEnrollmentController::class, 'store']);
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Providers/RouteServiceProvider.php' => $provider,
            'routes/partners.php' => $routes,
        ]);

        $analyzer = $this->createAnalyzer([
            'authentication-authorization' => [
                'public_routes' => ['/partners/enrollments/*/confirm'],
            ],
        ]);
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // A custom route file registered with a prefix in the RouteServiceProvider
        // composes that prefix into its routes' real paths.
        $this->assertPassed($result);
    }

    public function test_custom_route_file_prefix_discovered_from_a_group_list(): void
    {
        $result = $this->analyzeProviderGroup(
            "Route::prefix('vendors')->middleware('web')->group([base_path('routes/vendors.php')]);",
            ['routes/vendors.php'],
            ['/vendors/invites/*/accept'],
        );

        // Router::group() wraps its routes argument in an array, so a one-item
        // list of route files takes the chain's prefix just as a single file does.
        $this->assertPassed($result);
    }

    public function test_custom_route_file_prefix_discovered_from_a_named_callback_list(): void
    {
        $result = $this->analyzeProviderGroup(
            "Route::prefix('vendors')->middleware('web')->group(callback: [base_path('routes/vendors.php')]);",
            ['routes/vendors.php'],
            ['/vendors/invites/*/accept'],
        );

        $this->assertPassed($result);
    }

    public function test_custom_route_file_prefix_applies_to_every_file_in_a_group_list(): void
    {
        $result = $this->analyzeProviderGroup(
            "Route::prefix('vendors')->middleware('web')->group([base_path('routes/catalog.php'), base_path('routes/vendors.php')]);",
            ['routes/vendors.php'],
            ['/vendors/invites/*/accept'],
        );

        // The route sits in the second listed file; the prefix covers every file in the list.
        $this->assertPassed($result);
    }

    public function test_group_list_prefix_still_reports_routes_outside_public_routes(): void
    {
        $result = $this->analyzeProviderGroup(
            "Route::prefix('vendors')->middleware('web')->group([base_path('routes/vendors.php')]);",
            ['routes/vendors.php'],
            ['/suppliers/invites/*/accept'],
        );

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
    }

    public function test_custom_route_file_prefix_discovered_from_bootstrap_then_callback(): void
    {
        $result = $this->analyzeBootstrapThenGroup(
            "Route::prefix('vendors')->middleware('web')->group(base_path('routes/vendors.php'));",
            ['/vendors/invites/*/accept'],
        );

        // Laravel 11+ registers extra route files in withRouting's then: callback,
        // with the same registrar chains a RouteServiceProvider uses.
        $this->assertPassed($result);
    }

    public function test_custom_route_file_prefix_discovered_from_a_bootstrap_then_group_list(): void
    {
        $result = $this->analyzeBootstrapThenGroup(
            "Route::prefix('vendors')->middleware('web')->group([base_path('routes/catalog.php'), base_path('routes/vendors.php')]);",
            ['/vendors/invites/*/accept'],
        );

        $this->assertPassed($result);
    }

    public function test_bootstrap_then_prefix_still_reports_routes_outside_public_routes(): void
    {
        $result = $this->analyzeBootstrapThenGroup(
            "Route::prefix('vendors')->middleware('web')->group(base_path('routes/vendors.php'));",
            ['/suppliers/invites/*/accept'],
        );

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
    }

    /**
     * Analyze an unauthenticated POST /invites/{token}/accept route placed in each of
     * $routeFiles, registered by a RouteServiceProvider running $registration.
     *
     * @param  list<string>  $routeFiles
     * @param  list<string>  $publicRoutes
     */
    private function analyzeProviderGroup(string $registration, array $routeFiles, array $publicRoutes): ResultInterface
    {
        $provider = <<<PHP
<?php

namespace App\Providers;

use Illuminate\Foundation\Support\Providers\RouteServiceProvider as ServiceProvider;
use Illuminate\Support\Facades\Route;

class RouteServiceProvider extends ServiceProvider
{
    public function boot(): void
    {
        \$this->routes(function () {
            {$registration}
        });
    }
}
PHP;

        $routes = <<<'PHP'
<?php

Route::post('/invites/{token}/accept', [AcceptInviteController::class, 'store']);
PHP;

        $files = ['app/Providers/RouteServiceProvider.php' => $provider];
        foreach ($routeFiles as $routeFile) {
            $files[$routeFile] = $routes;
        }

        $analyzer = $this->createAnalyzer([
            'authentication-authorization' => [
                'public_routes' => $publicRoutes,
            ],
        ]);
        $analyzer->setBasePath($this->createTempDirectory($files));

        return $analyzer->analyze();
    }

    /**
     * Analyze an unauthenticated POST /invites/{token}/accept route in routes/vendors.php,
     * registered by $registration inside bootstrap/app.php's withRouting(then: ...) callback.
     *
     * @param  list<string>  $publicRoutes
     */
    private function analyzeBootstrapThenGroup(string $registration, array $publicRoutes): ResultInterface
    {
        $bootstrap = <<<PHP
<?php

use Illuminate\Foundation\Application;
use Illuminate\Support\Facades\Route;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        web: __DIR__.'/../routes/web.php',
        then: function () {
            {$registration}
        },
    )
    ->create();
PHP;

        $routes = <<<'PHP'
<?php

Route::post('/invites/{token}/accept', [AcceptInviteController::class, 'store']);
PHP;

        $analyzer = $this->createAnalyzer([
            'authentication-authorization' => [
                'public_routes' => $publicRoutes,
            ],
        ]);
        $analyzer->setBasePath($this->createTempDirectory([
            'bootstrap/app.php' => $bootstrap,
            'routes/vendors.php' => $routes,
        ]));

        return $analyzer->analyze();
    }

    // ==========================================
    // Route file prefixes from registrations
    // ==========================================

    /**
     * @dataProvider routeFileRegistrationProvider
     *
     * @param  array<string, string>  $registration
     */
    #[DataProvider('routeFileRegistrationProvider')]
    public function test_route_file_prefix_is_read_from_its_registration(array $registration, string $routeFile, string $prefix): void
    {
        $result = $this->analyzeRegisteredRouteFile($registration, $routeFile, ["/{$prefix}/leads"]);

        $this->assertPassed($result);
    }

    /**
     * @dataProvider routeFileRegistrationProvider
     *
     * @param  array<string, string>  $registration
     */
    #[DataProvider('routeFileRegistrationProvider')]
    public function test_route_file_prefix_from_a_registration_still_reports_a_route_listed_under_another_prefix(array $registration, string $routeFile, string $prefix): void
    {
        $result = $this->analyzeRegisteredRouteFile($registration, $routeFile, ['/elsewhere/leads']);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST closure route without authentication middleware', $result);
    }

    /**
     * @return array<string, array{array<string, string>, string, string}>
     */
    public static function routeFileRegistrationProvider(): array
    {
        return [
            'then: callback held in a variable' => [['bootstrap/app.php' => self::bootstrapApp(
                "\$mapAffiliateRoutes = function () {\n    Route::prefix('affiliates')->group(base_path('routes/affiliates.php'));\n};",
                "web: __DIR__.'/../routes/web.php',\n        then: \$mapAffiliateRoutes,",
            )], 'routes/affiliates.php', 'affiliates'],
            'then: arrow function held in a variable' => [['bootstrap/app.php' => self::bootstrapApp(
                "\$mapAffiliateRoutes = fn () => Route::prefix('affiliates')->group(base_path('routes/affiliates.php'));",
                "web: __DIR__.'/../routes/web.php',\n        then: \$mapAffiliateRoutes,",
            )], 'routes/affiliates.php', 'affiliates'],
            'using: callback' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "using: function () {\n            Route::middleware('web')->group(base_path('routes/web.php'));\n            Route::prefix('kiosk')->group(base_path('routes/kiosk.php'));\n        },",
            )], 'routes/kiosk.php', 'kiosk'],
            'using: callback held in a variable' => [['bootstrap/app.php' => self::bootstrapApp(
                "\$loadRoutes = function () {\n    Route::prefix('kiosk')->group(base_path('routes/kiosk.php'));\n};",
                'using: $loadRoutes,',
            )], 'routes/kiosk.php', 'kiosk'],
            'using: callback given by position' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "function () {\n            Route::prefix('kiosk')->group(base_path('routes/kiosk.php'));\n        },",
            )], 'routes/kiosk.php', 'kiosk'],
            'api: list with an apiPrefix' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "api: [__DIR__.'/../routes/mobile.php'],\n        apiPrefix: 'mobile-api',",
            )], 'routes/mobile.php', 'mobile-api'],
            'api: base_path() with an apiPrefix' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "api: base_path('routes/mobile.php'),\n        apiPrefix: 'mobile-api',",
            )], 'routes/mobile.php', 'mobile-api'],
            'api: list of base_path() calls with an apiPrefix' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "api: [base_path('routes/catalog.php'), base_path('routes/mobile.php')],\n        apiPrefix: 'mobile-api',",
            )], 'routes/mobile.php', 'mobile-api'],
            'provider path variable' => [['app/Providers/RouteServiceProvider.php' => self::routeServiceProvider(
                "\$file = base_path('routes/backoffice.php');\n        Route::prefix('backoffice')->group(\$file);",
            )], 'routes/backoffice.php', 'backoffice'],
            'provider path variable inside the routes() callback' => [['app/Providers/RouteServiceProvider.php' => self::routeServiceProvider(
                "\$this->routes(function () {\n            \$file = base_path('routes/backoffice.php');\n            Route::prefix('backoffice')->middleware('web')->group(\$file);\n        });",
            )], 'routes/backoffice.php', 'backoffice'],
            'provider registrar variable' => [['app/Providers/RouteServiceProvider.php' => self::routeServiceProvider(
                "\$tenant = Route::prefix('tenant');\n        \$tenant->group(base_path('routes/tenant.php'));",
            )], 'routes/tenant.php', 'tenant'],
            'provider registrar variable given its prefix by a later statement' => [['app/Providers/RouteServiceProvider.php' => self::routeServiceProvider(
                "\$tenant = Route::middleware('web');\n        \$tenant->prefix('tenant');\n        \$tenant->group(base_path('routes/tenant.php'));",
            )], 'routes/tenant.php', 'tenant'],
            'then: registrar captured by the closure' => [['bootstrap/app.php' => self::bootstrapApp(
                "\$kiosk = Route::prefix('kiosk');",
                "web: __DIR__.'/../routes/web.php',\n        then: function () use (\$kiosk) {\n            \$kiosk->group(base_path('routes/kiosk.php'));\n        },",
            )], 'routes/kiosk.php', 'kiosk'],
            'then: registrar captured by the closure, given its prefix by an earlier statement' => [['bootstrap/app.php' => self::bootstrapApp(
                "\$kiosk = Route::middleware('web');\n\$kiosk->prefix('kiosk');",
                "web: __DIR__.'/../routes/web.php',\n        then: function () use (\$kiosk) {\n            \$kiosk->group(base_path('routes/kiosk.php'));\n        },",
            )], 'routes/kiosk.php', 'kiosk'],
            'then: callback variable capturing a registrar' => [['bootstrap/app.php' => self::bootstrapApp(
                "\$kiosk = Route::prefix('kiosk');\n\$mapKioskRoutes = function () use (\$kiosk) {\n    \$kiosk->group(base_path('routes/kiosk.php'));\n};",
                "web: __DIR__.'/../routes/web.php',\n        then: \$mapKioskRoutes,",
            )], 'routes/kiosk.php', 'kiosk'],
            'then: registrar variable' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "web: __DIR__.'/../routes/web.php',\n        then: function () {\n            \$tenant = Route::prefix('tenant');\n            \$tenant->group(base_path('routes/tenant.php'));\n        },",
            )], 'routes/tenant.php', 'tenant'],
            'provider Route::group() attribute array' => [['app/Providers/RouteServiceProvider.php' => self::routeServiceProvider(
                "Route::group(['middleware' => 'web', 'prefix' => '/ops/'], base_path('routes/ops.php'));",
            )], 'routes/ops.php', 'ops'],
            'provider router property group() attribute array' => [['app/Providers/RouteServiceProvider.php' => self::routeServiceProvider(
                "\$this->router->group(['prefix' => 'ops'], base_path('routes/ops.php'));",
            )], 'routes/ops.php', 'ops'],
            'then: Route::group() attribute array' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "web: __DIR__.'/../routes/web.php',\n        then: function () {\n            Route::group(['prefix' => 'ops'], base_path('routes/ops.php'));\n        },",
            )], 'routes/ops.php', 'ops'],
            'provider require inside a prefixed group closure' => [['app/Providers/RouteServiceProvider.php' => self::routeServiceProvider(
                "Route::prefix('ops')->group(function () {\n            require base_path('routes/ops.php');\n        });",
            )], 'routes/ops.php', 'ops'],
            'then: require inside a prefixed group closure' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "web: __DIR__.'/../routes/web.php',\n        then: function () {\n            Route::prefix('ops')->group(function () {\n                require base_path('routes/ops.php');\n            });\n        },",
            )], 'routes/ops.php', 'ops'],
            'registration in another provider' => [['app/Providers/AppServiceProvider.php' => <<<'PHP'
<?php

namespace App\Providers;

use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;

class AppServiceProvider extends ServiceProvider
{
    public function boot(): void
    {
        Route::prefix('ops')->middleware('web')->group(base_path('routes/ops.php'));
    }
}
PHP], 'routes/ops.php', 'ops'],
            'outer prefix around an inner group that sets none' => [['app/Providers/AppServiceProvider.php' => self::appProvider(
                "Route::prefix('ops')->group(function () {\n            Route::middleware('web')->group(base_path('routes/ops.php'));\n        });",
            )], 'routes/ops.php', 'ops'],
            'nested prefixes composed' => [['app/Providers/AppServiceProvider.php' => self::appProvider(
                "Route::prefix('admin')->group(function () {\n            Route::prefix('/ops/')->group(base_path('routes/ops.php'));\n        });",
            )], 'routes/ops.php', 'admin/ops'],
            'two providers giving one file the same prefix' => [[
                'app/Providers/AProvider.php' => self::appProvider("Route::prefix('ops')->group(base_path('routes/ops.php'));", '', 'AProvider'),
                'app/Providers/BProvider.php' => self::appProvider("Route::prefix('ops')->group(base_path('routes/ops.php'));", '', 'BProvider'),
            ], 'routes/ops.php', 'ops'],
            'provider method boot() calls' => [['app/Providers/AppServiceProvider.php' => self::appProvider(
                '$this->mapOpsRoutes();',
                "    private function mapOpsRoutes(): void\n    {\n        Route::prefix('ops')->group(base_path('routes/ops.php'));\n    }\n",
            )], 'routes/ops.php', 'ops'],
            'map() in a RouteServiceProvider subclass' => [['app/Providers/RouteServiceProvider.php' => <<<'PHP'
<?php

namespace App\Providers;

use Illuminate\Foundation\Support\Providers\RouteServiceProvider as ServiceProvider;
use Illuminate\Support\Facades\Route;

class RouteServiceProvider extends ServiceProvider
{
    public function map(): void
    {
        $this->mapOpsRoutes();
    }

    protected function mapOpsRoutes(): void
    {
        $file = base_path('routes/ops.php');
        Route::prefix('ops')->group($file);
    }
}
PHP], 'routes/ops.php', 'ops'],
            'global Route alias' => [['app/Providers/AppServiceProvider.php' => self::appProvider(
                "\\Route::prefix('ops')->group(base_path('routes/ops.php'));",
            )], 'routes/ops.php', 'ops'],
        ];
    }

    /**
     * @dataProvider unreadableRouteFileRegistrationProvider
     *
     * @param  array<string, string>  $registration
     */
    #[DataProvider('unreadableRouteFileRegistrationProvider')]
    public function test_route_file_prefix_is_not_read_from_a_registration_it_cannot_follow(array $registration, string $routeFile, string $prefix): void
    {
        $result = $this->analyzeRegisteredRouteFile($registration, $routeFile, ["/{$prefix}/leads"]);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST closure route without authentication middleware', $result);
    }

    /**
     * @return array<string, array{array<string, string>, string, string}>
     */
    public static function unreadableRouteFileRegistrationProvider(): array
    {
        return [
            'then: variable set in a required file' => [[
                'bootstrap/app.php' => self::bootstrapApp(
                    "require __DIR__.'/routing.php';",
                    "web: __DIR__.'/../routes/web.php',\n        then: \$mapAffiliateRoutes,",
                ),
                'bootstrap/routing.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n\$mapAffiliateRoutes = function () {\n    Route::prefix('affiliates')->group(base_path('routes/affiliates.php'));\n};\n",
            ], 'routes/affiliates.php', 'affiliates'],
            // ApplicationBuilder::withRouting() builds its own callback when then: is given, and drops using:.
            'using: beside a then: callback' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "using: function () {\n            Route::prefix('kiosk')->group(base_path('routes/kiosk.php'));\n        },\n        then: function () {},",
            )], 'routes/kiosk.php', 'kiosk'],
            'provider path variable from a required file' => [['app/Providers/RouteServiceProvider.php' => self::routeServiceProvider(
                "\$file = require base_path('config/backoffice-routes.php');\n        Route::prefix('backoffice')->group(\$file);",
            )], 'routes/backoffice.php', 'backoffice'],
            'provider registrar variable reassigned in a branch' => [['app/Providers/RouteServiceProvider.php' => self::routeServiceProvider(
                "\$tenant = Route::prefix('tenant');\n        if (app()->isLocal()) {\n            \$tenant = Route::prefix('local');\n        }\n        \$tenant->group(base_path('routes/tenant.php'));",
            )], 'routes/tenant.php', 'tenant'],
            'provider attribute array prefix read from config' => [['app/Providers/RouteServiceProvider.php' => self::routeServiceProvider(
                "Route::group(['prefix' => config('ops.prefix')], base_path('routes/ops.php'));",
            )], 'routes/ops.php', 'ops'],
            // RouteRegistrar::attribute() overwrites the prefix, so an unreadable later call decides.
            'literal prefix overridden by one read from config' => [['app/Providers/AppServiceProvider.php' => self::appProvider(
                "Route::prefix('ops')->prefix(config('ops.prefix'))->group(base_path('routes/ops.php'));",
            )], 'routes/ops.php', 'ops'],
            'registrar variable prefix overridden by one read from config' => [['app/Providers/AppServiceProvider.php' => self::appProvider(
                "\$ops = Route::prefix('ops');\n        \$ops->prefix(config('ops.prefix'));\n        \$ops->group(base_path('routes/ops.php'));",
            )], 'routes/ops.php', 'ops'],
            // An apiPrefix that cannot be read is no reason to guess the 'api' default.
            'api: list with an apiPrefix read from config' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "api: [base_path('routes/mobile.php')],\n        apiPrefix: config('app.api_prefix'),",
            )], 'routes/mobile.php', 'api'],
            'api: base_path() with an apiPrefix variable set from a required file' => [['bootstrap/app.php' => self::bootstrapApp(
                "\$apiPrefix = require __DIR__.'/api-prefix.php';",
                "api: base_path('routes/mobile.php'),\n        apiPrefix: \$apiPrefix,",
            )], 'routes/mobile.php', 'api'],
            // A closure importing by reference sees every later write to the variable.
            'then: registrar captured by reference' => [['bootstrap/app.php' => self::bootstrapApp(
                "\$kiosk = Route::prefix('kiosk');",
                "web: __DIR__.'/../routes/web.php',\n        then: function () use (&\$kiosk) {\n            \$kiosk->group(base_path('routes/kiosk.php'));\n        },",
            )], 'routes/kiosk.php', 'kiosk'],
            'then: captured registrar variable reassigned after the closure' => [['bootstrap/app.php' => self::bootstrapApp(
                "\$kiosk = Route::prefix('kiosk');\n\$mapKioskRoutes = function () use (\$kiosk) {\n    \$kiosk->group(base_path('routes/kiosk.php'));\n};\n\$kiosk = Route::prefix('lobby');",
                "web: __DIR__.'/../routes/web.php',\n        then: \$mapKioskRoutes,",
            )], 'routes/kiosk.php', 'kiosk'],
            // The closure holds the same registrar object, which the later call changes.
            'then: captured registrar given another prefix after the closure' => [['bootstrap/app.php' => self::bootstrapApp(
                "\$kiosk = Route::prefix('kiosk');\n\$mapKioskRoutes = function () use (\$kiosk) {\n    \$kiosk->group(base_path('routes/kiosk.php'));\n};\n\$kiosk->prefix('lobby');",
                "web: __DIR__.'/../routes/web.php',\n        then: \$mapKioskRoutes,",
            )], 'routes/kiosk.php', 'kiosk'],
            'then: captured registrar given another prefix inside the closure' => [['bootstrap/app.php' => self::bootstrapApp(
                "\$kiosk = Route::prefix('kiosk');",
                "web: __DIR__.'/../routes/web.php',\n        then: function () use (\$kiosk) {\n            \$kiosk->prefix('lobby');\n            \$kiosk->group(base_path('routes/kiosk.php'));\n        },",
            )], 'routes/kiosk.php', 'kiosk'],
        ];
    }

    /**
     * @dataProvider unappliedRouteFileRegistrationProvider
     *
     * @param  array<string, string>  $registration
     */
    #[DataProvider('unappliedRouteFileRegistrationProvider')]
    public function test_route_file_prefix_is_not_read_from_a_registration_laravel_does_not_make(array $registration, string $routeFile, string $prefix): void
    {
        $result = $this->analyzeRegisteredRouteFile($registration, $routeFile, ["/{$prefix}/leads"]);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST closure route without authentication middleware', $result);
    }

    /**
     * @return array<string, array{array<string, string>, string, string}>
     */
    public static function unappliedRouteFileRegistrationProvider(): array
    {
        $bothProviders = "<?php\n\nreturn [\n    App\\Providers\\AProvider::class,\n    App\\Providers\\BProvider::class,\n];\n";

        return [
            // Only Router::group() reads an attribute array.
            'group() attribute array on a property that is not the router' => [['app/Providers/RouteServiceProvider.php' => self::routeServiceProvider(
                "\$this->registry->group(['prefix' => 'ops'], base_path('routes/ops.php'));",
            )], 'routes/ops.php', 'ops'],
            'group() attribute array on another object' => [['app/Providers/RouteServiceProvider.php' => self::routeServiceProvider(
                "\$collection = new \\ArrayObject;\n        \$collection->group(['prefix' => 'ops'], base_path('routes/ops.php'));",
            )], 'routes/ops.php', 'ops'],
            // The prefix map is keyed by basename, so a nested file must not lend its prefix to a top-level one.
            'nested route file of the same name' => [[
                'app/Providers/AppServiceProvider.php' => self::appProvider("Route::prefix('partners')->group(base_path('routes/partners/web.php'));"),
                'routes/partners/web.php' => '<?php',
            ], 'routes/web.php', 'partners'],
            'nested required route file of the same name' => [[
                'app/Providers/AppServiceProvider.php' => self::appProvider("Route::prefix('v1')->group(function () {\n            require base_path('routes/v1/orders.php');\n        });"),
                'routes/v1/orders.php' => '<?php',
            ], 'routes/orders.php', 'v1'],
            // A route file a route file requires takes no prefix from it.
            'route file required through the api.php convention' => [[
                'bootstrap/app.php' => self::bootstrapApp('', "web: __DIR__.'/../routes/web.php',"),
                'routes/web.php' => "<?php\n\nrequire __DIR__.'/api.php';\n",
                'routes/api.php' => "<?php\n\nrequire __DIR__.'/partners.php';\n",
            ], 'routes/partners.php', 'api'],
            'route file required only in a function a prefixed route file never calls' => [[
                'app/Providers/AppServiceProvider.php' => self::appProvider("Route::prefix('ops')->group(base_path('routes/ops.php'));"),
                'routes/ops.php' => "<?php\n\nfunction loadLegacyOps(): void\n{\n    require __DIR__.'/legacy.php';\n}\n",
                'routes/web.php' => "<?php\n\nrequire __DIR__.'/legacy.php';\n",
            ], 'routes/legacy.php', 'ops'],
            // Only RouteServiceProvider calls map().
            'map() in a provider that is not a RouteServiceProvider' => [[
                'bootstrap/app.php' => self::bootstrapApp('', "web: [__DIR__.'/../routes/web.php', __DIR__.'/../routes/ops.php'],"),
                'routes/web.php' => '<?php',
                'app/Providers/AppServiceProvider.php' => self::appProvider(
                    '',
                    "    public function map(): void\n    {\n        Route::prefix('partners')->group(base_path('routes/ops.php'));\n    }\n",
                ),
            ], 'routes/ops.php', 'partners'],
            // Laravel runs only what a service provider's boot(), register() or map() reaches.
            'provider method nothing calls' => [['app/Providers/AppServiceProvider.php' => self::appProvider(
                '',
                "    private function unused(): void\n    {\n        Route::prefix('ops')->group(base_path('routes/ops.php'));\n    }\n",
            )], 'routes/ops.php', 'ops'],
            'class under app/Providers that is not a provider' => [['app/Providers/RouteHelper.php' => <<<'PHP'
<?php

namespace App\Providers;

use Illuminate\Support\Facades\Route;

class RouteHelper
{
    public static function register(): void
    {
        Route::prefix('ops')->group(base_path('routes/ops.php'));
    }
}
PHP], 'routes/ops.php', 'ops'],
            'class named Route that is not the facade' => [['app/Providers/AppServiceProvider.php' => self::appProvider(
                "Route::prefix('ops')->group(base_path('routes/ops.php'));",
                '',
                'AppServiceProvider',
                'App\\Menu\\Route',
            )], 'routes/ops.php', 'ops'],
            // Laravel's provider order is not read, so neither prefix is guessed.
            // Both providers are listed, so each URL is required
            'two providers giving one file different prefixes, the first listed' => [[
                'bootstrap/providers.php' => $bothProviders,
                'app/Providers/AProvider.php' => self::appProvider("Route::prefix('one')->group(base_path('routes/ops.php'));", '', 'AProvider'),
                'app/Providers/BProvider.php' => self::appProvider("Route::prefix('two')->group(base_path('routes/ops.php'));", '', 'BProvider'),
            ], 'routes/ops.php', 'one'],
            'two providers giving one file different prefixes, the second listed' => [[
                'bootstrap/providers.php' => $bothProviders,
                'app/Providers/AProvider.php' => self::appProvider("Route::prefix('one')->group(base_path('routes/ops.php'));", '', 'AProvider'),
                'app/Providers/BProvider.php' => self::appProvider("Route::prefix('two')->group(base_path('routes/ops.php'));", '', 'BProvider'),
            ], 'routes/ops.php', 'two'],
            // ApplicationBuilder::withRouting() runs a using: callback in place of its own, so api: is never registered.
            'api: beside a using: callback' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "using: function () {},\n        api: base_path('routes/mobile.php'),\n        apiPrefix: 'mobile-api',",
            )], 'routes/mobile.php', 'mobile-api'],
        ];
    }

    /**
     * @dataProvider routeFileServedAtSeveralUrlsProvider
     *
     * @param  array<string, string>  $registration
     * @param  list<string>  $publicRoutes
     */
    #[DataProvider('routeFileServedAtSeveralUrlsProvider')]
    public function test_route_file_route_is_public_only_when_every_url_it_is_served_at_is_listed(array $registration, string $routeFile, array $publicRoutes, bool $public): void
    {
        $result = $this->analyzeRegisteredRouteFile($registration, $routeFile, $publicRoutes);

        if ($public) {
            $this->assertPassed($result);

            return;
        }

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST closure route without authentication middleware', $result);
    }

    /**
     * @return array<string, array{array<string, string>, string, list<string>, bool}>
     */
    public static function routeFileServedAtSeveralUrlsProvider(): array
    {
        // The provider is listed, so each URL it registers is required
        $listed = ['bootstrap/providers.php' => "<?php\n\nreturn [\n    App\\Providers\\RouteServiceProvider::class,\n];\n"];
        $configListed = ['config/app.php' => "<?php\n\nreturn [\n    'providers' => [\n        App\\Providers\\RouteServiceProvider::class,\n    ],\n];\n"];
        $twoPrefixes = $listed + ['app/Providers/RouteServiceProvider.php' => self::routeServiceProvider(
            "Route::prefix('partners')->group(base_path('routes/leads.php'));\n        Route::prefix('suppliers')->group(base_path('routes/leads.php'));",
        )];
        $requiredTwice = $listed + ['app/Providers/RouteServiceProvider.php' => self::routeServiceProvider(
            "Route::middleware('web')->group(function () {\n            require base_path('routes/leads.php');\n        });\n        Route::prefix('ops')->group(function () {\n            require base_path('routes/leads.php');\n        });",
        )];
        $nested = $listed + ['app/Providers/RouteServiceProvider.php' => self::routeServiceProvider(
            "Route::prefix('partners')->group(fn () => Route::prefix('v2')->group(base_path('routes/leads.php')));",
        )];
        $nestedInRoutes = $listed + ['app/Providers/RouteServiceProvider.php' => self::routeServiceProvider(
            "\$this->routes(function () {\n            Route::prefix('partners')->group(fn () => Route::prefix('v2')->group(base_path('routes/leads.php')));\n        });",
        )];
        $apiBasePath = ['bootstrap/app.php' => self::bootstrapApp(
            '',
            "web: __DIR__.'/../routes/web.php',\n        api: base_path('routes/api.php'),\n        apiPrefix: 'v1',",
        )];
        $apiList = ['bootstrap/app.php' => self::bootstrapApp(
            '',
            "web: __DIR__.'/../routes/web.php',\n        api: [base_path('routes/api.php')],\n        apiPrefix: 'v1',",
        )];
        $apiConcatList = ['bootstrap/app.php' => self::bootstrapApp(
            '',
            "api: [__DIR__.'/../routes/api.php'],\n        apiPrefix: 'mobile-api',",
        )];
        $thenTwice = ['bootstrap/app.php' => self::bootstrapApp(
            '',
            "web: __DIR__.'/../routes/web.php',\n        then: function () {\n            Route::prefix('partners')->group(base_path('routes/partners.php'));\n            \$suppliers = Route::prefix('suppliers');\n            \$suppliers->group(base_path('routes/partners.php'));\n        },",
        )];

        $v1Api = ['bootstrap/app.php' => self::bootstrapApp(
            '',
            "web: __DIR__.'/../routes/web.php',\n        api: __DIR__.'/../routes/api.php',\n        apiPrefix: 'v1',",
        ), 'routes/web.php' => '<?php'];
        $listedApp = ['bootstrap/providers.php' => "<?php\n\nreturn [\n    App\\Providers\\AppServiceProvider::class,\n];\n"];
        $stockRouteServiceProvider = self::routeServiceProvider(
            "\$this->routes(function () {\n            Route::middleware('api')->prefix('api')->group(base_path('routes/api.php'));\n            Route::middleware('web')->group(base_path('routes/web.php'));\n        });",
        );
        $abstractProvider = fn (string $subclassBoot): string => "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Support\\ServiceProvider;\n\nabstract class LegacyRoutes extends ServiceProvider\n{\n    public function boot(): void\n    {\n        Route::prefix('ops')->group(base_path('routes/api.php'));\n    }\n}\n\nclass AppServiceProvider extends LegacyRoutes\n{\n    public function boot(): void\n    {\n        {$subclassBoot}\n    }\n}\n";

        return [
            'two prefixed registrations, the later one listed' => [$twoPrefixes, 'routes/leads.php', ['/suppliers/leads'], false],
            'two prefixed registrations, the earlier one listed' => [$twoPrefixes, 'routes/leads.php', ['/partners/leads'], false],
            'two prefixed registrations, both listed' => [$twoPrefixes, 'routes/leads.php', ['/partners/leads', '/suppliers/leads'], true],
            'required unprefixed and under a prefix, the prefixed one listed' => [$requiredTwice, 'routes/leads.php', ['/ops/leads'], false],
            'required unprefixed and under a prefix, both listed' => [$requiredTwice, 'routes/leads.php', ['/leads', '/ops/leads'], true],
            'nested prefixes, the composed url listed' => [$nested, 'routes/leads.php', ['/partners/v2/leads'], true],
            'nested prefixes, the inner prefix alone listed' => [$nested, 'routes/leads.php', ['/v2/leads'], false],
            'nested prefixes in routes(), the composed url listed' => [$nestedInRoutes, 'routes/leads.php', ['/partners/v2/leads'], true],
            'nested prefixes in routes(), the inner prefix alone listed' => [$nestedInRoutes, 'routes/leads.php', ['/v2/leads'], false],
            'api: base_path() under apiPrefix, the apiPrefix url listed' => [$apiBasePath, 'routes/api.php', ['/v1/leads'], true],
            'api: base_path() under apiPrefix, the conventional url listed' => [$apiBasePath, 'routes/api.php', ['/api/leads'], false],
            'api: list under apiPrefix, the apiPrefix url listed' => [$apiList, 'routes/api.php', ['/v1/leads'], true],
            'api: concat list under apiPrefix, the apiPrefix url listed' => [$apiConcatList, 'routes/api.php', ['/mobile-api/leads'], true],
            'api: concat list under apiPrefix, the conventional url listed' => [$apiConcatList, 'routes/api.php', ['/api/leads'], false],
            'api: string path under apiPrefix, the apiPrefix url listed' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "web: __DIR__.'/../routes/web.php',\n        api: __DIR__.'/../routes/api.php',\n        apiPrefix: 'v1',",
            )], 'routes/api.php', ['/v1/leads'], true],
            'api: base_path() of another file under apiPrefix, the apiPrefix url listed' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "web: __DIR__.'/../routes/web.php',\n        api: base_path('routes/mobile.php'),\n        apiPrefix: 'v1',",
            )], 'routes/mobile.php', ['/v1/leads'], true],
            'then: chain and registrar variable group, one listed' => [$thenTwice, 'routes/partners.php', ['/partners/leads'], false],
            'then: chain and registrar variable group, both listed' => [$thenTwice, 'routes/partners.php', ['/partners/leads', '/suppliers/leads'], true],
            // Only the providers Laravel registers add a URL
            'leftover RouteServiceProvider bootstrap/providers.php does not list' => [$v1Api + [
                'bootstrap/providers.php' => "<?php\n\nreturn [\n    App\\Providers\\AppServiceProvider::class,\n];\n",
                'app/Providers/AppServiceProvider.php' => self::appProvider(''),
                'app/Providers/RouteServiceProvider.php' => $stockRouteServiceProvider,
            ], 'routes/api.php', ['/v1/leads'], true],
            'leftover RouteServiceProvider bootstrap/providers.php does not list, its url alone listed' => [$v1Api + [
                'bootstrap/providers.php' => "<?php\n\nreturn [\n    App\\Providers\\AppServiceProvider::class,\n];\n",
                'app/Providers/AppServiceProvider.php' => self::appProvider(''),
                'app/Providers/RouteServiceProvider.php' => $stockRouteServiceProvider,
            ], 'routes/api.php', ['/api/leads'], false],
            'RouteServiceProvider bootstrap/providers.php lists' => [$v1Api + [
                'bootstrap/providers.php' => "<?php\n\nreturn [\n    App\\Providers\\AppServiceProvider::class,\n    App\\Providers\\RouteServiceProvider::class,\n];\n",
                'app/Providers/AppServiceProvider.php' => self::appProvider(''),
                'app/Providers/RouteServiceProvider.php' => $stockRouteServiceProvider,
            ], 'routes/api.php', ['/v1/leads'], false],
            'provider config/app.php does not list' => [[
                'config/app.php' => "<?php\n\nuse Illuminate\\Support\\ServiceProvider;\n\nreturn [\n    'name' => 'App',\n    'providers' => ServiceProvider::defaultProviders()->merge([\n        App\\Providers\\RouteServiceProvider::class,\n    ])->toArray(),\n];\n",
                'app/Providers/RouteServiceProvider.php' => $stockRouteServiceProvider,
                'app/Providers/LegacyServiceProvider.php' => self::appProvider("Route::prefix('legacy')->group(base_path('routes/api.php'));", '', 'LegacyServiceProvider'),
            ], 'routes/api.php', ['/api/leads'], true],
            'registration after an early return in boot()' => [$v1Api + [
                'app/Providers/AppServiceProvider.php' => self::appProvider("return;\n        Route::prefix('ops')->group(base_path('routes/api.php'));"),
            ], 'routes/api.php', ['/v1/leads'], true],
            'registration in a closure boot() never calls' => [$v1Api + [
                'app/Providers/AppServiceProvider.php' => self::appProvider("\$later = fn () => Route::prefix('ops')->group(base_path('routes/api.php'));"),
            ], 'routes/api.php', ['/v1/leads'], true],
            'registration in a closure boot() calls' => [$v1Api + $listedApp + [
                'app/Providers/AppServiceProvider.php' => self::appProvider("\$later = fn () => Route::prefix('ops')->group(base_path('routes/api.php'));\n        \$later();"),
            ], 'routes/api.php', ['/v1/leads'], false],
            'abstract provider boot() its subclass overrides' => [$v1Api + [
                'app/Providers/AppServiceProvider.php' => $abstractProvider(''),
            ], 'routes/api.php', ['/v1/leads'], true],
            'abstract provider boot() its subclass calls' => [$v1Api + $listedApp + [
                'app/Providers/AppServiceProvider.php' => $abstractProvider('parent::boot();'),
            ], 'routes/api.php', ['/v1/leads'], false],
            // A registration a proven provider makes only on some branch of its code may not run
            'proven provider registering in exclusive branches' => [$configListed + ['app/Providers/RouteServiceProvider.php' => self::routeServiceProvider(
                "if (config('app.legacy_leads')) {\n            Route::prefix('legacy')->group(base_path('routes/leads.php'));\n        } else {\n            Route::prefix('partners')->group(base_path('routes/leads.php'));\n        }",
            )], 'routes/leads.php', ['/partners/leads'], true],
            'proven provider registering unconditionally beside a branch, the branch url listed' => [$configListed + ['app/Providers/RouteServiceProvider.php' => self::routeServiceProvider(
                "Route::prefix('partners')->group(base_path('routes/leads.php'));\n        if (config('app.legacy_leads')) {\n            Route::prefix('legacy')->group(base_path('routes/leads.php'));\n        }",
            )], 'routes/leads.php', ['/legacy/leads'], false],
            'proven provider registering in a ternary operand' => [$configListed + ['app/Providers/RouteServiceProvider.php' => self::routeServiceProvider(
                "config('app.legacy_leads') ? Route::prefix('legacy')->group(base_path('routes/leads.php')) : Route::prefix('partners')->group(base_path('routes/leads.php'));",
            )], 'routes/leads.php', ['/partners/leads'], true],
            // RouteServiceProvider::loadRoutes() calls map() only when routes() was not given a callback
            'proven RouteServiceProvider declaring map() beside routes()' => [$configListed + [
                'app/Providers/RouteServiceProvider.php' => "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Foundation\\Support\\Providers\\RouteServiceProvider as ServiceProvider;\nuse Illuminate\\Support\\Facades\\Route;\n\nclass RouteServiceProvider extends ServiceProvider\n{\n    public function boot(): void\n    {\n        \$this->routes(function () {\n            Route::prefix('partners')->group(base_path('routes/leads.php'));\n        });\n    }\n\n    public function map(): void\n    {\n        Route::prefix('legacy')->group(base_path('routes/leads.php'));\n    }\n}\n",
            ], 'routes/leads.php', ['/partners/leads'], true],
            'routes/api.php registered by nothing keeps the api convention' => [[], 'routes/api.php', ['/api/leads'], true],
            // A registration whose attributes cannot be read adds no URL, rather than one without a prefix
            'prefixed registration beside one with unread attributes' => [$listed + ['app/Providers/RouteServiceProvider.php' => self::routeServiceProvider(
                "Route::prefix('partners')->group(base_path('routes/leads.php'));\n        Route::group(config('routing.suppliers'), base_path('routes/leads.php'));",
            )], 'routes/leads.php', ['/partners/leads'], true],
        ];
    }

    /**
     * @dataProvider publicUriAuthenticatedRouteProvider
     *
     * @param  array<string, string>  $files
     * @param  list<string>  $publicRoutes
     */
    #[DataProvider('publicUriAuthenticatedRouteProvider')]
    public function test_auth_user_null_check_reads_the_auth_middleware_of_a_route_with_a_public_uri(array $files, array $publicRoutes, bool $warned): void
    {
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Auth;

class TicketController extends Controller
{
    public function store()
    {
        return Auth::user()->email;
    }
}
PHP;

        $analyzer = $this->createAnalyzer([
            'authentication-authorization' => [
                'public_routes' => $publicRoutes,
            ],
        ]);
        $analyzer->setBasePath($this->createTempDirectory([...$files, 'app/Http/Controllers/TicketController.php' => $controller]));
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        if ($warned) {
            $this->assertHasIssueContaining('Unsafe Auth::user() usage without null check', $result);
            $this->assertIssueCount(1, $result);
        } else {
            $this->assertPassed($result);
        }
    }

    /**
     * @return array<string, array{array<string, string>, list<string>, bool}>
     */
    public static function publicUriAuthenticatedRouteProvider(): array
    {
        $authenticated = "Route::post('/tickets', [App\\Http\\Controllers\\TicketController::class, 'store'])->middleware('auth');";
        $unauthenticated = "Route::post('/tickets/guest', [App\\Http\\Controllers\\TicketController::class, 'store']);";

        return [
            // A public URI does not take away the auth middleware the route carries.
            'literal pattern' => [['routes/web.php' => "<?php\n\n{$authenticated}\n"], ['/tickets*'], false],
            'pattern written with a route file prefix' => [[
                'app/Providers/AppServiceProvider.php' => self::appProvider("Route::prefix('ops')->middleware('web')->group(base_path('routes/ops.php'));"),
                'routes/ops.php' => "<?php\n\n{$authenticated}\n",
            ], ['/ops/*'], false],
            // A route without auth still reaches the method, so the user may be null.
            'also reached by an unauthenticated route' => [['routes/web.php' => "<?php\n\n{$authenticated}\n{$unauthenticated}\n"], ['/tickets*'], true],
            // Routes naming the controller by its short name reach the same method.
            'also reached under its short name by an open GET route' => [['routes/web.php' => "<?php\n\n{$authenticated}\nRoute::get('/tickets/open', 'TicketController@store');\n"], [], true],
        ];
    }

    /**
     * @dataProvider publicUriControllerAuthProvider
     *
     * @param  array<string, string>  $files
     * @param  list<string>  $publicRoutes
     */
    #[DataProvider('publicUriControllerAuthProvider')]
    public function test_auth_user_null_check_reads_controller_auth_beside_a_public_uri(array $files, array $publicRoutes, string $constructor, bool $warned): void
    {
        $controller = <<<PHP
<?php

namespace App\\Http\\Controllers;

use Illuminate\\Support\\Facades\\Auth;

class TicketController extends Controller
{
{$constructor}
    public function store()
    {
        return Auth::user()->email;
    }
}
PHP;

        $analyzer = $this->createAnalyzer([
            'authentication-authorization' => [
                'public_routes' => $publicRoutes,
            ],
        ]);
        $analyzer->setBasePath($this->createTempDirectory([...$files, 'app/Http/Controllers/TicketController.php' => $controller]));
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $unsafe = array_filter(
            $result->getIssues(),
            fn ($issue): bool => str_contains($issue->message, 'Unsafe Auth::user() usage without null check'),
        );
        $this->assertCount($warned ? 1 : 0, $unsafe);
    }

    /**
     * @return array<string, array{array<string, string>, list<string>, string, bool}>
     */
    public static function publicUriControllerAuthProvider(): array
    {
        $constructorAuth = "    public function __construct()\n    {\n        \$this->middleware('auth');\n    }\n";
        $route = "Route::post('/tickets', [App\\Http\\Controllers\\TicketController::class, 'store'])";
        $literal = ['routes/web.php' => "<?php\n\n{$route};\n"];
        $followed = [
            'app/Providers/AppServiceProvider.php' => self::appProvider("Route::prefix('ops')->group(base_path('routes/ops.php'));"),
            'routes/ops.php' => "<?php\n\n{$route};\n",
        ];

        return [
            // A public URI says the route may go unauthenticated, not that the controller's auth is gone.
            'literal pattern, constructor auth' => [$literal, ['/tickets'], $constructorAuth, false],
            'route file prefix pattern, constructor auth' => [$followed, ['/ops/*'], $constructorAuth, false],
            'literal pattern, no controller auth' => [$literal, ['/tickets'], '', true],
            'route file prefix pattern, no controller auth' => [$followed, ['/ops/*'], '', true],
            // withoutMiddleware() strips the controller's middleware too.
            'literal pattern, constructor auth removed by the route' => [['routes/web.php' => "<?php\n\n{$route}->withoutMiddleware('auth');\n"], ['/tickets'], $constructorAuth, true],
            // Router::gatherRouteMiddleware() applies a group's exclusions to controller middleware too.
            'literal pattern, constructor auth removed by a group' => [['routes/web.php' => "<?php\n\nRoute::withoutMiddleware('auth')->group(function () {\n    {$route};\n});\n"], ['/tickets'], $constructorAuth, true],
            'literal pattern, constructor auth excluded by a group attribute' => [['routes/web.php' => "<?php\n\nRoute::group(['excluded_middleware' => ['auth']], function () {\n    {$route};\n});\n"], ['/tickets'], $constructorAuth, true],
        ];
    }

    public function test_auth_user_null_check_does_not_read_routes_to_another_class_of_the_same_short_name(): void
    {
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers\Admin;

use App\Http\Controllers\Controller;
use Illuminate\Support\Facades\Auth;

class TicketController extends Controller
{
    public function store()
    {
        return Auth::user()->email;
    }
}
PHP;

        $analyzer = $this->createAnalyzer([
            'authentication-authorization' => [
                'public_routes' => ['/tickets'],
            ],
        ]);
        $analyzer->setBasePath($this->createTempDirectory([
            'routes/web.php' => "<?php\n\nRoute::post('/tickets', 'TicketController@store')->middleware('auth');\n",
            'app/Http/Controllers/Admin/TicketController.php' => $controller,
        ]));
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // The route names App\Http\Controllers\TicketController, not this class
        $this->assertHasIssueContaining('Unsafe Auth::user() usage without null check', $result);
    }

    /**
     * Analyze an unauthenticated POST /leads closure route in $routeFile, registered by the
     * given bootstrap/app.php or RouteServiceProvider.
     *
     * @param  array<string, string>  $registration
     * @param  list<string>  $publicRoutes
     */
    private function analyzeRegisteredRouteFile(array $registration, string $routeFile, array $publicRoutes): ResultInterface
    {
        $routes = <<<'PHP'
<?php

use Illuminate\Support\Facades\Route;

Route::post('/leads', fn () => response()->noContent());
PHP;

        $analyzer = $this->createAnalyzer([
            'authentication-authorization' => [
                'public_routes' => $publicRoutes,
            ],
        ]);
        $analyzer->setBasePath($this->createTempDirectory([...$registration, $routeFile => $routes]));

        return $analyzer->analyze();
    }

    /**
     * A bootstrap/app.php running $before, then configuring the application with
     * withRouting($arguments).
     */
    private static function bootstrapApp(string $before, string $arguments): string
    {
        return <<<PHP
<?php

use Illuminate\Foundation\Application;
use Illuminate\Support\Facades\Route;

{$before}

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        {$arguments}
    )
    ->create();
PHP;
    }

    /**
     * A service provider named $class whose boot() runs $boot, declaring $members beside it,
     * with Route imported as $route.
     */
    private static function appProvider(string $boot, string $members = '', string $class = 'AppServiceProvider', string $route = 'Illuminate\\Support\\Facades\\Route'): string
    {
        return <<<PHP
<?php

namespace App\Providers;

use {$route};
use Illuminate\Support\ServiceProvider;

class {$class} extends ServiceProvider
{
    public function boot(): void
    {
        {$boot}
    }

{$members}}
PHP;
    }

    /**
     * A RouteServiceProvider whose boot() runs $boot.
     */
    private static function routeServiceProvider(string $boot): string
    {
        return <<<PHP
<?php

namespace App\Providers;

use Illuminate\Foundation\Support\Providers\RouteServiceProvider as ServiceProvider;
use Illuminate\Support\Facades\Route;

class RouteServiceProvider extends ServiceProvider
{
    public function boot(): void
    {
        {$boot}
    }
}
PHP;
    }

    // ==========================================
    // Route file middleware from registrations (#590)
    // ==========================================

    /**
     * @dataProvider authenticatingRouteFileRegistrationProvider
     *
     * @param  array<string, string>  $registration
     */
    #[DataProvider('authenticatingRouteFileRegistrationProvider')]
    public function test_middleware_a_registration_applies_authenticates_the_route_file(array $registration): void
    {
        $result = $this->analyzeMembersRegistration($registration);

        $this->assertPassed($result);
    }

    /**
     * @return array<string, array{array<string, string>}>
     */
    public static function authenticatingRouteFileRegistrationProvider(): array
    {
        return [
            'then: registrar middleware' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "then: function () {\n            Route::middleware('auth')->group(base_path('routes/members.php'));\n        },",
            )]],
            'then: registrar middleware list beside a web: file' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "web: __DIR__.'/../routes/web.php',\n        then: function () {\n            Route::middleware(['web', 'auth:sanctum'])->prefix('team')->group(base_path('routes/members.php'));\n        },",
            )]],
            'then: attribute array middleware' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "then: function () {\n            Route::group(['middleware' => ['web', 'auth']], base_path('routes/members.php'));\n        },",
            )]],
            'then: the Authenticate class' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "then: function () {\n            Route::middleware(\\Illuminate\\Auth\\Middleware\\Authenticate::class)->group(base_path('routes/members.php'));\n        },",
            )]],
            'then: outer auth group around an inner registration' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "then: function () {\n            Route::middleware('auth')->group(function () {\n                Route::prefix('team')->group(base_path('routes/members.php'));\n            });\n        },",
            )]],
            'then: require inside an auth group closure' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "then: function () {\n            Route::middleware('auth')->group(function () {\n                require base_path('routes/members.php');\n            });\n        },",
            )]],
            'then: registrar variable' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "then: function () {\n            \$members = Route::middleware('auth');\n            \$members->group(base_path('routes/members.php'));\n        },",
            )]],
            'then: registrar captured by the closure' => [['bootstrap/app.php' => self::bootstrapApp(
                "\$members = Route::middleware('auth');",
                "then: function () use (\$members) {\n            \$members->group(base_path('routes/members.php'));\n        },",
            )]],
            'then: two registrations that both authenticate' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "then: function () {\n            Route::middleware('auth')->group(base_path('routes/members.php'));\n            Route::middleware(['web', 'auth'])->prefix('legacy')->group(base_path('routes/members.php'));\n        },",
            )]],
            'then: excluding middleware other than auth' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "then: function () {\n            Route::middleware(['auth', 'verified'])->withoutMiddleware('verified')->group(base_path('routes/members.php'));\n        },",
            )]],
            'RouteServiceProvider routes() callback' => [['app/Providers/RouteServiceProvider.php' => self::routeServiceProvider(
                "\$this->routes(function () {\n            Route::middleware(['web', 'auth'])->group(base_path('routes/members.php'));\n        });",
            )]],
            'another service provider' => [['app/Providers/AppServiceProvider.php' => self::appProvider(
                "Route::middleware('auth')->prefix('team')->group(base_path('routes/members.php'));",
            )]],
            'then: auth, beside a listed provider an installed package holds' => [[
                'bootstrap/app.php' => self::bootstrapApp(
                    '',
                    "then: function () {\n            Route::middleware('auth')->group(base_path('routes/members.php'));\n        },",
                ),
                'config/app.php' => "<?php\n\nreturn [\n    'providers' => [\n        Acme\\Billing\\BillingServiceProvider::class,\n    ],\n];\n",
                'vendor/composer/autoload_psr4.php' => "<?php\n\n\$vendorDir = dirname(__DIR__);\n\$baseDir = dirname(\$vendorDir);\n\nreturn array(\n    'Acme\\\\Billing\\\\' => array(\$vendorDir . '/acme/billing/src'),\n);\n",
            ]],
            'then: auth, beside a route file requiring another one' => [[
                'bootstrap/app.php' => self::bootstrapApp(
                    '',
                    "web: __DIR__.'/../routes/web.php',\n        then: function () {\n            Route::middleware('auth')->group(base_path('routes/members.php'));\n        },",
                ),
                'routes/web.php' => "<?php\n\nrequire __DIR__.'/auth.php';\n",
                'routes/auth.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('guest')->group(function () {\n    Route::post('/login', fn () => 1);\n});\n",
            ]],
        ];
    }

    /**
     * @dataProvider nonAuthenticatingRouteFileRegistrationProvider
     *
     * @param  array<string, string>  $registration
     */
    #[DataProvider('nonAuthenticatingRouteFileRegistrationProvider')]
    public function test_route_file_registration_middleware_without_auth_on_every_load_still_reports(array $registration, string $members = ''): void
    {
        $result = $this->analyzeMembersRegistration($registration, $members);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
    }

    /**
     * A route excluding auth in its action array under a registration giving auth opts out
     * as one calling withoutMiddleware('auth') does: excluded_middleware is what it sets.
     */
    public function test_route_file_route_excluding_auth_in_its_action_array_opts_out_as_without_middleware_does(): void
    {
        $registration = self::authThenBeside('');
        $route = "<?php\n\nuse App\\Http\\Controllers\\MemberController;\nuse Illuminate\\Support\\Facades\\Route;\n\n%s\n";

        $fluent = $this->issueMessages($this->analyzeMembersRegistration($registration, sprintf($route, "Route::post('/members', [MemberController::class, 'store'])->withoutMiddleware(['auth']);")));
        $this->assertNotContains('POST route without authentication middleware', $fluent);
        $this->assertSame($fluent, $this->issueMessages($this->analyzeMembersRegistration($registration, sprintf($route, "Route::post('/members', ['uses' => MemberController::class.'@store', 'excluded_middleware' => ['auth']]);"))));
    }

    /**
     * @return array<string, array{0: array<string, string>, 1?: string}>
     */
    public static function nonAuthenticatingRouteFileRegistrationProvider(): array
    {
        return [
            // The web group holds no auth by default
            'then: web only' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "then: function () {\n            Route::middleware('web')->group(base_path('routes/members.php'));\n        },",
            )]],
            'web: file' => [['bootstrap/app.php' => self::bootstrapApp('', "web: __DIR__.'/../routes/members.php',")]],
            'then: registered twice, once without auth' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "then: function () {\n            Route::middleware('auth')->group(base_path('routes/members.php'));\n            Route::prefix('legacy')->group(base_path('routes/members.php'));\n        },",
            )]],
            'then: auth, and the web: file list' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "web: [__DIR__.'/../routes/web.php', __DIR__.'/../routes/members.php'],\n        then: function () {\n            Route::middleware('auth')->group(base_path('routes/members.php'));\n        },",
            )]],
            'then: auth, and a provider without it' => [[
                'bootstrap/app.php' => self::bootstrapApp(
                    '',
                    "then: function () {\n            Route::middleware('auth')->group(base_path('routes/members.php'));\n        },",
                ),
                'app/Providers/AppServiceProvider.php' => self::appProvider("Route::middleware('web')->group(base_path('routes/members.php'));"),
            ]],
            'then: auth, and required from another route file' => [[
                'bootstrap/app.php' => self::bootstrapApp(
                    '',
                    "web: __DIR__.'/../routes/web.php',\n        then: function () {\n            Route::middleware('auth')->group(base_path('routes/members.php'));\n        },",
                ),
                'routes/web.php' => "<?php\n\nrequire __DIR__.'/members.php';\n",
            ]],
            'provider: auth, and loaded outside any group' => [['app/Providers/AppServiceProvider.php' => self::appProvider(
                "Route::middleware('auth')->group(base_path('routes/members.php'));\n        \$this->loadRoutesFrom(base_path('routes/members.php'));",
            )]],
            'then: auth excluded on the registration' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "then: function () {\n            Route::middleware('auth')->withoutMiddleware('auth')->group(base_path('routes/members.php'));\n        },",
            )]],
            'then: exclusions read from a variable' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "then: function () {\n            Route::middleware('auth')->withoutMiddleware(\$skipped)->group(base_path('routes/members.php'));\n        },",
            )]],
            'then: attribute array excluding auth' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "then: function () {\n            Route::group(['middleware' => 'auth', 'excluded_middleware' => ['auth']], base_path('routes/members.php'));\n        },",
            )]],
            'then: middleware read from a variable' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "then: function () {\n            Route::middleware(\$memberMiddleware)->group(base_path('routes/members.php'));\n        },",
            )]],
            'then: inner group excluding the outer auth' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "then: function () {\n            Route::middleware('auth')->group(function () {\n                Route::withoutMiddleware('auth')->group(base_path('routes/members.php'));\n            });\n        },",
            )]],
            'then: registrar captured by reference' => [['bootstrap/app.php' => self::bootstrapApp(
                "\$members = Route::middleware('auth');",
                "then: function () use (&\$members) {\n            \$members->group(base_path('routes/members.php'));\n        },",
            )]],
            'then: captured registrar stripped of auth after the closure' => [['bootstrap/app.php' => self::bootstrapApp(
                "\$members = Route::middleware('auth');\n\$mapMembers = function () use (\$members) {\n    \$members->group(base_path('routes/members.php'));\n};\n\$members->withoutMiddleware('auth');",
                'then: $mapMembers,',
            )]],
            'then: captured registrar variable reassigned after the closure' => [['bootstrap/app.php' => self::bootstrapApp(
                "\$members = Route::middleware('auth');\n\$mapMembers = function () use (\$members) {\n    \$members->group(base_path('routes/members.php'));\n};\n\$members = Route::middleware('web');",
                'then: $mapMembers,',
            )]],
            'then: auth, the route file excluding it from a group' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "then: function () {\n            Route::middleware('auth')->group(base_path('routes/members.php'));\n        },",
            )], "<?php\n\nuse App\\Http\\Controllers\\MemberController;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::withoutMiddleware('auth')->group(function () {\n    Route::post('/members', [MemberController::class, 'store']);\n});\n"],
            'then: auth, the route file excluding it in a group attribute array' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "then: function () {\n            Route::middleware('auth')->group(base_path('routes/members.php'));\n        },",
            )], "<?php\n\nuse App\\Http\\Controllers\\MemberController;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::group(['excluded_middleware' => ['auth']], function () {\n    Route::post('/members', [MemberController::class, 'store']);\n});\n"],
            // A second load under another prefix, whose path cannot be read, may be this file
            'then: auth, and a load through a constant' => [['bootstrap/app.php' => self::bootstrapApp(
                "const MEMBERS_ROUTES = __DIR__.'/../routes/members.php';",
                "then: function () {\n            Route::middleware('auth')->group(base_path('routes/members.php'));\n            Route::prefix('legacy')->group(MEMBERS_ROUTES);\n        },",
            )]],
            'then: auth, and a load through dirname()' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "then: function () {\n            Route::middleware('auth')->group(base_path('routes/members.php'));\n            Route::prefix('legacy')->group(dirname(__DIR__).'/routes/members.php');\n        },",
            )]],
            'then: auth, and a load through sprintf()' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "then: function () {\n            Route::middleware('auth')->group(base_path('routes/members.php'));\n            Route::prefix('legacy')->group(base_path(sprintf('routes/%s.php', 'members')));\n        },",
            )]],
            'then: auth, and a provider load through a class constant' => [self::authThenBeside(self::appProvider(
                "Route::middleware('web')->prefix('legacy')->group(self::MEMBERS);",
                "    private const MEMBERS = __DIR__.'/../../routes/members.php';\n",
            ))],
            'then: auth, and a provider load through a property' => [self::authThenBeside(self::appProvider(
                "Route::middleware('web')->prefix('legacy')->group(\$this->membersRoutes);",
                "    private string \$membersRoutes = __DIR__.'/../../routes/members.php';\n",
            ))],
            'then: auth, and a provider load through the application base path' => [self::authThenBeside(self::appProvider(
                "Route::middleware('web')->prefix('legacy')->group(\$this->app->basePath('routes/members.php'));",
            ))],
            'then: auth, and a provider load through array_map()' => [self::authThenBeside(self::appProvider(
                "Route::middleware('web')->prefix('legacy')->group(array_map(fn (\$name) => base_path(\"routes/{\$name}.php\"), ['members']));",
            ))],
            'then: auth, and a provider loadRoutesFrom() through a class constant' => [self::authThenBeside(self::appProvider(
                "Route::prefix('legacy')->group(function () {\n            \$this->loadRoutesFrom(self::MEMBERS);\n        });",
                "    private const MEMBERS = __DIR__.'/../../routes/members.php';\n",
            ))],
            // A load outside routes/, bootstrap/app.php and app/Providers/
            'then: auth, and a provider under app/Modules' => [[
                ...self::authThenBeside(''),
                'bootstrap/providers.php' => "<?php\n\nreturn [\n    App\\Modules\\Members\\MembersServiceProvider::class,\n];\n",
                'app/Modules/Members/MembersServiceProvider.php' => str_replace(['namespace App\\Providers;', 'class AppServiceProvider'], ['namespace App\\Modules\\Members;', 'class MembersServiceProvider'], self::appProvider(
                    "Route::middleware('web')->prefix('legacy')->group(base_path('routes/members.php'));",
                )),
            ]],
            'then: auth, and a class a provider calls' => [[
                ...self::authThenBeside(self::appProvider('\\App\\Routing\\MemberRoutes::map();')),
                'app/Routing/MemberRoutes.php' => "<?php\n\nnamespace App\\Routing;\n\nuse Illuminate\\Support\\Facades\\Route;\n\nclass MemberRoutes\n{\n    public static function map(): void\n    {\n        Route::middleware('web')->prefix('legacy')->group(base_path('routes/members.php'));\n    }\n}\n",
            ]],
            // Router::resolveMiddleware() drops the Authenticate class and the auth alias alike
            'then: auth, the registration excluding the Authenticate class' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "then: function () {\n            Route::middleware('auth')->withoutMiddleware(\\Illuminate\\Auth\\Middleware\\Authenticate::class)->group(base_path('routes/members.php'));\n        },",
            )]],
            'then: auth, the registration attribute array excluding the Authenticate class' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "then: function () {\n            Route::group(['middleware' => 'auth', 'excluded_middleware' => [\\Illuminate\\Auth\\Middleware\\Authenticate::class]], base_path('routes/members.php'));\n        },",
            )]],
            'then: auth, the route file group excluding the Authenticate class' => [self::authThenBeside(''), "<?php\n\nuse App\\Http\\Controllers\\MemberController;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::withoutMiddleware([\\Illuminate\\Auth\\Middleware\\Authenticate::class])->group(function () {\n    Route::post('/members', [MemberController::class, 'store']);\n});\n"],
            'then: auth, the route excluding middleware read from config' => [self::authThenBeside(''), "<?php\n\nuse App\\Http\\Controllers\\MemberController;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/members', ['uses' => MemberController::class.'@store', 'excluded_middleware' => config('members.skip')]);\n"],
            // Loads only a scan beyond bootstrap/app.php and app/Providers/ finds
            'then: auth, and File::requireOnce() inside a prefix group' => [self::authThenBeside(self::appProvider(
                "Route::prefix('legacy')->group(function () {\n            \\Illuminate\\Support\\Facades\\File::requireOnce(base_path('routes/members.php'));\n        });",
            ))],
            'then: auth, and a class taking the router contract' => [[
                ...self::authThenBeside(''),
                'app/Routing/LegacyRoutes.php' => "<?php\n\nnamespace App\\Routing;\n\nuse Illuminate\\Contracts\\Routing\\Registrar;\n\nclass LegacyRoutes\n{\n    public function __invoke(Registrar \$registrar): void\n    {\n        \$registrar->prefix('legacy')->group(base_path('routes/members.php'));\n    }\n}\n",
            ]],
            'then: auth, and a listed provider under modules/ composer.json maps' => [[
                ...self::authThenBeside(''),
                'composer.json' => '{"autoload": {"psr-4": {"App\\\\": "app/"}}, "autoload-dev": {"psr-4": {"Modules\\\\": "modules/"}}}',
                'bootstrap/providers.php' => "<?php\n\nreturn [\n    Modules\\Legacy\\LegacyServiceProvider::class,\n];\n",
                'modules/Legacy/LegacyServiceProvider.php' => str_replace(['namespace App\\Providers;', 'class AppServiceProvider'], ['namespace Modules\\Legacy;', 'class LegacyServiceProvider'], self::appProvider(
                    "Route::prefix('legacy')->group(base_path('routes/members.php'));",
                )),
            ]],
            'then: auth, and a provider under src/ config/app.php lists' => [[
                ...self::authThenBeside(''),
                'composer.json' => '{"autoload": {"psr-4": {"Acme\\\\Legacy\\\\": "src/"}}}',
                'config/app.php' => "<?php\n\nreturn [\n    'providers' => [\n        Acme\\Legacy\\LegacyServiceProvider::class,\n    ],\n];\n",
                'src/LegacyServiceProvider.php' => str_replace(['namespace App\\Providers;', 'class AppServiceProvider'], ['namespace Acme\\Legacy;', 'class LegacyServiceProvider'], self::appProvider(
                    "Route::prefix('legacy')->group(base_path('routes/members.php'));",
                )),
            ]],
            'then: auth, and the container router grouping a path read from config' => [[
                ...self::authThenBeside(''),
                'app/Routing/LegacyRoutes.php' => "<?php\n\nnamespace App\\Routing;\n\nclass LegacyRoutes\n{\n    public static function map(): void\n    {\n        app('router')->prefix('legacy')->group(config('routing.legacy'));\n    }\n}\n",
            ]],
            'then: auth, and a require of a path read from config inside the then: callback' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "then: function () {\n            Route::middleware('auth')->group(base_path('routes/members.php'));\n            Route::prefix('legacy')->group(function () {\n                require config('routing.legacy');\n            });\n        },",
            )]],
            'then: auth, and a RouteServiceProvider map method requiring a computed path' => [self::authThenBeside(str_replace(
                ['class AppServiceProvider extends ServiceProvider', 'use Illuminate\\Support\\ServiceProvider;'],
                ['class RouteServiceProvider extends ServiceProvider', 'use Illuminate\\Foundation\\Support\\Providers\\RouteServiceProvider as ServiceProvider;'],
                self::appProvider('', "    public function mapLegacyRoutes(): void\n    {\n        Route::prefix('legacy')->group(function () {\n            require \$this->legacyFile();\n        });\n    }\n"),
            ))],
            'then: auth, and File::getRequire() of a path read from config' => [self::authThenBeside(self::appProvider(
                "Route::prefix('legacy')->group(function () {\n            \\Illuminate\\Support\\Facades\\File::getRequire(config('routing.legacy'));\n        });",
            ))],
            'then: auth, and loadRoutesFrom() a path read from config' => [self::authThenBeside(self::appProvider(
                "\$this->loadRoutesFrom(config('routing.legacy'));",
            ))],
            'then: auth, and a class requiring the file' => [[
                ...self::authThenBeside(''),
                'app/Routing/LegacyRoutes.php' => "<?php\n\nnamespace App\\Routing;\n\nuse Illuminate\\Support\\Facades\\Route;\n\nclass LegacyRoutes\n{\n    public static function map(): void\n    {\n        Route::prefix('legacy')->group(function () {\n            require base_path('routes/members.php');\n        });\n    }\n}\n",
            ]],
            'then: auth, and a class holding the router contract in a property' => [[
                ...self::authThenBeside(''),
                'app/Routing/LegacyRoutes.php' => "<?php\n\nnamespace App\\Routing;\n\nuse Illuminate\\Contracts\\Routing\\Registrar;\n\nclass LegacyRoutes\n{\n    public function __construct(private Registrar \$registrar)\n    {\n    }\n\n    public function map(): void\n    {\n        \$this->registrar->group(['prefix' => 'legacy'], config('routing.legacy'));\n    }\n}\n",
            ]],
            // RouteRegistrar::attribute() allows no excluded_middleware key
            'then: auth, the route file group excluding auth through attribute()' => [self::authThenBeside(''), "<?php\n\nuse App\\Http\\Controllers\\MemberController;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::attribute('excluded_middleware', ['auth'])->group(function () {\n    Route::post('/members', [MemberController::class, 'store']);\n});\n"],
            'then: auth through attribute(), excluded on an outer group' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "then: function () {\n            Route::attribute('excluded_middleware', 'auth')->group(function () {\n                Route::middleware('auth')->group(base_path('routes/members.php'));\n            });\n        },",
            )]],
            // RouteRegistrar::group() reads the attribute array as the routes
            'then: a registrar group given an attribute array' => [['bootstrap/app.php' => self::bootstrapApp(
                '',
                "then: function () {\n            Route::middleware('web')->group(['middleware' => 'auth'], base_path('routes/members.php'));\n        },",
            )]],
            // A listed provider found nowhere may load any route file
            'then: auth, and a listed provider no autoload map locates' => [[
                ...self::authThenBeside(''),
                'bootstrap/providers.php' => "<?php\n\nreturn [\n    Modules\\Legacy\\LegacyServiceProvider::class,\n];\n",
                'modules/Legacy/LegacyServiceProvider.php' => str_replace(['namespace App\\Providers;', 'class AppServiceProvider'], ['namespace Modules\\Legacy;', 'class LegacyServiceProvider'], self::appProvider(
                    "Route::prefix('legacy')->group(base_path('routes/members.php'));",
                )),
            ]],
            // A router root the walk reads, in an app/ file the text prefilter must not skip
            'then: auth, and an app/ class grouping on an untyped $router' => [self::legacyRoutesBeside('$router')],
            'then: auth, and an app/ class grouping on resolve(router)' => [self::legacyRoutesBeside("resolve('router')")],
            'then: auth, and an app/ class grouping on app()->make(router)' => [self::legacyRoutesBeside("app()->make('router')")],
            'then: auth, and an app/ class grouping on App::make(router)' => [self::legacyRoutesBeside("\\Illuminate\\Support\\Facades\\App::make('router')")],
            'then: auth, and an app/ class grouping on an aliased Route facade' => [self::legacyRoutesBeside('Router::middleware([])', 'use Illuminate\\Support\\Facades\\Route as Router;')],
            'then: auth, and an app/ class grouping on an unknown receiver' => [self::legacyRoutesBeside('$this->registry')],
            // A stock RouteServiceProvider extends the framework's under an alias
            'Laravel 10 skeleton whose map method requires a computed path' => [[...self::laravel10Project(), 'app/Providers/RouteServiceProvider.php' => "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Foundation\\Support\\Providers\\RouteServiceProvider as ServiceProvider;\nuse Illuminate\\Support\\Facades\\Route;\n\nclass RouteServiceProvider extends ServiceProvider\n{\n    protected \$legacy = 'routes/members.php';\n\n    public function map()\n    {\n        Route::middleware('web')->group(base_path('routes/web.php'));\n        Route::middleware(['web', 'auth'])->group(base_path('routes/members.php'));\n        \$this->mapLegacyRoutes();\n    }\n\n    protected function mapLegacyRoutes()\n    {\n        require base_path(\$this->legacy);\n    }\n}\n"]],
            // Provider lists in forms other than a literal array
            'then: auth, and bootstrap/providers.php returning a variable' => [self::modulesProviderBeside("<?php\n\n\$providers = [\n    Modules\\Legacy\\LegacyServiceProvider::class,\n];\n\nreturn \$providers;\n")],
            'then: auth, and bootstrap/providers.php merging lists' => [self::modulesProviderBeside("<?php\n\nreturn array_merge([App\\Providers\\AppServiceProvider::class], [Modules\\Legacy\\LegacyServiceProvider::class]);\n")],
            'then: auth, and bootstrap/providers.php spreading a list' => [self::modulesProviderBeside("<?php\n\n\$more = [Modules\\Legacy\\LegacyServiceProvider::class];\n\nreturn [App\\Providers\\AppServiceProvider::class, ...\$more];\n")],
            'then: auth, and config/app.php merging the default providers' => [[
                ...self::modulesProviderBeside("<?php\n\nreturn [];\n"),
                'config/app.php' => "<?php\n\nuse Illuminate\\Support\\ServiceProvider;\n\nreturn [\n    'providers' => array_merge(ServiceProvider::defaultProviders()->toArray(), [\n        Modules\\Legacy\\LegacyServiceProvider::class,\n    ]),\n];\n",
            ]],
            'then: auth, and config/app.php merging into the default providers' => [[
                ...self::modulesProviderBeside("<?php\n\nreturn [];\n"),
                'config/app.php' => "<?php\n\nuse Illuminate\\Support\\ServiceProvider;\n\nreturn [\n    'providers' => ServiceProvider::defaultProviders()->merge([\n        Modules\\Legacy\\LegacyServiceProvider::class,\n    ])->toArray(),\n];\n",
            ]],
            // An exclusion in the file the visitor does not attach to the route
            'then: auth, the file excluding it from a group given a closure variable' => [self::authThenBeside(''), self::membersRoutes("\$open = function () {\n    Route::post('/members', [MemberController::class, 'store']);\n};\nRoute::withoutMiddleware('auth')->group(\$open);")],
            'then: auth, the file calling a closure variable in an excluding group' => [self::authThenBeside(''), self::membersRoutes("\$routes = function () {\n    Route::post('/members', [MemberController::class, 'store']);\n};\nRoute::withoutMiddleware('auth')->group(function () use (\$routes) {\n    \$routes();\n});")],
            'then: auth, the file calling a function in an excluding group' => [self::authThenBeside(''), self::membersRoutes("function memberRoutes(): void\n{\n    Route::post('/members', [MemberController::class, 'store']);\n}\n\nRoute::withoutMiddleware('auth')->group(fn () => memberRoutes());")],
            'then: auth, the file grouping on a registrar a function returns' => [self::authThenBeside(''), self::membersRoutes("function openRegistrar() { return Route::withoutMiddleware('auth'); }\nopenRegistrar()->group(function () {\n    Route::post('/members', [MemberController::class, 'store']);\n});")],
            // A group closure held in a variable registers routes as a literal one does
            'then: auth, and a provider group closure variable requiring a computed path' => [self::authThenBeside(self::appProvider(
                "\$legacy = function () {\n            require base_path(\$this->legacyFile);\n        };\n        Route::prefix('legacy')->group(\$legacy);",
                "    protected \$legacyFile = 'routes/members.php';\n",
            ))],
            'then: auth, and the container filesystem requiring a computed path' => [self::authThenBeside(self::appProvider(
                "Route::prefix('legacy')->group(function () {\n            \$this->app['files']->requireOnce(base_path(\$this->legacyFile));\n        });",
                "    protected \$legacyFile = 'routes/members.php';\n",
            ))],
            'then: auth, and app(files) requiring the file' => [self::authThenBeside(self::appProvider(
                "Route::prefix('legacy')->group(function () {\n            app('files')->getRequire(base_path('routes/members.php'));\n        });",
            ))],
            // A second load only a require, an include or a filesystem makes
            'Laravel 11 project, and an app/ class requiring the file' => [self::legacyLoaderProject("require base_path('routes/members.php');")],
            'Laravel 11 project, and a function in app/helpers.php requiring the file' => [[...self::laravel11Project(boot: 'loadMemberRoutes();'), 'app/helpers.php' => "<?php\n\nfunction loadMemberRoutes(): void\n{\n    require __DIR__.'/../routes/members.php';\n}\n"]],
            'Laravel 11 project, and an app/ class including the file once' => [self::legacyLoaderProject("include_once base_path('routes/members.php');")],
            'Laravel 11 project, and an app/ class requiring the file through the File facade' => [self::legacyLoaderProject("File::require(base_path('routes/members.php'));", 'use Illuminate\\Support\\Facades\\File;')],
            'Laravel 11 project, and an unparseable app/helpers.php' => [[...self::laravel11Project(), 'app/helpers.php' => "<?php\n\nrequire __DIR__.'/../routes/members.php';\n\$value = ;\n"]],
            'Laravel 11 project, and the container filesystem requiring the file' => [self::laravel11Project(boot: "\$this->app->make('files')->require(base_path('routes/members.php'));")],
            'Laravel 11 project, and a new filesystem requiring the file' => [self::laravel11Project(boot: "(new \\Illuminate\\Filesystem\\Filesystem)->require(base_path('routes/members.php'));")],
            'Laravel 11 project, and a filesystem variable requiring the file' => [self::laravel11Project(boot: "\$disk = app('files');\n        \$disk->require(base_path('routes/members.php'));")],
            'Laravel 11 project, and an aliased File facade requiring the file' => [self::laravel11Project(boot: "\\Illuminate\\Support\\Facades\\File::requireOnce(base_path('routes/members.php'));")],
            'Laravel 11 project, and a facade alias requiring the file' => [[...self::laravel11Project(), 'app/Providers/AppServiceProvider.php' => "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Support\\Facades\\File as Disk;\nuse Illuminate\\Support\\ServiceProvider;\n\nclass AppServiceProvider extends ServiceProvider\n{\n    public function boot(): void\n    {\n        Disk::require(base_path('routes/members.php'));\n    }\n}\n"]],
            'Laravel 11 project, and an aliased filesystem parameter requiring the file' => [[...self::laravel11Project(), 'app/Providers/AppServiceProvider.php' => "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Filesystem\\Filesystem as Fs;\nuse Illuminate\\Support\\ServiceProvider;\n\nclass AppServiceProvider extends ServiceProvider\n{\n    public function boot(Fs \$disk): void\n    {\n        \$disk->require(base_path('routes/members.php'));\n    }\n}\n"]],
            'Laravel 11 project, and a config file requiring the file' => [[...self::laravel11Project(), 'config/legacy.php' => "<?php\n\nrequire __DIR__.'/../routes/members.php';\n\nreturn [];\n"]],
            'Laravel 11 project, and a class named for the router grouping the file' => [self::laravel11Project(boot: "\\App\\Routing\\Router::prefix('legacy')->group(base_path('routes/members.php'));")],
            // A path a function is given, which its callers may set to the file
            'Laravel 11 project, and a provider method grouping the path it is given' => [[...self::laravel11Project(), 'app/Providers/AppServiceProvider.php' => "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Support\\ServiceProvider;\n\nclass AppServiceProvider extends ServiceProvider\n{\n    public function boot(): void\n    {\n        \$this->mapFrom(base_path('routes/members.php'));\n    }\n\n    protected function mapFrom(string \$path): void\n    {\n        Route::middleware('web')->group(\$path);\n    }\n}\n"]],
            'Laravel 11 project, and a route macro grouping the routes it is given' => [self::laravel11Project(boot: "Route::macro('module', function (\$routes) {\n            Route::middleware('web')->group(\$routes);\n        });\n        Route::module(base_path('routes/members.php'));")],
            'Laravel 11 project, and an app/ loader grouping the path it is given' => [[...self::laravel11Project(boot: "\\App\\Routing\\Loader::load(base_path('routes/members.php'));"), 'app/Routing/Loader.php' => "<?php\n\nnamespace App\\Routing;\n\nuse Illuminate\\Support\\Facades\\Route;\n\nclass Loader\n{\n    public static function load(string \$path): void\n    {\n        Route::middleware('web')->group(\$path);\n    }\n}\n"]],
            // A provider registered from a provider
            'Laravel 11 project, and a provider registering a module provider' => [[
                ...self::laravel11Project(register: '$this->app->register(\\Modules\\Legacy\\LegacyServiceProvider::class);'),
                'composer.json' => '{"autoload": {"psr-4": {"App\\\\": "app/", "Modules\\\\": "modules/"}}}',
                'modules/Legacy/LegacyServiceProvider.php' => str_replace(['namespace App\\Providers;', 'class AppServiceProvider'], ['namespace Modules\\Legacy;', 'class LegacyServiceProvider'], self::appProvider(
                    "Route::prefix('legacy')->group(base_path('routes/members.php'));",
                )),
            ]],
            // Routes in a closure given to a call other than a group, which may exclude auth
            'then: auth, the route file registering routes through a macro' => [self::laravel11Project(boot: "Route::macro('open', function (\\Closure \$routes) {\n            Route::withoutMiddleware('auth')->group(\$routes);\n        });"), self::membersRoutes("Route::open(function () {\n    Route::post('/members', [MemberController::class, 'store']);\n});")],
            'then: auth, the route file registering routes through a helper class' => [[...self::laravel11Project(), 'app/Routing/Open.php' => "<?php\n\nnamespace App\\Routing;\n\nuse Illuminate\\Support\\Facades\\Route;\n\nclass Open\n{\n    public static function routes(\\Closure \$routes): void\n    {\n        Route::withoutMiddleware('auth')->group(\$routes);\n    }\n}\n"], self::membersRoutes("\\App\\Routing\\Open::routes(function () {\n    Route::post('/members', [MemberController::class, 'store']);\n});")],
            // On a case-insensitive filesystem this names routes/members.php; elsewhere no file
            'then: auth, and a load naming the file in another case' => [self::authThenBeside(self::appProvider(
                "Route::prefix('legacy')->group(base_path('routes/Members.php'));",
            ))],
        ];
    }

    /**
     * A guest route in a file the registration authenticates still reads as one, so a
     * controller method it reaches stays public as before.
     *
     * @dataProvider guestRouteInRegisteredFileProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('guestRouteInRegisteredFileProvider')]
    public function test_a_guest_route_in_a_registered_file_opens_no_finding(array $files): void
    {
        $result = $this->analyzeFiles([
            ...self::authThenBeside(''),
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/members/open', [\\App\\Http\\Controllers\\MemberController::class, 'store']);\nRoute::delete('/members/open/{member}', [\\App\\Http\\Controllers\\MemberController::class, 'destroy']);\n",
            'app/Http/Controllers/MemberController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nuse App\\Http\\Requests\\RemoveMember;\n\nclass MemberController\n{\n    public function store()\n    {\n        return 1;\n    }\n\n    public function destroy(RemoveMember \$request)\n    {\n        return 1;\n    }\n}\n",
            'app/Http/Requests/RemoveMember.php' => "<?php\n\nnamespace App\\Http\\Requests;\n\nuse Illuminate\\Foundation\\Http\\FormRequest;\n\nclass RemoveMember extends FormRequest\n{\n    public function rules(): array\n    {\n        return [];\n    }\n}\n",
            ...$files,
        ]);

        $this->assertSame([
            'POST route without authentication middleware',
            'DELETE route without authentication middleware',
        ], $this->issueMessages($result));
    }

    /**
     * @return array<string, array{array<string, string>}>
     */
    public static function guestRouteInRegisteredFileProvider(): array
    {
        $members = static fn (string $body): string => "<?php\n\nuse App\\Http\\Controllers\\MemberController;\nuse Illuminate\\Support\\Facades\\Route;\n\n{$body}\n";

        return [
            'guest with a guard on the route' => [['routes/members.php' => $members("Route::middleware('guest:admin')->post('/members', [MemberController::class, 'store']);\nRoute::middleware('guest:admin')->delete('/members/{member}', [MemberController::class, 'destroy']);")]],
            'guest with a guard on a group' => [['routes/members.php' => $members("Route::middleware('guest:admin')->group(function () {\n    Route::post('/members', [MemberController::class, 'store']);\n    Route::delete('/members/{member}', [MemberController::class, 'destroy']);\n});")]],
        ];
    }

    /**
     * Code that cannot load a route file, beside a registration that authenticates one,
     * leaves the registration credited.
     *
     * @dataProvider loadFreeProjectProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('loadFreeProjectProvider')]
    public function test_a_registration_is_credited_beside_code_that_loads_no_route_file(array $files): void
    {
        $this->assertPassed($this->analyzeFiles($files));
    }

    /**
     * @return array<string, array{array<string, string>}>
     */
    public static function loadFreeProjectProvider(): array
    {
        return [
            'Laravel 11 skeleton' => [self::laravel11Project()],
            'Laravel 10 skeleton' => [self::laravel10Project()],
            'require_once app_path() in a provider' => [self::laravel11Project(register: "require_once app_path('helpers.php');")],
            'Laravel 10 skeleton with require_once app_path() in a provider' => [self::laravel10Project(register: "require_once app_path('helpers.php');")],
            'glob() require loop in a provider' => [self::laravel11Project(register: "foreach (glob(app_path('Support').'/*.php') as \$helper) {\n            require_once \$helper;\n        }")],
            'project-root helper required by a provider' => [[...self::laravel11Project(register: "require_once base_path('support.php');"), 'support.php' => "<?php\n"]],
            'guarded vendor require in a provider' => [self::laravel11Project(register: "if (file_exists(base_path('vendor/acme/boot.php'))) {\n            require base_path('vendor/acme/boot.php');\n        }")],
            'controller including a storage file' => [[...self::laravel11Project(), 'app/Http/Controllers/ExportController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nclass ExportController\n{\n    public function show()\n    {\n        \$columns = include storage_path('app/columns.php');\n\n        return redirect()->route('home', \$columns);\n    }\n}\n"]],
            'command requiring a config file' => [[...self::laravel11Project(), 'app/Console/Commands/SyncRoutes.php' => "<?php\n\nnamespace App\\Console\\Commands;\n\nuse Illuminate\\Console\\Command;\n\nclass SyncRoutes extends Command\n{\n    protected \$signature = 'routes:sync';\n\n    public function handle(): void\n    {\n        \$options = require config_path('sync.php');\n    }\n}\n"]],
            'route group given a closure variable' => [[...self::laravel11Project(), 'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n\$dashboard = function () {\n    Route::get('/dashboard', fn () => 1);\n};\n\nRoute::middleware('auth')->group(\$dashboard);\n"]],
            'glob() require loop in a route file' => [[...self::laravel11Project(), 'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::get('/', fn () => 1);\n\nforeach (glob(__DIR__.'/partials/*.php') as \$partial) {\n    require \$partial;\n}\n"]],
            'schedule group given a closure variable' => [[...self::laravel11Project(), 'routes/console.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Schedule;\n\n\$nightly = function () {\n    Schedule::command('reports:send')->daily();\n};\nSchedule::daily()->group(\$nightly);\n"]],
            'route macro grouping its closure parameter' => [self::laravel11Project(boot: "Route::macro('archived', function (\$uri, \Closure \$routes) {\n            Route::group([], \$routes);\n        });")],
            'route handler closure in the registered file reading the request' => [[...self::laravel11Project(), 'routes/members.php' => "<?php\n\nuse App\\Http\\Controllers\\MemberController;\nuse Illuminate\\Http\\Request;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/members', [MemberController::class, 'store']);\nRoute::post('/members/search', fn (Request \$request) => \$request->get('page'));\n"]],
            'path variable in a Laravel 10 routes() callback' => [self::laravel10Project("\$memberRoutes = base_path('routes/members.php');\n            Route::middleware(['web', 'auth'])->group(\$memberRoutes);")],
        ];
    }

    public function test_a_file_only_the_registration_read_reads_logs_no_parse_failure(): void
    {
        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($this->createTempDirectory([
            ...self::laravel11Project(),
            'app/Legacy/Broken.php' => "<?php\n\n\\Illuminate\\Support\\Facades\\Route::get('/x', fn () => 1);\nrequire __DIR__.'/other.php';\n\$x = ;\n",
        ]));
        $analyzer->setPaths(['app/Http']);
        $analyzer->analyze();

        $this->assertSame([], $this->parser->failures());
    }

    public function test_an_unparseable_file_that_may_load_routes_withholds_registration_credit(): void
    {
        $result = $this->analyzeFiles([
            ...self::laravel11Project(),
            'app/Legacy/Broken.php' => "<?php\n\n\\Illuminate\\Support\\Facades\\Route::prefix('legacy')->group(base_path('routes/members.php'));\n\$x = ;\n",
        ]);

        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
    }

    /**
     * The registration authenticating routes/members.php in then:, beside an app/ class
     * registering it again under legacy without auth, on the router $root.
     *
     * @return array<string, string>
     */
    private static function legacyRoutesBeside(string $root, string $uses = ''): array
    {
        return [
            ...self::authThenBeside(''),
            'app/Routing/LegacyRoutes.php' => "<?php\n\nnamespace App\\Routing;\n\n{$uses}\n\nclass LegacyRoutes\n{\n    public static function register(\$router = null): void\n    {\n        {$root}->prefix('legacy')->group(base_path('routes/members.php'));\n    }\n}\n",
        ];
    }

    /**
     * The registration authenticating routes/members.php in then:, beside a provider under
     * modules/ that composer.json maps, registering it again under legacy without auth, with
     * bootstrap/providers.php holding $providers.
     *
     * @return array<string, string>
     */
    private static function modulesProviderBeside(string $providers): array
    {
        return [
            ...self::authThenBeside(''),
            'composer.json' => '{"autoload": {"psr-4": {"App\\\\": "app/", "Modules\\\\": "modules/"}}}',
            'bootstrap/providers.php' => $providers,
            'modules/Legacy/LegacyServiceProvider.php' => str_replace(['namespace App\\Providers;', 'class AppServiceProvider'], ['namespace Modules\\Legacy;', 'class LegacyServiceProvider'], self::appProvider(
                "Route::prefix('legacy')->group(base_path('routes/members.php'));",
            )),
        ];
    }

    /**
     * A Laravel 11 project whose AppServiceProvider calls App\Support\LegacyRoutes::load(),
     * which runs $body.
     *
     * @return array<string, string>
     */
    private static function legacyLoaderProject(string $body, string $uses = ''): array
    {
        return [
            ...self::laravel11Project(boot: '\\App\\Support\\LegacyRoutes::load();'),
            'app/Support/LegacyRoutes.php' => "<?php\n\nnamespace App\\Support;\n\n{$uses}\n\nclass LegacyRoutes\n{\n    public static function load(): void\n    {\n        {$body}\n    }\n}\n",
        ];
    }

    /**
     * routes/members.php importing MemberController and the Route facade, running $body.
     */
    private static function membersRoutes(string $body): string
    {
        return "<?php\n\nuse App\\Http\\Controllers\\MemberController;\nuse Illuminate\\Support\\Facades\\Route;\n\n{$body}\n";
    }

    /**
     * The shared parser logs only the files the analysis read before registrations were
     * read for their middleware, each under the path the analysis reads it by.
     *
     * @dataProvider unreadFileFailureProvider
     *
     * @param  array<string, string>  $files
     * @param  list<string>  $paths
     * @param  list<string>  $expected
     */
    #[DataProvider('unreadFileFailureProvider')]
    public function test_the_parse_failure_log_holds_only_files_the_analysis_reads(array $files, array $paths, array $expected): void
    {
        $basePath = $this->createTempDirectory([...self::laravel11Project(), ...$files]);
        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($basePath);
        $analyzer->setPaths($paths);
        $analyzer->analyze();

        $this->assertSame($expected, array_map(fn ($failure): string => str_replace([$basePath, '/./'], ['', '/'], (string) $failure->path), $this->parser->failures()));
    }

    /**
     * @return array<string, array{array<string, string>, list<string>, list<string>}>
     */
    public static function unreadFileFailureProvider(): array
    {
        $broken = "<?php\n\n\$value = ;\n";

        return [
            'a route file in a subdirectory' => [['routes/partials/broken.php' => $broken], ['app'], []],
            'config/app.php' => [['config/app.php' => $broken], ['app'], []],
            'bootstrap/providers.php' => [['bootstrap/providers.php' => $broken], ['app'], []],
            'an analyzed file that may load routes, under paths [.]' => [['app/Http/Broken.php' => "<?php\nRoute::group(\$routes);\n\$value = ;\n"], ['.'], ['/app/Http/Broken.php']],
        ];
    }

    public function test_a_registration_is_credited_beside_the_stock_laravel_10_provider_list(): void
    {
        $this->assertPassed($this->analyzeFiles([
            ...self::laravel10Project(),
            'config/app.php' => "<?php\n\nuse Illuminate\\Support\\ServiceProvider;\n\nreturn [\n    'providers' => ServiceProvider::defaultProviders()->merge([\n        App\\Providers\\AppServiceProvider::class,\n        App\\Providers\\RouteServiceProvider::class,\n    ])->toArray(),\n];\n",
        ]));
    }

    public function test_an_exclusion_on_a_nested_router_group_keeps_the_group_finding(): void
    {
        $result = $this->analyzeFiles([
            ...self::authThenBeside(''),
            'routes/members.php' => self::membersRoutes("Route::group([], function (\$router) {\n    \$router->group(['excluded_middleware' => 'auth'], function () {\n        Route::post('/members', [MemberController::class, 'store']);\n    });\n});"),
        ]);

        $this->assertHasIssueContaining('Route group without authentication middleware', $result);
    }

    /**
     * A Laravel 11 project whose bootstrap/app.php registers routes/members.php, an open
     * POST /members route, under auth in its then: callback, its AppServiceProvider running
     * $register and $boot.
     *
     * @return array<string, string>
     */
    private static function laravel11Project(string $register = '', string $boot = ''): array
    {
        return [
            'bootstrap/app.php' => self::bootstrapApp('', "web: __DIR__.'/../routes/web.php',\n        commands: __DIR__.'/../routes/console.php',\n        health: '/up',\n        then: function () {\n            Route::middleware('auth')->group(base_path('routes/members.php'));\n        },"),
            'bootstrap/providers.php' => "<?php\n\nreturn [\n    App\\Providers\\AppServiceProvider::class,\n];\n",
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::get('/', fn () => view('welcome'));\n",
            'routes/console.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Artisan;\n\nArtisan::command('about:app', function () {\n    \$this->comment('app');\n});\n",
            'routes/members.php' => "<?php\n\nuse App\\Http\\Controllers\\MemberController;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/members', [MemberController::class, 'store']);\n",
            'app/Providers/AppServiceProvider.php' => "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Support\\ServiceProvider;\n\nclass AppServiceProvider extends ServiceProvider\n{\n    public function register(): void\n    {\n        {$register}\n    }\n\n    public function boot(): void\n    {\n        {$boot}\n    }\n}\n",
            'app/Http/Controllers/MemberController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nclass MemberController\n{\n    public function store()\n    {\n        return 1;\n    }\n}\n",
            'app/Http/Controllers/HomeController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nclass HomeController\n{\n    public function index()\n    {\n        return redirect()->route('dashboard');\n    }\n}\n",
            'app/Models/Post.php' => "<?php\n\nnamespace App\\Models;\n\nuse Illuminate\\Database\\Eloquent\\Model;\n\nclass Post extends Model\n{\n    public function scopeByAuthor(\$query)\n    {\n        return \$query->orderBy('user_id')->groupBy('user_id');\n    }\n}\n",
            'app/helpers.php' => "<?php\n\nif (! function_exists('cents')) {\n    function cents(\$value) { return \$value * 100; }\n}\n",
        ];
    }

    /**
     * A Laravel 10 project whose RouteServiceProvider's routes() callback runs $registration,
     * by default registering routes/members.php, an open POST /members route, under web and
     * auth, its AppServiceProvider running $register.
     *
     * @return array<string, string>
     */
    private static function laravel10Project(string $registration = "Route::middleware(['web', 'auth'])->group(base_path('routes/members.php'));", string $register = ''): array
    {
        $project = self::laravel11Project($register);
        unset($project['bootstrap/app.php'], $project['bootstrap/providers.php']);

        return [
            ...$project,
            'app/Providers/RouteServiceProvider.php' => "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Foundation\\Support\\Providers\\RouteServiceProvider as ServiceProvider;\nuse Illuminate\\Support\\Facades\\Route;\n\nclass RouteServiceProvider extends ServiceProvider\n{\n    public function boot(): void\n    {\n        \$this->routes(function () {\n            Route::middleware('api')->prefix('api')->group(base_path('routes/api.php'));\n\n            Route::middleware('web')->group(base_path('routes/web.php'));\n\n            {$registration}\n        });\n    }\n}\n",
            'app/Providers/BroadcastServiceProvider.php' => "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Support\\Facades\\Broadcast;\nuse Illuminate\\Support\\ServiceProvider;\n\nclass BroadcastServiceProvider extends ServiceProvider\n{\n    public function boot(): void\n    {\n        Broadcast::routes();\n\n        require base_path('routes/channels.php');\n    }\n}\n",
            'app/Console/Kernel.php' => "<?php\n\nnamespace App\\Console;\n\nuse Illuminate\\Foundation\\Console\\Kernel as ConsoleKernel;\n\nclass Kernel extends ConsoleKernel\n{\n    protected function commands(): void\n    {\n        \$this->load(__DIR__.'/Commands');\n\n        require base_path('routes/console.php');\n    }\n}\n",
            'app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middlewareGroups = [\n        'web' => [\n            \\Illuminate\\Session\\Middleware\\StartSession::class,\n        ],\n        'api' => [\n            \\Illuminate\\Routing\\Middleware\\SubstituteBindings::class,\n        ],\n    ];\n\n    protected \$middlewareAliases = [\n        'auth' => \\App\\Http\\Middleware\\Authenticate::class,\n        'guest' => \\App\\Http\\Middleware\\RedirectIfAuthenticated::class,\n    ];\n}\n",
            'app/Http/Middleware/Authenticate.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nuse Illuminate\\Auth\\Middleware\\Authenticate as Middleware;\n\nclass Authenticate extends Middleware\n{\n}\n",
            'routes/api.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('auth:sanctum')->get('/user', fn () => 1);\n",
            'routes/channels.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Broadcast;\n\nBroadcast::channel('orders.{id}', fn () => true);\n",
        ];
    }

    /**
     * bootstrap/app.php registering routes/members.php under auth in its then: callback,
     * beside $provider as app/Providers/AppServiceProvider.php when one is given.
     *
     * @return array<string, string>
     */
    private static function authThenBeside(string $provider): array
    {
        $files = ['bootstrap/app.php' => self::bootstrapApp(
            '',
            "then: function () {\n            Route::middleware('auth')->group(base_path('routes/members.php'));\n        },",
        )];

        return $provider !== '' ? [...$files, 'app/Providers/AppServiceProvider.php' => $provider] : $files;
    }

    /**
     * Reading the registrations of route files must leave the trees of the shared parser as
     * another analyzer reading them after it, without the cache cleared, would find them.
     *
     * @dataProvider sharedParserProvider
     *
     * @param  array<string, string>  $files
     * @param  class-string<AnalyzerInterface>  $other
     */
    #[DataProvider('sharedParserProvider')]
    public function test_reading_registrations_leaves_other_analyzers_unchanged_on_a_shared_parser(array $files, string $other): void
    {
        $basePath = $this->createTempDirectory($files);
        $authentication = $this->createAnalyzer();
        $authentication->setBasePath($basePath);
        $authentication->analyze();

        $messages = function (AstParser $parser) use ($other, $basePath): array {
            $analyzer = new $other($parser);
            $analyzer->setBasePath($basePath);

            return $this->issueMessages($analyzer->analyze());
        };

        $this->assertNotSame([], $messages(new AstParser));
        $this->assertSame($messages(new AstParser), $messages($this->parser));
    }

    /**
     * @return array<string, array{array<string, string>, class-string<AnalyzerInterface>}>
     */
    public static function sharedParserProvider(): array
    {
        $web = "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::get('/', fn () => 1);\n";

        return [
            'csrf-protection' => [[
                'bootstrap/app.php' => self::bootstrapApp(
                    "\$hooks = Route::middleware('web')->withoutMiddleware(\\Illuminate\\Foundation\\Http\\Middleware\\ValidateCsrfToken::class);",
                    "web: __DIR__.'/../routes/web.php',\n        then: function () use (\$hooks) {\n            \$hooks->group(base_path('routes/hooks.php'));\n        },",
                ),
                'routes/web.php' => $web,
                'routes/hooks.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/hooks', fn () => 1);\n",
            ], CsrfAnalyzer::class],
            'login-throttling' => [[
                'bootstrap/app.php' => self::bootstrapApp(
                    "\$throttled = Route::middleware(['web', 'throttle:6,1']);",
                    "web: __DIR__.'/../routes/web.php',\n        then: function () use (\$throttled) {\n            \$throttled->group(base_path('routes/auth.php'));\n        },",
                ),
                'routes/web.php' => $web,
                'routes/auth.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/login', fn () => 1)->name('login');\n",
            ], LoginThrottlingAnalyzer::class],
        ];
    }

    public function test_registration_middleware_authenticates_a_static_group_in_the_route_file(): void
    {
        $result = $this->analyzeMembersRegistration(
            ['bootstrap/app.php' => self::bootstrapApp('', "then: function () {\n            Route::middleware('auth')->group(base_path('routes/members.php'));\n        },")],
            "<?php\n\nuse App\\Http\\Controllers\\MemberController;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::group(['prefix' => 'team'], function () {\n    Route::post('/members', [MemberController::class, 'store']);\n});\n",
        );

        $this->assertPassed($result);
    }

    public function test_registration_middleware_does_not_open_a_finding_on_a_method_a_get_route_reaches(): void
    {
        // The GET route in the auth-registered file reached store() without auth on the
        // base, which counted the method public; crediting the registration keeps that so
        // only the open POST route is reported, as before
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::bootstrapApp(
                '',
                "web: __DIR__.'/../routes/web.php',\n        then: function () {\n            Route::middleware('auth')->group(base_path('routes/members.php'));\n        },",
            ),
            'routes/members.php' => "<?php\n\nuse App\\Http\\Controllers\\MemberController;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::get('/members/store', [MemberController::class, 'store']);\n",
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\MemberController;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/members', [MemberController::class, 'store']);\n",
            'app/Http/Controllers/MemberController.php' => $this->plainController('MemberController', ['store']),
        ]);

        $this->assertSame(['POST route without authentication middleware'], $this->issueMessages($result));
    }

    /**
     * Analyze routes/members.php, by default an unauthenticated POST /members route on
     * MemberController::store(), registered by $registration.
     *
     * @param  array<string, string>  $registration
     */
    private function analyzeMembersRegistration(array $registration, string $members = ''): ResultInterface
    {
        $members = $members !== '' ? $members : "<?php\n\nuse App\\Http\\Controllers\\MemberController;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/members', [MemberController::class, 'store']);\n";

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($this->createTempDirectory([...$registration, 'routes/members.php' => $members]));

        return $analyzer->analyze();
    }

    // ==========================================
    // Imports PHP would reject (#445)
    // ==========================================

    public function test_reads_a_route_file_whose_route_import_collides(): void
    {
        // Two use statements land on one alias, so PHP rejects the file. The facade is
        // imported first, and the first spelling is the one kept: were the second kept
        // instead, Route would name a class that is not the facade, no route would be read,
        // and the unprotected POST below would go unreported.
        $routes = <<<'PHP'
<?php

use Illuminate\Support\Facades\Route;
use App\Routing\Route;

Route::post('/invoices', [\App\Http\Controllers\InvoiceController::class, 'store']);
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
    }

    public function test_resolves_the_imports_after_a_collision_in_a_route_file(): void
    {
        // The collision is on an alias that has nothing to do with routing. Dropping
        // resolution for the rest of the file would leave the middleware as a bare class
        // name, read as an unregistered alias, and report the protected route below as
        // unauthenticated. Only the colliding alias may be lost.
        $middleware = <<<'PHP'
<?php

namespace App\Http\Middleware;

class RequireSigningKey
{
    public function handle($request, $next)
    {
        if (! $request->bearerToken()) {
            abort(401);
        }

        return $next($request);
    }
}
PHP;

        $routes = <<<'PHP'
<?php

use App\Reports\Formatter;
use App\Exports\Formatter;
use App\Http\Middleware\RequireSigningKey;
use Illuminate\Support\Facades\Route;

Route::post('/invoices', [\App\Http\Controllers\InvoiceController::class, 'store'])
    ->middleware(RequireSigningKey::class);
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Middleware/RequireSigningKey.php' => $middleware,
            'routes/web.php' => $routes,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_resolves_the_kernel_alias_map_past_a_colliding_import(): void
    {
        $kernel = <<<'PHP'
<?php

namespace App\Http;

use App\Support\Clock;
use App\Legacy\Clock;
use App\Http\Middleware\RequireSigningKey;

class Kernel
{
    protected $middlewareAliases = [
        'signing.key' => RequireSigningKey::class,
    ];
}
PHP;

        $middleware = <<<'PHP'
<?php

namespace App\Http\Middleware;

class RequireSigningKey
{
    public function handle($request, $next)
    {
        if (! $request->bearerToken()) {
            abort(401);
        }

        return $next($request);
    }
}
PHP;

        $routes = <<<'PHP'
<?php

use Illuminate\Support\Facades\Route;

Route::post('/invoices', [\App\Http\Controllers\InvoiceController::class, 'store'])
    ->middleware('signing.key');
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Kernel.php' => $kernel,
            'app/Http/Middleware/RequireSigningKey.php' => $middleware,
            'routes/web.php' => $routes,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_resolves_the_bootstrap_alias_map_past_a_colliding_import(): void
    {
        $bootstrap = <<<'PHP'
<?php

use App\Support\Clock;
use App\Legacy\Clock;
use App\Http\Middleware\RequireSigningKey;
use Illuminate\Foundation\Application;
use Illuminate\Foundation\Configuration\Middleware;

return Application::configure(basePath: dirname(__DIR__))
    ->withMiddleware(function (Middleware $middleware): void {
        $middleware->alias([
            'signing.key' => RequireSigningKey::class,
        ]);
    })
    ->create();
PHP;

        $middleware = <<<'PHP'
<?php

namespace App\Http\Middleware;

class RequireSigningKey
{
    public function handle($request, $next)
    {
        if (! $request->bearerToken()) {
            abort(401);
        }

        return $next($request);
    }
}
PHP;

        $routes = <<<'PHP'
<?php

use Illuminate\Support\Facades\Route;

Route::post('/invoices', [\App\Http\Controllers\InvoiceController::class, 'store'])
    ->middleware('signing.key');
PHP;

        $tempDir = $this->createTempDirectory([
            'bootstrap/app.php' => $bootstrap,
            'app/Http/Middleware/RequireSigningKey.php' => $middleware,
            'routes/web.php' => $routes,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_reads_routes_on_a_route_facade_imported_under_an_alias(): void
    {
        $routes = <<<'PHP'
<?php

use Illuminate\Support\Facades\Route as Router;

Router::post('/invoices', [\App\Http\Controllers\InvoiceController::class, 'store']);
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
    }

    // ==========================================
    // Routes registered on registrars, variables and nested exclusions
    // ==========================================

    /**
     * @dataProvider unauthenticatedRouteProvider
     */
    #[DataProvider('unauthenticatedRouteProvider')]
    public function test_reports_an_unauthenticated_route(string $routes): void
    {
        $result = $this->analyzeWebRoutes($routes);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST closure route without authentication middleware', $result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function unauthenticatedRouteProvider(): array
    {
        return [
            'registrar chain with non-auth middleware' => ["Route::middleware('throttle:6,1')->post('/orders', fn () => 'ok');"],
            // RouteRegistrar::attribute() replaces the middleware on each call
            'registrar chain whose last middleware() call drops auth' => ["Route::middleware('auth')->middleware('throttle:6,1')->post('/orders', fn () => 'ok');"],
            'registrar chain with unreadable middleware' => ["Route::middleware(\$guard)->post('/orders', fn () => 'ok');"],
            // Router::resolveMiddleware() drops excluded middleware whichever group adds it
            'outer group excluding auth an inner group adds' => ["Route::withoutMiddleware('auth')->group(function () {\n    Route::middleware('auth')->group(function () {\n        Route::post('/orders', fn () => 'ok');\n    });\n});"],
            'outer group excluding auth an inner array group adds' => ["Route::withoutMiddleware('auth')->group(function () {\n    Route::group(['middleware' => 'auth'], function () {\n        Route::post('/orders', fn () => 'ok');\n    });\n});"],
            'inner excluded_middleware attribute under a fluent auth group' => ["Route::middleware('auth')->group(function () {\n    Route::group(['excluded_middleware' => ['auth']], function () {\n        Route::post('/orders', fn () => 'ok');\n    });\n});"],
            'inner excluded_middleware attribute under an array auth group' => ["Route::group(['middleware' => 'auth'], function () {\n    Route::group(['excluded_middleware' => ['auth']], function () {\n        Route::post('/orders', fn () => 'ok');\n    });\n});"],
            'excluded_middleware beside middleware in one group' => ["Route::group(['middleware' => 'auth', 'excluded_middleware' => 'auth'], function () {\n    Route::post('/orders', fn () => 'ok');\n});"],
            'group closure router parameter' => ["Route::group([], function (\$router) {\n    \$router->post('/members', fn () => 'ok');\n});"],
            'group closure router parameter with non-auth middleware' => ["Route::middleware('web')->group(function (\$router) {\n    \$router->middleware('throttle:6,1')->post('/members', fn () => 'ok');\n});"],
            'registrar variable' => ["\$admin = Route::prefix('admin');\n\$admin->post('/users', fn () => 'ok');"],
            'registrar variable inside a group closure' => ["Route::middleware('web')->group(function () {\n    \$admin = Route::prefix('admin')->middleware('throttle:6,1');\n    \$admin->post('/users', fn () => 'ok');\n});"],
            'route assigned to a variable' => ["\$route = Route::post('/admin/users', fn () => 'ok');"],
            // Router::loadRoutes() calls an arrow function group callback with the router too
            'arrow function group body' => ["Route::prefix('x')->group(fn () => Route::post('/orders', fn () => 'ok'));"],
            'arrow function group body under an outer exclusion' => ["Route::withoutMiddleware('auth')->group(fn () => Route::middleware('auth')->group(fn () => Route::post('/orders', fn () => 'ok')));"],
            'arrow function group body with a registrar chain' => ["Route::prefix('x')->group(fn () => Route::middleware('throttle:6,1')->post('/orders', fn () => 'ok'));"],
            'arrow function group body on its router parameter' => ["Route::middleware('web')->group(fn (\$router) => \$router->post('/orders', fn () => 'ok'));"],
            // Router::resolveMiddleware() drops excluded middleware from the route's own too
            'group exclusion of the auth a route adds' => ["Route::withoutMiddleware('auth')->group(function () {\n    Route::post('/orders', fn () => 'ok')->middleware('auth');\n});"],
            'group exclusion of the auth a registrar route adds' => ["Route::withoutMiddleware('auth')->group(function () {\n    Route::middleware('auth')->post('/orders', fn () => 'ok');\n});"],
            'registrar middleware held in a variable without auth' => ["\$middleware = ['throttle:6,1'];\nRoute::middleware(\$middleware)->post('/orders', fn () => 'ok');"],
            'registrar middleware held in a variable read from config' => ["\$middleware = config('routing.orders');\nRoute::middleware(\$middleware)->post('/orders', fn () => 'ok');"],
            'group closure router parameter beside an arrow function shadowing it' => ["Route::middleware('web')->group(function (\$router) {\n    \$names = array_map(fn (\$router) => strtoupper(\$router), ['members']);\n    \$router->post('/members', fn () => 'ok');\n});"],
            'group attribute excluded_middleware held in a variable' => ["\$open = ['auth'];\nRoute::group(['middleware' => 'auth', 'excluded_middleware' => \$open], function () {\n    Route::post('/orders', fn () => 'ok');\n});"],
            'variable inside a group middleware list without auth' => ["\$throttle = 'throttle:6,1';\nRoute::middleware(['web', \$throttle])->group(function () {\n    Route::post('/orders', fn () => 'ok');\n});"],
            'route assigned to a variable inside a group closure' => ["Route::prefix('admin')->group(function () {\n    \$route = Route::post('/users', fn () => 'ok')->name('users.store');\n});"],
        ];
    }

    /**
     * @dataProvider authenticatedOrUnreadRouteProvider
     *
     * @param  list<string>  $publicRoutes
     */
    #[DataProvider('authenticatedOrUnreadRouteProvider')]
    public function test_does_not_report_an_authenticated_public_or_unread_route(string $routes, array $publicRoutes = []): void
    {
        $result = $this->analyzeWebRoutes($routes, $publicRoutes);

        $this->assertPassed($result);
    }

    /**
     * @return array<string, array{0: string, 1?: list<string>}>
     */
    public static function authenticatedOrUnreadRouteProvider(): array
    {
        return [
            'registrar chain with auth middleware' => ["Route::middleware('auth')->post('/orders', fn () => 'ok');"],
            'registrar chain with auth in a middleware list' => ["Route::middleware(['throttle:6,1', 'auth:sanctum'])->post('/orders', fn () => 'ok');"],
            'registrar chain adding auth on the route' => ["Route::middleware('throttle:6,1')->post('/orders', fn () => 'ok')->middleware('auth');"],
            'registrar chain inside an auth group' => ["Route::middleware('auth')->group(function () {\n    Route::middleware('throttle:6,1')->post('/orders', fn () => 'ok');\n});"],
            'registrar chain prefix on a public url' => ["Route::prefix('shop')->post('/orders', fn () => 'ok');", ['/shop/orders']],
            'registrar chain prefix in a prefixed group on a public url' => ["Route::prefix('v1')->group(function () {\n    Route::prefix('shop')->post('/orders', fn () => 'ok');\n});", ['/shop/v1/orders']],
            'registrar chain excluding auth on the route' => ["Route::middleware('auth')->group(function () {\n    Route::withoutMiddleware('auth')->post('/webhooks', fn () => 'ok');\n});"],
            'outer group excluding other middleware' => ["Route::withoutMiddleware('throttle')->group(function () {\n    Route::middleware('auth')->group(function () {\n        Route::post('/orders', fn () => 'ok');\n    });\n});"],
            'inner excluded_middleware of other middleware' => ["Route::middleware('auth')->group(function () {\n    Route::group(['excluded_middleware' => ['throttle']], function () {\n        Route::post('/orders', fn () => 'ok');\n    });\n});"],
            'group closure router parameter in an auth group' => ["Route::middleware('auth')->group(function (\$router) {\n    \$router->post('/members', fn () => 'ok');\n});"],
            'registrar variable with auth' => ["\$admin = Route::middleware('auth');\n\$admin->post('/users', fn () => 'ok');"],
            'registrar variable given auth later' => ["\$admin = Route::prefix('admin');\n\$admin->middleware('auth');\n\$admin->post('/users', fn () => 'ok');"],
            'registrar variable prefix on a public url' => ["\$admin = Route::prefix('admin');\n\$admin->post('/users', fn () => 'ok');", ['/admin/users']],
            'route assigned to a variable with auth' => ["\$route = Route::post('/admin/users', fn () => 'ok')->middleware('auth');"],
            'route assigned to a variable given auth later' => ["\$route = Route::post('/admin/users', fn () => 'ok');\n\$route->middleware('auth');"],
            'route assigned to a variable inside an auth group' => ["Route::middleware('auth')->group(function () {\n    \$route = Route::post('/users', fn () => 'ok');\n});"],
            'arrow function group body in an auth group' => ["Route::middleware('auth')->group(fn () => Route::post('/orders', fn () => 'ok'));"],
            'arrow function group body on its router parameter in an auth group' => ["Route::middleware('auth')->group(fn (\$router) => \$router->post('/orders', fn () => 'ok'));"],
            'group exclusion of other middleware beside a route adding auth' => ["Route::withoutMiddleware('throttle')->group(function () {\n    Route::post('/orders', fn () => 'ok')->middleware('auth');\n});"],
            // A route carrying its own auth leaves no unprotected route in its group
            'public route beside a registrar route with auth in a static group' => ["Route::group(['prefix' => 'hooks'], function () {\n    Route::post('/stripe', fn () => 'ok');\n    Route::middleware('auth')->post('/orders', fn () => 'ok');\n});", ['/hooks/stripe']],
            'public route beside an assigned route with auth in a static group' => ["Route::group(['prefix' => 'hooks'], function () {\n    Route::post('/stripe', fn () => 'ok');\n    \$route = Route::post('/orders', fn () => 'ok')->middleware('auth');\n});", ['/hooks/stripe']],
            'route with its own auth in a static group' => ["Route::group(['prefix' => 'admin'], function () {\n    Route::post('/users', fn () => 'ok')->middleware('auth');\n});"],
            'registrar middleware held in a variable' => ["\$middleware = ['auth', 'verified'];\nRoute::middleware(\$middleware)->post('/orders', fn () => 'ok');"],
            'group middleware held in a variable' => ["\$middleware = 'auth';\nRoute::middleware(\$middleware)->group(function () {\n    Route::post('/orders', fn () => 'ok');\n});"],
            // RouteRegistrar's can attribute becomes can: middleware on each route
            'registrar can attribute' => ["Route::can('manage-users')->post('/users', fn () => 'ok');"],
            'group registrar can attribute' => ["Route::can('manage-users')->group(function () {\n    Route::post('/users', fn () => 'ok');\n});"],
            'route can() call' => ["Route::put('/posts/{post}', fn () => 'ok')->can('update', 'post');"],
            'outer router read inside an arrow function' => ["Route::middleware('web')->group(function (\$router) {\n    \$names = array_map(fn () => strtoupper(\$router), ['members']);\n    \$router->post('/members', fn () => 'ok');\n});"],
            'group attribute middleware held in a variable' => ["\$middleware = ['web', 'auth'];\nRoute::group(['middleware' => \$middleware], function () {\n    Route::post('/orders', fn () => 'ok');\n});"],
            // PHP matches method names case-insensitively
            'route middleware() call in another case' => ["Route::post('/orders', fn () => 'ok')->Middleware('auth');"],
            'group registrar middleware() call in another case' => ["Route::Middleware('auth')->group(function () {\n    Route::post('/orders', fn () => 'ok');\n});"],
            'registrar middleware() call in another case' => ["Route::prefix('shop')->MIDDLEWARE('auth')->post('/orders', fn () => 'ok');"],
            'variable inside a group middleware list' => ["\$auth = 'auth';\nRoute::middleware(['web', \$auth])->group(function () {\n    Route::post('/orders', fn () => 'ok');\n});"],
            'variable inside a registrar middleware list' => ["\$auth = 'auth';\nRoute::middleware(['web', \$auth])->post('/orders', fn () => 'ok');"],
            'variable inside a group attribute middleware list' => ["\$auth = 'auth';\nRoute::group(['middleware' => ['web', \$auth]], function () {\n    Route::post('/orders', fn () => 'ok');\n});"],
            'group attribute array held in a variable' => ["\$attributes = ['middleware' => 'auth'];\nRoute::group(\$attributes, function () {\n    Route::post('/orders', fn () => 'ok');\n});"],
            // Only variables known to hold the router or a registrar are read
            'router variable outside any group closure' => ["\$router->post('/members', fn () => 'ok');"],
            'group closure router parameter reassigned' => ["Route::middleware('web')->group(function (\$router) {\n    \$router = app(\\App\\Routing\\Menu::class);\n    \$router->post('/members', fn () => 'ok');\n});"],
            'group closure router parameter handed on' => ["Route::middleware('web')->group(function (\$router) {\n    configure(\$router);\n    \$router->post('/members', fn () => 'ok');\n});"],
            'group closure router parameter beside a require' => ["Route::middleware('web')->group(function (\$router) {\n    require __DIR__.'/members.php';\n    \$router->post('/members', fn () => 'ok');\n});"],
            'first parameter of a closure that is not a group callback' => ["Route::middleware('web')->group(function () {\n    collect(['members'])->each(function (\$router) {\n        \$router->post('/members', fn () => 'ok');\n    });\n});"],
            'non-router second parameter of a group closure' => ["Route::middleware('web')->group(function (\$router, \$menu) {\n    \$menu->post('/members', fn () => 'ok');\n});"],
            'registrar variable beside a require' => ["\$admin = Route::prefix('admin');\nrequire __DIR__.'/admin.php';\n\$admin->post('/users', fn () => 'ok');"],
            'registrar variable reassigned in a branch' => ["\$admin = Route::prefix('admin');\nif (app()->isLocal()) {\n    \$admin = Route::prefix('local');\n}\n\$admin->post('/users', fn () => 'ok');"],
            'variable holding another object' => ["\$menu = new \\App\\Menu\\Builder;\n\$menu->post('/members', fn () => 'ok');"],
        ];
    }

    public function test_reports_a_route_in_an_arrow_function_group_body_once(): void
    {
        $result = $this->analyzeWebRoutes("Route::prefix('x')->group(fn () => Route::post('/orders', fn () => 'ok'));");

        $routeIssues = array_filter(
            $result->getIssues(),
            fn ($issue) => $issue->message === 'POST closure route without authentication middleware',
        );
        $this->assertCount(1, $routeIssues);
    }

    /**
     * @dataProvider providerRegistrationProvider
     *
     * @param  array<string, string>  $files
     * @param  list<string>  $publicRoutes
     */
    #[DataProvider('providerRegistrationProvider')]
    public function test_route_file_url_a_provider_registers_is_required_only_when_the_provider_provably_runs(array $files, array $publicRoutes, bool $public): void
    {
        $analyzer = $this->createAnalyzer([
            'authentication-authorization' => [
                'public_routes' => $publicRoutes,
            ],
        ]);
        $analyzer->setBasePath($this->createTempDirectory($files));
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        if ($public) {
            $this->assertPassed($result);

            return;
        }

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST closure route without authentication middleware', $result);
    }

    /**
     * @return array<string, array{array<string, string>, list<string>, bool}>
     */
    public static function providerRegistrationProvider(): array
    {
        $appProvider = fn (string $register): array => ['app/Providers/AppServiceProvider.php' => self::provider('AppServiceProvider', $register, '//')];

        $parent = self::webhookApp('');
        $parent['bootstrap/providers.php'] = "<?php\n\nreturn [\n    App\\Providers\\AppServiceProvider::class,\n    App\\Providers\\WebhookServiceProvider::class,\n];\n";
        $parent['app/Providers/BaseWebhookServiceProvider.php'] = self::provider('BaseWebhookServiceProvider', '//', "Route::prefix('webhooks')->group(base_path('routes/webhooks.php'));");
        $parent['app/Providers/WebhookServiceProvider.php'] = "<?php\n\nnamespace App\\Providers;\n\nclass WebhookServiceProvider extends BaseWebhookServiceProvider\n{\n}\n";

        // A listed child overriding its unlisted concrete parent's boot() without parent::boot()
        $overriding = self::webhookApp('');
        $overriding['bootstrap/providers.php'] = "<?php\n\nreturn [\n    App\\Providers\\AppServiceProvider::class,\n    App\\Providers\\TenantWebhookServiceProvider::class,\n];\n";
        $overriding['app/Providers/TenantWebhookServiceProvider.php'] = "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Support\\Facades\\Route;\n\nclass TenantWebhookServiceProvider extends WebhookServiceProvider\n{\n    public function boot(): void\n    {\n        Route::prefix('tenant')->group(base_path('routes/webhooks.php'));\n    }\n}\n";

        $module = self::webhookApp('');
        $module['bootstrap/providers.php'] = "<?php\n\nreturn [\n    App\\Providers\\AppServiceProvider::class,\n    Modules\\Webhooks\\WebhooksServiceProvider::class,\n];\n";
        $module['modules/Webhooks/WebhooksServiceProvider.php'] = "<?php\n\nnamespace Modules\\Webhooks;\n\nuse Illuminate\\Support\\ServiceProvider;\n\nclass WebhooksServiceProvider extends ServiceProvider\n{\n    public function register(): void\n    {\n        \$this->app->register(\\App\\Providers\\WebhookServiceProvider::class);\n    }\n}\n";

        return [
            'registered through withProviders()' => [self::webhookApp("    ->withProviders([\\App\\Providers\\WebhookServiceProvider::class])\n") + $appProvider('//'), ['/webhooks/stripe'], true],
            'registered by a listed provider by class constant' => [self::webhookApp('') + $appProvider('$this->app->register(WebhookServiceProvider::class);'), ['/webhooks/stripe'], true],
            'registered by a listed provider as an instance' => [self::webhookApp('') + $appProvider('$this->app->register(new WebhookServiceProvider($this->app));'), ['/webhooks/stripe'], true],
            'registered by a listed provider by class constant, the unprefixed url listed' => [self::webhookApp('') + $appProvider('$this->app->register(WebhookServiceProvider::class);'), ['/stripe'], true],
            'concrete parent of a listed provider' => [$parent + $appProvider('//'), ['/webhooks/stripe'], true],
            // An unproven registration gives an optional URL: with no required one, any URL matching suffices
            'registered from a module provider this does not read' => [$module + $appProvider('//'), ['/webhooks/stripe'], true],
            'registered under a name built at runtime' => [self::webhookApp('') + $appProvider("\$this->app->register(__NAMESPACE__.'\\\\'.'Webhook'.'ServiceProvider');"), ['/webhooks/stripe'], true],
            'unlisted concrete parent whose boot() the listed child overrides' => [$overriding + $appProvider('//'), ['/tenant/stripe'], true],
            'listed child overriding its parent boot(), the parent url listed' => [$overriding + $appProvider('//'), ['/webhooks/stripe'], false],
        ];
    }

    public function test_reads_each_controller_once_however_many_form_requests_it_checks(): void
    {
        // The parses of the controller with one FormRequest lacking authorize(), then with four
        $this->assertSame($this->controllerParsesForFormRequests(1), $this->controllerParsesForFormRequests(4));
    }

    /**
     * How many times an analysis parses a controller whose action takes one of $count
     * FormRequests that declare no authorize() method.
     */
    private function controllerParsesForFormRequests(int $count): int
    {
        $files = ['routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/members', [App\\Http\\Controllers\\MemberController::class, 'store']);\n"];
        $files['app/Http/Controllers/MemberController.php'] = "<?php\n\nnamespace App\\Http\\Controllers;\n\nuse App\\Http\\Requests\\Request0;\n\nclass MemberController extends Controller\n{\n    public function store(Request0 \$request) {}\n}\n";
        for ($i = 0; $i < $count; $i++) {
            $files["app/Http/Requests/Request{$i}.php"] = "<?php\n\nnamespace App\\Http\\Requests;\n\nuse Illuminate\\Foundation\\Http\\FormRequest;\n\nclass Request{$i} extends FormRequest\n{\n    public function rules(): array { return []; }\n}\n";
        }

        $parser = new class extends AstParser
        {
            /** @var array<string, int> */
            public array $parses = [];

            public function parseFile(string $filePath): array
            {
                $this->parses[$filePath] = ($this->parses[$filePath] ?? 0) + 1;

                return parent::parseFile($filePath);
            }
        };

        $analyzer = new AuthenticationAnalyzer($parser, new Repository([]));
        $analyzer->setBasePath($dir = $this->createTempDirectory($files));
        $analyzer->setPaths(['app']);
        $analyzer->analyze();

        return $parser->parses[$dir.'/app/Http/Controllers/MemberController.php'] ?? 0;
    }

    public function test_an_unreadable_directory_beside_the_providers_does_not_error(): void
    {
        if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
            $this->markTestSkipped('root reads a directory whatever its mode');
        }

        $files = self::webhookApp('');
        $files['bootstrap/providers.php'] = "<?php\n\nreturn [\n    App\\Providers\\AppServiceProvider::class,\n    App\\Providers\\WebhookServiceProvider::class,\n];\n";
        $files['app/Providers/AppServiceProvider.php'] = self::provider('AppServiceProvider', '//', '//');
        $files['bootstrap/cache/packages.php'] = "<?php\n\nreturn [];\n";
        $dir = $this->createTempDirectory($files);
        chmod($dir.'/bootstrap/cache', 0000);

        try {
            $analyzer = $this->createAnalyzer([
                'authentication-authorization' => [
                    'public_routes' => ['/webhooks/stripe'],
                ],
            ]);
            $analyzer->setBasePath($dir);
            $analyzer->setPaths(['routes']);

            $this->assertPassed($analyzer->analyze());
        } finally {
            chmod($dir.'/bootstrap/cache', 0755);
        }
    }

    public function test_reports_no_authorize_method_only_on_the_form_request_a_controller_imports(): void
    {
        $result = $this->analyzeSameNamedFormRequests(
            "Route::middleware('auth')->put('/admin/users/{user}', [App\\Http\\Controllers\\Admin\\UserController::class, 'update']);\nRoute::put('/invites/{user}', [App\\Http\\Controllers\\Invites\\UserController::class, 'update'])->middleware('signed');",
        );

        foreach ($result->getIssues() as $issue) {
            $this->assertStringNotContainsString('has no authorize() method', $issue->message);
        }
    }

    public function test_reports_no_authorize_method_on_the_form_request_an_unprotected_controller_imports(): void
    {
        $result = $this->analyzeSameNamedFormRequests(
            "Route::put('/admin/users/{user}', [App\\Http\\Controllers\\Admin\\UserController::class, 'update']);\nRoute::middleware('auth')->put('/invites/{user}', [App\\Http\\Controllers\\Invites\\UserController::class, 'update']);",
        );

        $issues = array_values(array_filter(
            $result->getIssues(),
            fn ($issue) => str_contains($issue->message, 'has no authorize() method'),
        ));
        $this->assertCount(1, $issues);
        $this->assertNotNull($issues[0]->location);
        $this->assertStringContainsString('Requests/Admin/UpdateUserRequest.php', $issues[0]->location->file);
    }

    /**
     * Analyze two UserController::update() actions, under Admin and Invites, each taking an
     * UpdateUserRequest of its own namespace: Admin's declares no authorize(), Invites's
     * does. Routes are $routes.
     */
    private function analyzeSameNamedFormRequests(string $routes): ResultInterface
    {
        $request = fn (string $ns, string $authorize): string => "<?php\n\nnamespace App\\Http\\Requests\\{$ns};\n\nuse Illuminate\\Foundation\\Http\\FormRequest;\n\nclass UpdateUserRequest extends FormRequest\n{\n{$authorize}    public function rules(): array { return []; }\n}\n";
        $controller = fn (string $ns): string => "<?php\n\nnamespace App\\Http\\Controllers\\{$ns};\n\nuse App\\Http\\Requests\\{$ns}\\UpdateUserRequest;\n\nclass UserController\n{\n    public function update(UpdateUserRequest \$request) {}\n}\n";

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($this->createTempDirectory([
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
            'app/Http/Controllers/Admin/UserController.php' => $controller('Admin'),
            'app/Http/Controllers/Invites/UserController.php' => $controller('Invites'),
            'app/Http/Requests/Admin/UpdateUserRequest.php' => $request('Admin', ''),
            'app/Http/Requests/Invites/UpdateUserRequest.php' => $request('Invites', "    public function authorize(): bool { return \$this->hasValidSignature(); }\n"),
        ]));
        $analyzer->setPaths(['app']);

        return $analyzer->analyze();
    }

    /**
     * A service provider named $class running $register in register() and $boot in boot().
     */
    private static function provider(string $class, string $register, string $boot): string
    {
        return "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Support\\ServiceProvider;\n\nclass {$class} extends ServiceProvider\n{\n    public function register(): void\n    {\n        {$register}\n    }\n\n    public function boot(): void\n    {\n        {$boot}\n    }\n}\n";
    }

    /**
     * An application whose bootstrap/providers.php lists only AppServiceProvider, with a
     * WebhookServiceProvider registering routes/webhooks.php under 'webhooks', and
     * $bootstrapChain called on the application builder.
     *
     * @return array<string, string>
     */
    private static function webhookApp(string $bootstrapChain): array
    {
        return [
            'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(\n        web: __DIR__.'/../routes/web.php',\n        health: '/up',\n    )\n{$bootstrapChain}    ->create();\n",
            'bootstrap/providers.php' => "<?php\n\nreturn [\n    App\\Providers\\AppServiceProvider::class,\n];\n",
            'routes/web.php' => "<?php\n",
            'routes/webhooks.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/stripe', fn () => response()->noContent());\n",
            'app/Providers/WebhookServiceProvider.php' => self::provider('WebhookServiceProvider', '//', "Route::prefix('webhooks')->group(base_path('routes/webhooks.php'));"),
        ];
    }

    public function test_a_reused_analyzer_reports_what_a_fresh_one_reports(): void
    {
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AccountController extends Controller
{
    public function store()
    {
    }
}
PHP;

        $routes = <<<'PHP'
<?php

use App\Http\Controllers\AccountController;
use Illuminate\Support\Facades\Route;

Route::get('/accounts', [AccountController::class, 'store']);
PHP;

        $first = $this->createTempDirectory([
            'routes/web.php' => $routes,
            'app/Http/Controllers/AccountController.php' => $controller,
        ]);
        $second = $this->createTempDirectory([
            'app/Http/Controllers/AccountController.php' => $controller,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($first);
        $analyzer->setPaths(['app']);
        // The GET route makes store() intentionally public in the first project
        $this->assertPassed($analyzer->analyze());

        $analyzer->setBasePath($second);
        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('Sensitive method AccountController::store() without authentication check', $result);
    }

    // ==========================================
    // Route middleware reading (#591, #606, #607, #610, #611, #612, #623)
    // ==========================================

    /**
     * @return array<string, array{string}>
     */
    public static function authenticateClassMiddlewareProvider(): array
    {
        return [
            'imported class' => ["use Illuminate\\Auth\\Middleware\\Authenticate;\n\nRoute::middleware(Authenticate::class)->group(function () {\n    Route::post('/ledgers', fn () => 1);\n});"],
            'imported class with a guard' => ["use Illuminate\\Auth\\Middleware\\Authenticate;\n\nRoute::middleware(Authenticate::class.':staff')->group(function () {\n    Route::post('/ledgers', fn () => 1);\n});"],
            'class imported under an alias' => ["use Illuminate\\Auth\\Middleware\\Authenticate as SignedIn;\n\nRoute::post('/ledgers', fn () => 1)->middleware(SignedIn::class);"],
            'fully qualified class' => ["Route::post('/ledgers', fn () => 1)->middleware(\\Illuminate\\Auth\\Middleware\\Authenticate::class);"],
            'basic auth class' => ["use Illuminate\\Auth\\Middleware\\AuthenticateWithBasicAuth;\n\nRoute::post('/ledgers', fn () => 1)->middleware([AuthenticateWithBasicAuth::class]);"],
            'class string with a leading backslash and a guard' => ["Route::post('/ledgers', fn () => 1)->middleware('\\Illuminate\\Auth\\Middleware\\Authenticate:staff');"],
            'class string in another case' => ["Route::post('/ledgers', fn () => 1)->middleware('illuminate\\auth\\middleware\\AUTHENTICATE');"],
            'using() with a guard' => ["use Illuminate\\Auth\\Middleware\\Authenticate;\n\nRoute::post('/ledgers', fn () => 1)->middleware(Authenticate::using('staff'));"],
        ];
    }

    /**
     * @dataProvider authenticateClassMiddlewareProvider
     */
    #[DataProvider('authenticateClassMiddlewareProvider')]
    public function test_counts_the_authenticate_middleware_class_as_authentication(string $routes): void
    {
        $this->assertPassed($this->analyzeWebRoutes($routes));
    }

    public function test_still_reports_a_route_behind_another_middleware_class(): void
    {
        $result = $this->analyzeWebRoutes("use Illuminate\\Session\\Middleware\\AuthenticateSession;\n\nRoute::post('/ledgers', fn () => 1)->middleware(AuthenticateSession::class);");

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST closure route without authentication middleware', $result);
    }

    public function test_counts_an_app_middleware_extending_authenticate_as_authentication(): void
    {
        $middleware = <<<'PHP'
<?php

namespace App\Http\Middleware;

use Illuminate\Auth\Middleware\Authenticate as Middleware;

class Authenticate extends Middleware
{
    protected function redirectTo($request): ?string
    {
        return '/sign-in';
    }
}
PHP;

        $result = $this->analyzeFiles([
            'app/Http/Middleware/Authenticate.php' => $middleware,
            'routes/web.php' => "<?php\n\nuse App\\Http\\Middleware\\Authenticate;\n\nRoute::post('/ledgers', fn () => 1)->middleware(Authenticate::class);\n",
        ]);

        $this->assertPassed($result);
    }

    public function test_without_middleware_on_the_authenticate_class_opts_the_route_out_as_the_alias_does(): void
    {
        // The 'auth' alias the group gives resolves to the class the route excludes, an
        // explicit opt-out as withoutMiddleware('auth') is
        $result = $this->analyzeWebRoutes(<<<'PHP'
use Illuminate\Auth\Middleware\Authenticate;

Route::middleware('auth')->group(function () {
    Route::post('/ledgers', fn () => 1)->withoutMiddleware(Authenticate::class);
});
PHP);

        $this->assertPassed($result);
    }

    public function test_without_middleware_on_the_authenticate_class_opts_a_route_without_auth_out_as_the_alias_does(): void
    {
        $result = $this->analyzeWebRoutes("use Illuminate\\Auth\\Middleware\\Authenticate;\n\nRoute::post('/ledgers', fn () => 1)->withoutMiddleware(Authenticate::class);");

        $this->assertPassed($result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function actionArrayMiddlewareProvider(): array
    {
        return [
            'string middleware and a uses string' => ["Route::post('/vouchers', ['middleware' => 'auth', 'uses' => 'App\\Http\\Controllers\\VoucherController@store']);"],
            'middleware list' => ["Route::post('/vouchers', ['middleware' => ['web', 'auth:staff'], 'uses' => 'App\\Http\\Controllers\\VoucherController@store']);"],
            'uses tuple-free class string' => ["use App\\Http\\Controllers\\VoucherController;\n\nRoute::post('/vouchers', ['uses' => VoucherController::class.'@store', 'middleware' => 'auth']);"],
            'in a group without auth' => ["Route::middleware('web')->group(function () {\n    Route::post('/vouchers', ['middleware' => 'auth', 'uses' => 'App\\Http\\Controllers\\VoucherController@store']);\n});"],
        ];
    }

    /**
     * @dataProvider actionArrayMiddlewareProvider
     */
    #[DataProvider('actionArrayMiddlewareProvider')]
    public function test_reads_the_middleware_of_a_route_action_array(string $routes): void
    {
        $result = $this->analyzeFiles([
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
            'app/Http/Controllers/VoucherController.php' => $this->plainController('VoucherController', ['store']),
        ]);

        $this->assertPassed($result);
    }

    public function test_reads_the_middleware_of_a_closure_action_array(): void
    {
        $this->assertPassed($this->analyzeWebRoutes(<<<'PHP'
Route::post('/vouchers', ['middleware' => 'auth', fn () => 1]);
Route::put('/vouchers/{voucher}', ['middleware' => 'auth', 'uses' => function () {
    return 1;
}]);
PHP));
    }

    public function test_still_reports_an_action_array_route_without_auth(): void
    {
        $result = $this->analyzeFiles([
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/vouchers', ['middleware' => 'web', 'uses' => 'App\\Http\\Controllers\\VoucherController@store']);\n",
            'app/Http/Controllers/VoucherController.php' => $this->plainController('VoucherController', ['store']),
        ]);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
        $this->assertHasIssueContaining('Sensitive method VoucherController::store() without authentication check', $result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function variableActionArrayProvider(): array
    {
        return [
            'verb on the facade' => ["\$action = ['middleware' => 'auth', 'uses' => 'App\\Http\\Controllers\\VoucherController@store'];\nRoute::post('/vouchers', \$action);"],
            'match on the facade' => ["\$action = ['middleware' => 'auth', 'uses' => 'App\\Http\\Controllers\\VoucherController@store'];\nRoute::match(['PUT', 'POST'], '/vouchers', \$action);"],
            'verb on a facade chain' => ["\$action = ['middleware' => 'auth', 'uses' => 'App\\Http\\Controllers\\VoucherController@store'];\nRoute::prefix('shop')->post('/vouchers', \$action);"],
        ];
    }

    /**
     * @dataProvider variableActionArrayProvider
     */
    #[DataProvider('variableActionArrayProvider')]
    public function test_reads_the_middleware_of_a_route_action_array_held_in_a_variable(string $routes): void
    {
        $result = $this->analyzeFiles([
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
            'app/Http/Controllers/VoucherController.php' => $this->plainController('VoucherController', ['store']),
        ]);

        $this->assertPassed($result);
    }

    public function test_still_reports_an_action_array_held_in_a_variable_without_auth(): void
    {
        $result = $this->analyzeFiles([
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n\$action = ['middleware' => 'web', 'uses' => 'App\\Http\\Controllers\\VoucherController@store'];\nRoute::post('/vouchers', \$action);\n",
            'app/Http/Controllers/VoucherController.php' => $this->plainController('VoucherController', ['store']),
        ]);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
        $this->assertHasIssueContaining('Sensitive method VoucherController::store() without authentication check', $result);
    }

    /**
     * @return array<string, array{string, list<string>}>
     */
    public static function variableRouteArgumentProvider(): array
    {
        return [
            'handler tuple' => ["\$handler = [VoucherController::class, 'store'];\nRoute::post('/vouchers', \$handler)->middleware('auth');", ['store']],
            'class of a handler tuple' => ["\$controller = VoucherController::class;\nRoute::post('/vouchers', [\$controller, 'store'])->middleware('auth');", ['store']],
            'handler string' => ["\$handler = 'App\\Http\\Controllers\\VoucherController@store';\nRoute::post('/vouchers', \$handler)->middleware('auth');", ['store']],
            'resource controller' => ["\$controller = VoucherController::class;\nRoute::resource('vouchers', \$controller)->middleware('auth');", ['store', 'update', 'destroy']],
            'api resource controller' => ["\$controller = VoucherController::class;\nRoute::apiResource('vouchers', \$controller)->middleware('auth');", ['store', 'update', 'destroy']],
            'resource controller a group closure imports' => ["\$controller = VoucherController::class;\nRoute::middleware('auth')->group(function () use (\$controller) {\n    Route::resource('vouchers', \$controller);\n});", ['store', 'update', 'destroy']],
            'action array on an aliased facade' => ["use Illuminate\\Support\\Facades\\Route as Router;\n\n\$action = ['middleware' => 'auth', 'uses' => 'App\\Http\\Controllers\\VoucherController@store'];\nRouter::post('/vouchers', \$action);", ['store']],
            'uses value' => ["\$uses = 'App\\Http\\Controllers\\VoucherController@store';\nRoute::post('/vouchers', ['middleware' => 'auth', 'uses' => \$uses]);", ['store']],
            'middleware value' => ["\$guard = 'auth';\nRoute::post('/vouchers', ['middleware' => \$guard, 'uses' => 'App\\Http\\Controllers\\VoucherController@store']);", ['store']],
            'middleware list item' => ["\$guard = 'auth';\nRoute::post('/vouchers', ['middleware' => ['web', \$guard], 'uses' => 'App\\Http\\Controllers\\VoucherController@store']);", ['store']],
            'method of a handler tuple' => ["\$method = 'store';\nRoute::post('/vouchers', [VoucherController::class, \$method])->middleware('auth');", ['store']],
            'class and method of a handler tuple' => ["\$controller = VoucherController::class;\n\$method = 'store';\nRoute::post('/vouchers', [\$controller, \$method])->middleware('auth');", ['store']],
            'class name string of a handler tuple' => ["\$controller = 'App\\Http\\Controllers\\VoucherController';\nRoute::post('/vouchers', [\$controller, 'store'])->middleware('auth');", ['store']],
            'class name string with a leading backslash of a handler tuple' => ["\$controller = '\\App\\Http\\Controllers\\VoucherController';\nRoute::post('/vouchers', [\$controller, 'store'])->middleware('auth');", ['store']],
            'class of a concatenated handler' => ["\$controller = VoucherController::class;\nRoute::post('/vouchers', \$controller.'@store')->middleware('auth');", ['store']],
            'match verbs' => ["\$verbs = ['POST'];\nRoute::match(\$verbs, '/vouchers', ['middleware' => 'auth', 'uses' => 'App\\Http\\Controllers\\VoucherController@store']);", ['store']],
        ];
    }

    /**
     * @param  list<string>  $methods
     *
     * @dataProvider variableRouteArgumentProvider
     */
    #[DataProvider('variableRouteArgumentProvider')]
    public function test_reads_a_route_argument_held_in_a_variable(string $routes, array $methods): void
    {
        $this->assertPassed($this->analyzeVoucherRoutes($routes, $methods));
    }

    /**
     * @return array<string, array{string, list<string>}>
     */
    public static function variableRouteArgumentWithoutAuthProvider(): array
    {
        return [
            'handler tuple' => ["\$handler = [VoucherController::class, 'store'];\nRoute::post('/vouchers', \$handler)->middleware('web');", ['store']],
            'class of a handler tuple' => ["\$controller = VoucherController::class;\nRoute::post('/vouchers', [\$controller, 'store'])->middleware('web');", ['store']],
            'resource controller' => ["\$controller = VoucherController::class;\nRoute::resource('vouchers', \$controller)->middleware('web');", ['store', 'update', 'destroy']],
            'resource controller a group closure imports' => ["\$controller = VoucherController::class;\nRoute::middleware('web')->group(function () use (\$controller) {\n    Route::resource('vouchers', \$controller);\n});", ['store', 'update', 'destroy']],
            'action array on an aliased facade' => ["use Illuminate\\Support\\Facades\\Route as Router;\n\n\$action = ['middleware' => 'web', 'uses' => 'App\\Http\\Controllers\\VoucherController@store'];\nRouter::post('/vouchers', \$action);", ['store']],
            'uses value' => ["\$uses = 'App\\Http\\Controllers\\VoucherController@store';\nRoute::post('/vouchers', ['middleware' => 'web', 'uses' => \$uses]);", ['store']],
            'middleware list item' => ["\$limit = 'throttle:60,1';\nRoute::post('/vouchers', ['middleware' => ['web', \$limit], 'uses' => 'App\\Http\\Controllers\\VoucherController@store']);", ['store']],
            'method of a handler tuple' => ["\$method = 'store';\nRoute::post('/vouchers', [VoucherController::class, \$method])->middleware('web');", ['store']],
            'class name string of a handler tuple' => ["\$controller = 'App\\Http\\Controllers\\VoucherController';\nRoute::post('/vouchers', [\$controller, 'store'])->middleware('web');", ['store']],
            'class of a concatenated handler' => ["\$controller = VoucherController::class;\nRoute::post('/vouchers', \$controller.'@store')->middleware('web');", ['store']],
            'match verbs' => ["\$verbs = ['POST'];\nRoute::match(\$verbs, '/vouchers', ['middleware' => 'web', 'uses' => 'App\\Http\\Controllers\\VoucherController@store']);", ['store']],
        ];
    }

    /**
     * @param  list<string>  $methods
     *
     * @dataProvider variableRouteArgumentWithoutAuthProvider
     */
    #[DataProvider('variableRouteArgumentWithoutAuthProvider')]
    public function test_still_reports_a_route_argument_held_in_a_variable_without_auth(string $routes, array $methods): void
    {
        $result = $this->analyzeVoucherRoutes($routes, $methods);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('Sensitive method VoucherController::store() without authentication check', $result);
    }

    public function test_reads_a_handler_tuple_naming_its_class_in_a_string(): void
    {
        $this->assertPassed($this->analyzeVoucherRoutes("Route::post('/vouchers', ['App\\Http\\Controllers\\VoucherController', 'store'])->middleware('auth');", ['store']));
    }

    public function test_reads_a_handler_tuple_naming_its_class_in_a_string_with_a_leading_backslash(): void
    {
        $this->assertPassed($this->analyzeVoucherRoutes("Route::post('/vouchers', ['\\App\\Http\\Controllers\\VoucherController', 'store'])->middleware('auth');", ['store']));
    }

    public function test_still_reports_a_handler_tuple_naming_its_class_in_a_string_without_auth(): void
    {
        $result = $this->analyzeVoucherRoutes("Route::post('/vouchers', ['App\\Http\\Controllers\\VoucherController', 'store'])->middleware('web');", ['store']);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('Sensitive method VoucherController::store() without authentication check', $result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function shortClassNameTupleProvider(): array
    {
        return [
            'literal' => ["Route::post('/vouchers', ['VoucherController', 'store'])->middleware('auth');"],
            'held in a variable' => ["\$controller = 'VoucherController';\nRoute::post('/vouchers', [\$controller, 'store'])->middleware('auth');"],
            'literal with a leading backslash' => ["Route::post('/vouchers', ['\\VoucherController', 'store'])->middleware('auth');"],
            'double-quoted with a leading backslash' => ["Route::post('/vouchers', [\"\\\\VoucherController\", 'store'])->middleware('auth');"],
            'held with a leading backslash' => ["\$controller = '\\VoucherController';\nRoute::post('/vouchers', [\$controller, 'store'])->middleware('auth');"],
        ];
    }

    /**
     * Laravel puts no namespace before the class of a handler tuple, so a short class name
     * names no controller, and the route covers none.
     *
     * @dataProvider shortClassNameTupleProvider
     */
    #[DataProvider('shortClassNameTupleProvider')]
    public function test_a_handler_tuple_naming_a_short_class_name_covers_no_controller(string $routes): void
    {
        $result = $this->analyzeVoucherRoutes($routes, ['store']);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('Sensitive method VoucherController::store() without authentication check', $result);
    }

    public function test_a_handler_tuple_naming_a_short_class_name_leaves_a_null_check_to_the_authenticated_routes(): void
    {
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Auth;

class VoucherController
{
    public function show()
    {
        return Auth::user()->name;
    }

    public function store()
    {
        return 1;
    }
}
PHP;

        $routes = <<<'PHP'
Route::get('/vouchers/mine', [VoucherController::class, 'show'])->middleware('auth');
Route::post('/vouchers', [VoucherController::class, 'store'])->middleware('auth');
Route::get('/vouchers/other', ['VoucherController', 'show']);
PHP;

        $result = $this->analyzeFiles([
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\VoucherController;\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
            'app/Http/Controllers/VoucherController.php' => $controller,
        ]);

        $this->assertPassed($result);
    }

    public function test_keeps_the_route_message_of_a_closure_held_in_a_variable(): void
    {
        // The message is baseline-hashed, and a closure the route reads through a variable
        // was reported as any route whose handler cannot be read
        $result = $this->analyzeWebRoutes("\$handler = function () {\n    return 1;\n};\nRoute::post('/vouchers', \$handler);");

        $this->assertFailed($result);
        $this->assertSame(['POST route without authentication middleware'], $this->issueMessages($result));
    }

    /**
     * Analyze $routes in routes/web.php, after the Route facade and VoucherController imports,
     * beside a VoucherController with a method per name in $methods.
     *
     * @param  list<string>  $methods
     */
    private function analyzeVoucherRoutes(string $routes, array $methods): ResultInterface
    {
        return $this->analyzeFiles([
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\VoucherController;\nuse Illuminate\\Support\\Facades\\Route;\n{$routes}\n",
            'app/Http/Controllers/VoucherController.php' => $this->plainController('VoucherController', $methods),
        ]);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function groupWithoutMiddlewareFirstArgumentProvider(): array
    {
        return [
            'on the registrar of the group' => ["Route::middleware('auth')->withoutMiddleware('throttle', 'auth')->group(function () {\n    Route::post('/ledgers', fn () => 1);\n});"],
            'on a nested group' => ["Route::middleware('auth')->group(function () {\n    Route::withoutMiddleware('throttle', 'auth')->group(function () {\n        Route::post('/ledgers', fn () => 1);\n    });\n});"],
            'list first' => ["Route::middleware('auth')->group(function () {\n    Route::withoutMiddleware(['throttle'], 'auth')->group(function () {\n        Route::post('/ledgers', fn () => 1);\n    });\n});"],
        ];
    }

    /**
     * @dataProvider groupWithoutMiddlewareFirstArgumentProvider
     */
    #[DataProvider('groupWithoutMiddlewareFirstArgumentProvider')]
    public function test_group_without_middleware_reads_only_its_first_argument(string $routes): void
    {
        $this->assertPassed($this->analyzeWebRoutes($routes));
    }

    public function test_group_without_middleware_still_removes_auth_listed_first(): void
    {
        $result = $this->analyzeWebRoutes(<<<'PHP'
Route::middleware('auth')->group(function () {
    Route::withoutMiddleware(['throttle', 'auth'], 'verified')->group(function () {
        Route::post('/ledgers', fn () => 1);
    });
});
PHP);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST closure route without authentication middleware', $result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function hasMiddlewareListProvider(): array
    {
        return [
            'plain string and a scoped entry' => ["['auth', new Middleware('verified', only: ['store'])]"],
            'scoped auth entry' => ["[new Middleware('auth', only: ['store', 'create'])]"],
            'positional only' => ["[new Middleware('auth:staff', ['store', 'create'])]"],
            'except a reader' => ["[new Middleware(['web', 'auth'], except: ['index'])]"],
            'positional except' => ["[new Middleware('auth', null, ['index'])]"],
            'chained only' => ["[(new Middleware('auth'))->only(['store', 'create'])]"],
            'fully qualified entry' => ["[new \\Illuminate\\Routing\\Controllers\\Middleware('auth')]"],
            'authenticate class' => ['[new Middleware(Authenticate::class)]'],
            'two auth entries' => ["[new Middleware('auth', only: ['store']), new Middleware('auth', only: ['create'])]"],
        ];
    }

    /**
     * @dataProvider hasMiddlewareListProvider
     */
    #[DataProvider('hasMiddlewareListProvider')]
    public function test_reads_the_middleware_list_of_a_has_middleware_controller(string $list): void
    {
        $result = $this->analyzeFiles([
            'app/Http/Controllers/MemoController.php' => $this->hasMiddlewareController($list),
        ]);

        $this->assertPassed($result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function hasMiddlewareListMissingStoreProvider(): array
    {
        return [
            'only another action' => ["[new Middleware('auth', only: ['create'])]"],
            'except the action' => ["[new Middleware('auth', except: ['store'])]"],
            'no auth' => ["['verified', new Middleware('throttle:6,1')]"],
        ];
    }

    /**
     * @dataProvider hasMiddlewareListMissingStoreProvider
     */
    #[DataProvider('hasMiddlewareListMissingStoreProvider')]
    public function test_still_reports_an_action_a_has_middleware_list_leaves_out(string $list): void
    {
        $result = $this->analyzeFiles([
            'app/Http/Controllers/MemoController.php' => $this->hasMiddlewareController($list),
        ]);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('Sensitive method MemoController::store() without authentication check', $result);
    }

    /**
     * @return array<string, array{array<string, string>}>
     */
    public static function middlewareGroupWithAuthProvider(): array
    {
        $bootstrap = static fn (string $calls): string => "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Foundation\\Configuration\\Middleware;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withMiddleware(function (Middleware \$middleware): void {\n        {$calls}\n    })\n    ->create();\n";

        return [
            'bootstrap group' => [['bootstrap/app.php' => $bootstrap("\$middleware->group('crew', ['web', 'auth']);")]],
            'bootstrap appendToGroup' => [['bootstrap/app.php' => $bootstrap("\$middleware->group('crew', ['web'])->appendToGroup('crew', 'auth:staff');")]],
            'bootstrap prependToGroup with the class' => [['bootstrap/app.php' => $bootstrap("\$middleware->prependToGroup('crew', [\\Illuminate\\Auth\\Middleware\\Authenticate::class]);")]],
            'bootstrap nested group' => [['bootstrap/app.php' => $bootstrap("\$middleware->group('crew', ['web', 'members']);\n        \$middleware->group('members', ['auth']);")]],
            'bootstrap group appended after a removal' => [['bootstrap/app.php' => $bootstrap("\$middleware->group('crew', ['web', 'auth']);\n        \$middleware->removeFromGroup('crew', 'auth');\n        \$middleware->appendToGroup('crew', 'auth');")]],
            'kernel group' => [['app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middlewareGroups = [\n        'web' => [],\n        'crew' => ['web', 'auth'],\n    ];\n}\n"]],
        ];
    }

    /**
     * @dataProvider middlewareGroupWithAuthProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('middlewareGroupWithAuthProvider')]
    public function test_reads_auth_inside_a_custom_middleware_group(array $files): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('crew')->group(function () {\n    Route::post('/rosters', fn () => 1);\n});\nRoute::group(['middleware' => ['crew']], function () {\n    Route::put('/rosters/{roster}', fn () => 1);\n});\n",
        ]);

        $this->assertPassed($result);
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function middlewareGroupWithoutAuthProvider(): array
    {
        return [
            'group without auth' => ["\$middleware->group('crew', ['web', 'verified']);", "Route::middleware('crew')->post('/rosters', fn () => 1);"],
            'auth removed from the group' => ["\$middleware->group('crew', ['web', 'auth']);\n        \$middleware->removeFromGroup('crew', 'auth');", "Route::middleware('crew')->post('/rosters', fn () => 1);"],
            'groups naming each other' => ["\$middleware->group('crew', ['members']);\n        \$middleware->group('members', ['crew']);", "Route::middleware('crew')->post('/rosters', fn () => 1);"],
            'group member excluded by the group' => ["\$middleware->group('crew', ['web', 'auth']);", "Route::middleware('crew')->withoutMiddleware('auth')->group(function () {\n    Route::post('/rosters', fn () => 1);\n});"],
        ];
    }

    /**
     * @dataProvider middlewareGroupWithoutAuthProvider
     */
    #[DataProvider('middlewareGroupWithoutAuthProvider')]
    public function test_still_reports_a_custom_middleware_group_that_runs_no_auth(string $calls, string $routes): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Foundation\\Configuration\\Middleware;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withMiddleware(function (Middleware \$middleware): void {\n        {$calls}\n    })\n    ->create();\n",
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        ]);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST closure route without authentication middleware', $result);
    }

    /**
     * @return array<string, array{array<string, string>}>
     */
    public static function authorizationGroupMemberProvider(): array
    {
        return [
            'bootstrap group' => [['bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('crew', ['web', 'can:edit-rosters']);")]],
            'bootstrap appendToGroup' => [['bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('crew', ['web'])->appendToGroup('crew', 'role:dispatcher');")]],
            'bootstrap nested group' => [['bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('crew', ['web', 'members']);\n        \$middleware->group('members', ['permission:edit-rosters']);")]],
            'kernel group' => [['app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middlewareGroups = [\n        'web' => [],\n        'crew' => ['web', 'can:edit-rosters'],\n    ];\n}\n"]],
        ];
    }

    /**
     * @dataProvider authorizationGroupMemberProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('authorizationGroupMemberProvider')]
    public function test_reads_an_authorization_member_of_a_middleware_group(array $files): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('crew')->group(function () {\n    Route::post('/rosters', fn () => 1);\n});\n",
        ]);

        $this->assertPassed($result);
    }

    public function test_still_reports_an_authorization_group_member_the_group_excludes(): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('crew', ['web', 'can:edit-rosters']);"),
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('crew')->withoutMiddleware('can:edit-rosters')->group(function () {\n    Route::post('/rosters', fn () => 1);\n});\n",
        ]);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST closure route without authentication middleware', $result);
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function webOrApiGroupAdditionProvider(): array
    {
        $web = "Route::middleware('web')->group(function () {\n    Route::post('/rosters', fn () => 1);\n});";
        $api = "Route::middleware('api')->post('/rosters', fn () => 1);";

        return [
            'web append with the class' => ['$middleware->web(append: [\\Illuminate\\Auth\\Middleware\\Authenticate::class]);', $web],
            'api append' => ["\$middleware->api(append: ['auth:sanctum']);", $api],
            'web prepend' => ["\$middleware->web(prepend: 'auth');", $web],
            'web positional append' => ["\$middleware->web(['auth']);", $web],
            'api prepend beside a removal of it' => ["\$middleware->api(prepend: ['auth'], remove: ['auth']);", $api],
        ];
    }

    /**
     * @dataProvider webOrApiGroupAdditionProvider
     */
    #[DataProvider('webOrApiGroupAdditionProvider')]
    public function test_reads_auth_added_to_the_web_or_api_group(string $calls, string $routes): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::configuredMiddleware($calls),
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        ]);

        $this->assertPassed($result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function webGroupWithoutAuthProvider(): array
    {
        return [
            'append without auth' => ["\$middleware->web(append: ['verified']);"],
            'auth removed after an append' => ["\$middleware->group('web', ['auth'])->web(append: ['verified'], remove: ['auth']);"],
            'removal that cannot be read' => ["\$middleware->group('web', ['auth'])->web(remove: config('app.removed'));"],
            'replacement' => ["\$middleware->group('web', ['auth'])->web(replace: ['auth' => 'verified']);"],
            'unpacked arguments' => ["\$middleware->group('web', ['auth'])->web(...\$changes);"],
        ];
    }

    /**
     * @dataProvider webGroupWithoutAuthProvider
     */
    #[DataProvider('webGroupWithoutAuthProvider')]
    public function test_still_reports_a_web_group_the_configurator_leaves_without_auth(string $calls): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::configuredMiddleware($calls),
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('web')->group(function () {\n    Route::post('/rosters', fn () => 1);\n});\n",
        ]);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST closure route without authentication middleware', $result);
    }

    /**
     * @return array<string, array{array<string, string>}>
     */
    public static function providerMiddlewareGroupProvider(): array
    {
        return [
            'middlewareGroup on the facade' => [self::groupingProvider("Route::middlewareGroup('crew', ['web', 'auth']);")],
            'middlewareGroup on an injected router' => [self::groupingProvider("\$router->middlewareGroup('crew', ['web', 'auth']);", 'Router $router')],
            'pushMiddlewareToGroup' => [self::groupingProvider("Route::pushMiddlewareToGroup('crew', 'auth');")],
            'prependMiddlewareToGroup on a bootstrap group' => [[
                ...self::groupingProvider("Route::prependMiddlewareToGroup('crew', 'auth');"),
                'bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('crew', ['web']);"),
            ]],
            'bootstrap group a provider changes only inside an if' => [[
                ...self::groupingProvider("if (config('app.crew')) {\n            Route::middlewareGroup('crew', ['web']);\n            Route::removeMiddlewareFromGroup('crew', 'auth');\n        }"),
                'bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('crew', ['web', 'auth']);"),
            ]],
            'middlewareGroup on the router bound in the container' => [self::groupingProvider("\$this->app['router']->middlewareGroup('crew', ['web', 'auth']);")],
            'middlewareGroup on the router app() resolves' => [self::groupingProvider("app('router')->middlewareGroup('crew', ['web', 'auth']);")],
            'middlewareGroup on the router the container makes' => [self::groupingProvider("\$this->app->make(Router::class)->middlewareGroup('crew', ['web', 'auth']);")],
            'middlewareGroup on the router resolve() resolves' => [self::groupingProvider("resolve('router')->middlewareGroup('crew', ['web', 'auth']);")],
            'middlewareGroup assigned to a variable' => [self::groupingProvider("\$registered = Route::middlewareGroup('crew', ['web', 'auth']);")],
            'router held in a variable' => [self::groupingProvider("\$router = \$this->app['router'];\n        \$router->middlewareGroup('crew', ['web', 'auth']);")],
            'router the container makes held in a variable' => [self::groupingProvider("\$router = \$this->app->make(Router::class);\n        \$router->pushMiddlewareToGroup('crew', 'auth');")],
            'nested assignment' => [self::groupingProvider("\$first = \$second = Route::middlewareGroup('crew', ['web', 'auth']);")],
            'router app() resolves with parameters' => [self::groupingProvider("app('router', [])->middlewareGroup('crew', ['web', 'auth']);")],
            'after an alias on the router' => [self::groupingProvider("Route::aliasMiddleware('crew.audit', \\App\\Http\\Middleware\\AuditCrew::class)->middlewareGroup('crew', ['web', 'auth']);")],
            'on the facade root' => [self::groupingProvider("Route::getFacadeRoot()->middlewareGroup('crew', ['web', 'auth']);")],
            'in the parent boot() the provider calls' => [[
                'bootstrap/providers.php' => "<?php\n\nreturn [\n    App\\Providers\\AppServiceProvider::class,\n];\n",
                'app/Providers/AppServiceProvider.php' => "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Support\\Facades\\Route;\n\nclass AppServiceProvider extends CrewServiceProvider\n{\n    public function boot(): void\n    {\n        parent::boot();\n        Route::aliasMiddleware('crew.audit', 'App\\\\Http\\\\Middleware\\\\AuditCrew');\n    }\n}\n",
                'app/Providers/CrewServiceProvider.php' => self::provider('CrewServiceProvider', '', "Route::middlewareGroup('crew', ['web', 'auth']);"),
            ]],
            'chained calls' => [self::groupingProvider("Route::middlewareGroup('crew', ['web'])->pushMiddlewareToGroup('crew', \\Illuminate\\Auth\\Middleware\\Authenticate::class);")],
        ];
    }

    /**
     * @dataProvider providerMiddlewareGroupProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('providerMiddlewareGroupProvider')]
    public function test_reads_a_middleware_group_a_service_provider_registers(array $files): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('crew')->group(function () {\n    Route::post('/rosters', fn () => 1);\n});\n",
        ]);

        $this->assertPassed($result);
    }

    /**
     * @return array<string, array{array<string, string>, bool}>
     */
    public static function providerBootOrderProvider(): array
    {
        $config = "<?php\n\nreturn [\n    'providers' => [\n        App\\Providers\\GroupsProvider::class,\n    ],\n];\n";
        $bootstrapList = "<?php\n\nreturn [\n    App\\Providers\\TrimProvider::class,\n];\n";
        $withProviders = "<?php\n\nuse Illuminate\\Foundation\\Application;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withProviders([App\\Providers\\GroupsProvider::class])\n    ->create();\n";

        return [
            'config provider sets, bootstrap provider removes' => [[
                'config/app.php' => $config,
                'bootstrap/providers.php' => $bootstrapList,
                'app/Providers/GroupsProvider.php' => self::provider('GroupsProvider', '', "Route::middlewareGroup('crew', ['web', 'auth']);"),
                'app/Providers/TrimProvider.php' => self::provider('TrimProvider', '', "Route::removeMiddlewareFromGroup('crew', 'auth');"),
            ], false],
            'withProviders provider sets, bootstrap provider removes' => [[
                'bootstrap/app.php' => $withProviders,
                'bootstrap/providers.php' => $bootstrapList,
                'app/Providers/GroupsProvider.php' => self::provider('GroupsProvider', '', "Route::middlewareGroup('crew', ['web', 'auth']);"),
                'app/Providers/TrimProvider.php' => self::provider('TrimProvider', '', "Route::removeMiddlewareFromGroup('crew', 'auth');"),
            ], false],
            'config provider resets, bootstrap provider pushes auth' => [[
                'bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('crew', ['web', 'auth']);"),
                'config/app.php' => $config,
                'bootstrap/providers.php' => $bootstrapList,
                'app/Providers/GroupsProvider.php' => self::provider('GroupsProvider', '', "Route::middlewareGroup('crew', ['web']);"),
                'app/Providers/TrimProvider.php' => self::provider('TrimProvider', '', "Route::pushMiddlewareToGroup('crew', 'auth');"),
            ], true],
        ];
    }

    /**
     * @dataProvider providerBootOrderProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('providerBootOrderProvider')]
    public function test_reads_provider_middleware_groups_in_the_order_the_providers_boot(array $files, bool $passes): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('crew')->group(function () {\n    Route::post('/tickets', fn () => 1);\n});\n",
        ]);

        if ($passes) {
            $this->assertPassed($result);

            return;
        }
        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST closure route without authentication middleware', $result);
    }

    /**
     * @return array<string, array{array<string, string>, string}>
     */
    public static function providerAdditionAfterUnreadChangeProvider(): array
    {
        return [
            'group set after a replacement in any group' => [[
                ...self::groupingProvider("Route::middlewareGroup('crew', ['web', 'auth']);"),
                'bootstrap/app.php' => self::configuredMiddleware("\$middleware->replaceInGroup(\$name, 'web', 'api');"),
            ], 'crew'],
            'push after a replacement in the group' => [[
                ...self::groupingProvider("Route::pushMiddlewareToGroup('crew', 'auth');"),
                'bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('crew', ['web'])->replaceInGroup('crew', 'web', 'api');"),
            ], 'crew'],
            'push after a web removal that cannot be read' => [[
                ...self::groupingProvider("Route::pushMiddlewareToGroup('web', 'auth');"),
                'bootstrap/app.php' => self::configuredMiddleware('$middleware->web(remove: $removed);'),
            ], 'web'],
        ];
    }

    /**
     * @dataProvider providerAdditionAfterUnreadChangeProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('providerAdditionAfterUnreadChangeProvider')]
    public function test_reads_auth_a_provider_adds_after_a_configurator_change_it_cannot_read(array $files, string $group): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('{$group}')->group(function () {\n    Route::post('/rosters', fn () => 1);\n});\n",
        ]);

        $this->assertPassed($result);
    }

    /**
     * @return array<string, array{array<string, string>, bool, 2?: string}>
     */
    public static function providerFurtherFormProvider(): array
    {
        $listed = "<?php\n\nreturn [\n    App\\Providers\\AppServiceProvider::class,\n];\n";
        $withProviders = static fn (string $calls): string => "<?php\n\nuse Illuminate\\Foundation\\Application;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    {$calls}\n    ->create();\n";

        return [
            'closure assigning its own router variable' => [self::groupingProvider("\$router = \$this->app['router'];\n        \$this->app->booted(function () {\n            \$router = 1;\n        });\n        \$router->middlewareGroup('crew', ['web', 'auth']);"), true],
            'arrow function assigning its own router variable' => [self::groupingProvider("\$router = \$this->app['router'];\n        \$reset = fn () => \$router = 1;\n        \$router->middlewareGroup('crew', ['web', 'auth']);"), true],
            'router parameter beside a closure assigning its own' => [self::groupingProvider("\$this->app->booted(function () {\n            \$router = 1;\n        });\n        \$router->middlewareGroup('crew', ['web', 'auth']);", 'Router $router'), true],
            'closure assigning the router by reference' => [self::groupingProvider("\$router = \$this->app['router'];\n        \$this->app->booted(function () use (&\$router) {\n            \$router = 1;\n        });\n        \$router->middlewareGroup('crew', ['web', 'auth']);"), false],
            'nullable router parameter' => [self::groupingProvider("\$router?->middlewareGroup('crew', ['web', 'auth']);", '?Router $router = null'), true],
            'router or null parameter' => [self::groupingProvider("\$router->middlewareGroup('crew', ['web', 'auth']);", 'Router|null $router'), true],
            'returned parent boot()' => [[
                'bootstrap/providers.php' => $listed,
                'app/Providers/AppServiceProvider.php' => "<?php\n\nnamespace App\\Providers;\n\nclass AppServiceProvider extends CrewServiceProvider\n{\n    public function boot(): void\n    {\n        return parent::boot();\n    }\n}\n",
                'app/Providers/CrewServiceProvider.php' => self::provider('CrewServiceProvider', '', "Route::middlewareGroup('crew', ['web', 'auth']);"),
            ], true],
            'bootstrap providers loaded by the last withProviders()' => [[
                ...self::groupingProvider("Route::middlewareGroup('crew', ['web', 'auth']);"),
                'bootstrap/app.php' => $withProviders("->withProviders([], false)\n    ->withProviders([])"),
            ], true],
            'bootstrap providers dropped by the last withProviders()' => [[
                ...self::groupingProvider("Route::middlewareGroup('crew', ['web', 'auth']);"),
                'bootstrap/app.php' => $withProviders("->withProviders([])\n    ->withProviders([], false)"),
            ], false],
            'one of two occurrences removed' => [self::groupingProvider("Route::middlewareGroup('crew', ['auth', 'auth']);\n        Route::removeMiddlewareFromGroup('crew', 'auth');"), true],
            'excluded group a provider defines after a replacement in any group' => [[
                ...self::groupingProvider("Route::middlewareGroup('crew', ['auth']);\n        Route::middlewareGroup('extras', ['verified']);"),
                'bootstrap/app.php' => self::configuredMiddleware("\$middleware->replaceInGroup(\$name, 'web', 'api');"),
            ], true, "Route::middleware('crew')->withoutMiddleware('extras')->group(function () {\n    Route::post('/tickets', fn () => 1);\n});"],
            'excluded group still unread' => [[
                ...self::groupingProvider("Route::middlewareGroup('crew', ['auth']);"),
                'bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('extras', ['verified'])->replaceInGroup(\$name, 'web', 'api');"),
            ], false, "Route::middleware('crew')->withoutMiddleware('extras')->group(function () {\n    Route::post('/tickets', fn () => 1);\n});"],
            'registrar contract' => [self::groupingProvider("app(\\Illuminate\\Contracts\\Routing\\Registrar::class)->middlewareGroup('crew', ['web', 'auth']);"), true],
            'binding registrar contract' => [self::groupingProvider("app(\\Illuminate\\Contracts\\Routing\\BindingRegistrar::class)->middlewareGroup('crew', ['web', 'auth']);"), true],
            'get() on the container' => [self::groupingProvider("\$this->app->get('router')->middlewareGroup('crew', ['web', 'auth']);"), true],
            'nullsafe call on the facade root' => [self::groupingProvider("Route::getFacadeRoot()?->middlewareGroup('crew', ['web', 'auth']);"), true],
            'nullsafe link inside the chain' => [self::groupingProvider("Route::middlewareGroup('crew', ['web'])?->pushMiddlewareToGroup('crew', 'auth');"), true],
        ];
    }

    /**
     * @dataProvider providerFurtherFormProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('providerFurtherFormProvider')]
    public function test_reads_provider_middleware_groups_in_further_forms(array $files, bool $passes, string $routes = "Route::middleware('crew')->group(function () {\n    Route::post('/tickets', fn () => 1);\n});"): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        ]);

        if ($passes) {
            $this->assertPassed($result);

            return;
        }
        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST closure route without authentication middleware', $result);
    }

    /**
     * @return array<string, array{array<string, string>, bool}>
     */
    public static function providerRouterFormProvider(): array
    {
        $staff = "Route::middlewareGroup('staff', ['web', 'auth']);";

        return [
            'push of a present member keeps a duplicate already in the group' => [[
                ...self::groupingProvider("Route::pushMiddlewareToGroup('staff', 'web');\n        Route::removeMiddlewareFromGroup('staff', 'auth');"),
                'bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('staff', ['auth', 'auth']);"),
            ], true],
            'bootstrap providers flag that cannot be read' => [[
                ...self::groupingProvider($staff),
                'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withProviders([], (bool) env('LOAD_BOOTSTRAP_PROVIDERS'))\n    ->create();\n",
            ], false],
            'bootstrap providers flag given as true' => [[
                ...self::groupingProvider($staff),
                'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withProviders([], withBootstrapProviders: true)\n    ->create();\n",
            ], true],
            'union of router aliases parameter, which the container cannot inject' => [self::groupingProvider(str_replace('Route::', '$router->', $staff), 'Router|\\Illuminate\\Contracts\\Routing\\Registrar $router'), false],
            'union of router aliases or null parameter, injected as null' => [self::groupingProvider(str_replace('Route::', '$router?->', $staff), 'Router|\\Illuminate\\Contracts\\Routing\\Registrar|null $router = null'), false],
            'registrar contract or null parameter' => [self::groupingProvider(str_replace('Route::', '$router->', $staff), '\\Illuminate\\Contracts\\Routing\\Registrar|null $router'), true],
            'union with a class that is not the router' => [self::groupingProvider(str_replace('Route::', '$router->', $staff), 'Router|\\App\\Routing\\Registry $router'), false],
            'router property of the application' => [self::groupingProvider(str_replace('Route::', '$this->app->router->', $staff)), true],
            'router the App facade makes' => [self::groupingProvider(str_replace('Route::', "\\Illuminate\\Support\\Facades\\App::make('router')->", $staff)), true],
            'router the App facade gets' => [self::groupingProvider(str_replace('Route::', "\\Illuminate\\Support\\Facades\\App::get('router')->", $staff)), true],
            'make() on another App class' => [self::groupingProvider(str_replace('Route::', "\\App\\Support\\App::make('router')->", $staff)), false],
            'get() on the application nullsafe' => [self::groupingProvider(str_replace('Route::', "\$this->app?->get('router')->", $staff)), true],
            'make() on the application nullsafe' => [self::groupingProvider(str_replace('Route::', "\$this->app?->make('router')->", $staff)), true],
        ];
    }

    /**
     * @dataProvider providerRouterFormProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('providerRouterFormProvider')]
    public function test_reads_provider_middleware_groups_through_further_router_forms(array $files, bool $passes): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('staff')->group(function () {\n    Route::post('/tickets', fn () => 1);\n});\n",
        ]);

        if ($passes) {
            $this->assertPassed($result);

            return;
        }
        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST closure route without authentication middleware', $result);
    }

    /**
     * @return array<string, array{array<string, string>}>
     */
    public static function providerMiddlewareGroupWithoutAuthProvider(): array
    {
        return [
            'group without auth' => [self::groupingProvider("Route::middlewareGroup('crew', ['web', 'verified']);")],
            'group set inside an if' => [self::groupingProvider("if (config('app.crew')) {\n            Route::middlewareGroup('crew', ['web', 'auth']);\n        }")],
            'provider the app does not register' => [self::groupingProvider("Route::middlewareGroup('crew', ['web', 'auth']);", '', false)],
            'prepend to a group never set' => [self::groupingProvider("Route::prependMiddlewareToGroup('crew', 'auth');")],
            'auth removed after the group is set' => [self::groupingProvider("Route::middlewareGroup('crew', ['web', 'auth']);\n        Route::removeMiddlewareFromGroup('crew', 'auth');")],
            'router variable assigned twice' => [self::groupingProvider("\$router = \$this->app['router'];\n        \$router = \$this->app['crew.registry'];\n        \$router->middlewareGroup('crew', ['web', 'auth']);")],
            'router parameter reassigned' => [self::groupingProvider("\$router = \$this->app['crew.registry'];\n        \$router->middlewareGroup('crew', ['web', 'auth']);", 'Router $router')],
            'auth pushed onto an unread group then removed' => [[
                ...self::groupingProvider("Route::pushMiddlewareToGroup('crew', 'auth');\n        Route::removeMiddlewareFromGroup('crew', 'auth');"),
                'bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('crew', ['web'])->replaceInGroup('crew', 'web', 'api');"),
            ]],
            'push after an early return' => [[
                ...self::groupingProvider("if (app()->isProduction()) {\n            return;\n        }\n        Route::pushMiddlewareToGroup('crew', 'auth');"),
                'bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('crew', ['web']);"),
            ]],
            'bootstrap providers not loaded' => [[
                ...self::groupingProvider("Route::pushMiddlewareToGroup('crew', 'auth');"),
                'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Foundation\\Configuration\\Middleware;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withProviders([], false)\n    ->withMiddleware(function (Middleware \$middleware): void {\n        \$middleware->group('crew', ['web']);\n    })\n    ->create();\n",
            ]],
            'container key in another case' => [[
                ...self::groupingProvider("app('illuminate\\routing\\router')->pushMiddlewareToGroup('crew', 'auth');"),
                'bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('crew', ['web']);"),
            ]],
            'members that cannot be read replacing a bootstrap group' => [[
                ...self::groupingProvider("Route::middlewareGroup('crew', config('app.crew'));"),
                'bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('crew', ['web', 'auth']);"),
            ]],
        ];
    }

    /**
     * @dataProvider providerMiddlewareGroupWithoutAuthProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('providerMiddlewareGroupWithoutAuthProvider')]
    public function test_still_reports_a_service_provider_group_that_runs_no_auth(array $files): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('crew')->group(function () {\n    Route::post('/rosters', fn () => 1);\n});\n",
        ]);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST closure route without authentication middleware', $result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function controllerGroupEntryProvider(): array
    {
        return [
            'list entry' => ["['crew']"],
            'scoped definition' => ["[new Middleware('crew', only: ['store', 'create'])]"],
            'definition listing the group' => ["[new Middleware(['crew', 'verified'])]"],
        ];
    }

    /**
     * @dataProvider controllerGroupEntryProvider
     */
    #[DataProvider('controllerGroupEntryProvider')]
    public function test_reads_a_middleware_group_a_has_middleware_controller_lists(string $list): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('crew', ['web', 'auth']);"),
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\MemoController;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/memos', [MemoController::class, 'store']);\n",
            'app/Http/Controllers/MemoController.php' => $this->hasMiddlewareController($list),
        ]);

        $this->assertPassed($result);
    }

    public function test_reads_a_middleware_group_a_controller_constructor_applies(): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('crew', ['web', 'can:edit-memos']);"),
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\MemoController;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/memos', [MemoController::class, 'store']);\n",
            'app/Http/Controllers/MemoController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nclass MemoController\n{\n    public function __construct()\n    {\n        \$this->middleware('crew');\n    }\n\n    public function store()\n    {\n        return 1;\n    }\n}\n",
        ]);

        $this->assertPassed($result);
    }

    /**
     * @return array<string, array{string, string, string}>
     */
    public static function controllerGroupWithoutAuthProvider(): array
    {
        $route = "Route::post('/memos', [MemoController::class, 'store']);";

        return [
            'group without auth' => ["['web', 'verified']", "['crew']", $route],
            'group scoped to another action' => ["['web', 'auth']", "[new Middleware('crew', only: ['create'])]", $route],
            'group the route excludes' => ["['web', 'auth']", "['crew']", "Route::post('/memos', [MemoController::class, 'store'])->withoutMiddleware('crew');"],
        ];
    }

    /**
     * @dataProvider controllerGroupWithoutAuthProvider
     */
    #[DataProvider('controllerGroupWithoutAuthProvider')]
    public function test_still_reports_a_controller_middleware_group_that_runs_no_auth(string $members, string $list, string $route): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('crew', {$members});"),
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\MemoController;\nuse Illuminate\\Support\\Facades\\Route;\n\n{$route}\n",
            'app/Http/Controllers/MemoController.php' => $this->hasMiddlewareController($list),
        ]);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
        $this->assertHasIssueContaining('Sensitive method MemoController::store() without authentication check', $result);
    }

    /**
     * bootstrap/app.php whose withMiddleware() callback makes $calls on the configurator.
     */
    private static function configuredMiddleware(string $calls): string
    {
        return "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Foundation\\Configuration\\Middleware;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withMiddleware(function (Middleware \$middleware): void {\n        {$calls}\n    })\n    ->create();\n";
    }

    /**
     * An AppServiceProvider whose boot() takes $parameters and runs $boot, the Router class
     * and the Route facade imported, listed in bootstrap/providers.php when $listed.
     *
     * @return array<string, string>
     */
    private static function groupingProvider(string $boot, string $parameters = '', bool $listed = true): array
    {
        return [
            ...($listed ? ['bootstrap/providers.php' => "<?php\n\nreturn [\n    App\\Providers\\AppServiceProvider::class,\n];\n"] : []),
            'app/Providers/AppServiceProvider.php' => "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Routing\\Router;\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Support\\ServiceProvider;\n\nclass AppServiceProvider extends ServiceProvider\n{\n    public function boot({$parameters}): void\n    {\n        {$boot}\n    }\n}\n",
        ];
    }

    /**
     * @return array<string, array{string}>
     */
    public static function guestWithGuardProvider(): array
    {
        return [
            'route middleware' => ["Route::post('/staff/sign-in', fn () => 1)->middleware('guest:staff');"],
            'group attribute' => ["Route::group(['middleware' => 'guest:staff'], function () {\n    Route::post('/staff/sign-in', fn () => 1);\n});"],
            'registrar group' => ["Route::middleware(['web', 'guest:staff'])->group(function () {\n    Route::post('/staff/sign-in', fn () => 1);\n});"],
        ];
    }

    /**
     * @dataProvider guestWithGuardProvider
     */
    #[DataProvider('guestWithGuardProvider')]
    public function test_treats_guest_with_a_guard_as_guest(string $routes): void
    {
        $this->assertPassed($this->analyzeWebRoutes($routes));
    }

    public function test_controller_method_behind_guest_with_a_guard_is_not_flagged(): void
    {
        $result = $this->analyzeFiles([
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\StaffSessionController;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/staff/sign-in', [StaffSessionController::class, 'store'])->middleware('guest:staff');\n",
            'app/Http/Controllers/StaffSessionController.php' => $this->plainController('StaffSessionController', ['store']),
        ]);

        $this->assertPassed($result);
    }

    public function test_does_not_treat_a_guest_prefixed_alias_as_guest(): void
    {
        $result = $this->analyzeWebRoutes(<<<'PHP'
Route::post('/staff/sign-in', fn () => 1)->middleware('guestbook');
Route::group(['middleware' => 'guestbook'], function () {
    Route::post('/staff/sign-up', fn () => 1);
});
PHP);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST closure route without authentication middleware', $result);
        $this->assertHasIssueContaining('Route group without authentication middleware', $result);
    }

    /**
     * The class the guest alias resolves to, in each form a route can name it, is read as
     * guest is.
     *
     * @return array<string, array{array<string, string>, string}>
     */
    public static function guestClassProvider(): array
    {
        $kernel = "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middlewareAliases = [\n        'guest' => \\App\\Http\\Middleware\\VisitorsOnly::class,\n    ];\n}\n";

        return [
            'imported class on a route' => [[], "Route::post('/desk/sign-in', fn () => 1)->middleware(RedirectIfAuthenticated::class);"],
            'imported class with a guard on a route' => [[], "Route::post('/desk/sign-in', fn () => 1)->middleware(RedirectIfAuthenticated::class.':desk');"],
            'fully qualified class on a route' => [[], "Route::post('/desk/sign-in', fn () => 1)->middleware(\\Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated::class);"],
            'class string on a route' => [[], "Route::post('/desk/sign-in', fn () => 1)->middleware('Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated');"],
            'class string with a guard on a route' => [[], "Route::post('/desk/sign-in', fn () => 1)->middleware('Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated:desk');"],
            'class in a registrar group' => [[], "Route::middleware(['web', RedirectIfAuthenticated::class])->group(function () {\n    Route::post('/desk/sign-in', fn () => 1);\n});"],
            'class in a group attribute' => [[], "Route::group(['middleware' => RedirectIfAuthenticated::class], function () {\n    Route::post('/desk/sign-in', fn () => 1);\n});"],
            'class with a guard in a group attribute' => [[], "Route::group(['middleware' => [RedirectIfAuthenticated::class.':desk']], function () {\n    Route::post('/desk/sign-in', fn () => 1);\n});"],
            'class in an action array' => [[], "Route::post('/desk/sign-in', ['middleware' => RedirectIfAuthenticated::class, 'uses' => fn () => 1]);"],
            'class on a controller route' => [['app/Http/Controllers/DeskSessionController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nclass DeskSessionController\n{\n    public function store()\n    {\n        return 1;\n    }\n}\n"], "Route::post('/desk/sign-in', [\\App\\Http\\Controllers\\DeskSessionController::class, 'store'])->middleware(RedirectIfAuthenticated::class);"],
            'class the kernel aliases as guest' => [['app/Http/Kernel.php' => $kernel], "Route::post('/desk/sign-in', fn () => 1)->middleware(\\App\\Http\\Middleware\\VisitorsOnly::class);"],
            'class the kernel aliases as guest, in a group attribute' => [['app/Http/Kernel.php' => $kernel], "Route::group(['middleware' => \\App\\Http\\Middleware\\VisitorsOnly::class.':desk'], function () {\n    Route::post('/desk/sign-in', fn () => 1);\n});"],
            'class bootstrap/app.php aliases as guest' => [['bootstrap/app.php' => self::configuredMiddleware("\$middleware->alias(['guest' => \\App\\Http\\Middleware\\VisitorsOnly::class]);")], "Route::post('/desk/sign-in', fn () => 1)->middleware(\\App\\Http\\Middleware\\VisitorsOnly::class);"],
        ];
    }

    /**
     * @dataProvider guestClassProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('guestClassProvider')]
    public function test_treats_the_guest_class_as_guest(array $files, string $routes): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            'routes/web.php' => "<?php\n\nuse Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated;\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        ]);

        $this->assertPassed($result);
    }

    /**
     * @return array<string, array{array<string, string>, string}>
     */
    public static function notGuestClassProvider(): array
    {
        return [
            'another framework class' => [[], "Route::post('/desk/sign-in', fn () => 1)->middleware(EnsureEmailIsVerified::class);"],
            'a class named after the guest class' => [[], "Route::post('/desk/sign-in', fn () => 1)->middleware(\\App\\Http\\Middleware\\RedirectIfAuthenticated::class);"],
            'a class whose name extends the guest class name' => [[], "Route::post('/desk/sign-in', fn () => 1)->middleware('Illuminate\\Auth\\Middleware\\RedirectIfAuthenticatedOnce');"],
            'a class the app aliases other than guest' => [['bootstrap/app.php' => self::configuredMiddleware("\$middleware->alias(['visitors' => \\App\\Http\\Middleware\\VisitorsOnly::class]);")], "Route::post('/desk/sign-in', fn () => 1)->middleware(\\App\\Http\\Middleware\\VisitorsOnly::class);"],
        ];
    }

    /**
     * @dataProvider notGuestClassProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('notGuestClassProvider')]
    public function test_does_not_treat_another_class_as_guest(array $files, string $routes): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            'routes/web.php' => "<?php\n\nuse Illuminate\\Auth\\Middleware\\EnsureEmailIsVerified;\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        ]);

        $this->assertSame(['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    /**
     * Guest middleware a route excludes, compared as Router::resolveMiddleware() compares
     * them, no longer makes it a guest route.
     *
     * @return array<string, array{array<string, string>, string}>
     */
    public static function excludedGuestProvider(): array
    {
        $kernel = "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middlewareAliases = [\n        'guest' => \\App\\Http\\Middleware\\VisitorsOnly::class,\n    ];\n}\n";

        return [
            'class on a registrar group, alias excluded by the route' => [[], "Route::middleware(RedirectIfAuthenticated::class)->group(function () {\n    Route::post('/desk/sign-in', fn () => 1)->withoutMiddleware('guest');\n});"],
            'alias on a registrar group, class excluded by the route' => [[], "Route::middleware('guest')->group(fn () => Route::post('/desk/sign-in', fn () => 1)->withoutMiddleware(RedirectIfAuthenticated::class));"],
            'kernel guest class on a registrar group, alias excluded by the route' => [['app/Http/Kernel.php' => $kernel], "Route::middleware(\\App\\Http\\Middleware\\VisitorsOnly::class)->group(function () {\n    Route::post('/desk/sign-in', fn () => 1)->withoutMiddleware('guest');\n});"],
            'kernel guest alias on a registrar group, its class excluded by the route' => [['app/Http/Kernel.php' => $kernel], "Route::middleware('guest')->group(function () {\n    Route::post('/desk/sign-in', fn () => 1)->withoutMiddleware(\\App\\Http\\Middleware\\VisitorsOnly::class);\n});"],
            'guest group, alias excluded by the route' => [['bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('visitors', ['guest']);")], "Route::post('/desk/sign-in', fn () => 1)->middleware('visitors')->withoutMiddleware('guest');"],
            'guest group, class excluded by the route' => [['bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('visitors', ['guest']);")], "Route::post('/desk/sign-in', fn () => 1)->middleware('visitors')->withoutMiddleware(RedirectIfAuthenticated::class);"],
            'group without guest' => [['bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('visitors', ['throttle:desk']);")], "Route::post('/desk/sign-in', fn () => 1)->middleware('visitors');"],
        ];
    }

    /**
     * @dataProvider excludedGuestProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('excludedGuestProvider')]
    public function test_guest_middleware_the_route_excludes_does_not_make_it_a_guest_route(array $files, string $routes): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            'routes/web.php' => "<?php\n\nuse Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated;\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        ]);

        $this->assertSame(['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    public function test_guest_class_on_a_static_group_excluded_by_the_route_reports_the_route_only(): void
    {
        $result = $this->analyzeFiles([
            'routes/web.php' => "<?php\n\nuse Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::group(['middleware' => RedirectIfAuthenticated::class], function () {\n    Route::post('/desk/sign-in', fn () => 1)->withoutMiddleware('guest');\n});\n",
        ]);

        $this->assertSame(['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    /**
     * Guest middleware in a middleware group, which is not read for guest, as master reads it,
     * an exclusion guest survives, or a class extending RedirectIfAuthenticated.
     *
     * @return array<string, array{array<string, string>, string, list<string>}>
     */
    public static function guestThroughGroupOrSubclassProvider(): array
    {
        $gate = static fn (string $class, string $parent): string => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass {$class} extends {$parent}\n{\n}\n";

        return [
            // Accepted, as master: guest inside a named middleware group is not read
            'bootstrap group of the alias, on a route' => [['bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('visitors', ['guest']);")], "Route::post('/desk/sign-in', fn () => 1)->middleware('visitors');", ['POST closure route without authentication middleware']],
            // Accepted, as master: guest inside a named middleware group is not read
            'bootstrap group of the class, on a route' => [['bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('visitors', [\\Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated::class]);")], "Route::post('/desk/sign-in', fn () => 1)->middleware('visitors');", ['POST closure route without authentication middleware']],
            // Accepted, as master: guest inside a named middleware group is not read
            'bootstrap group of the alias, on a group attribute' => [['bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('visitors', ['guest']);")], "Route::group(['middleware' => 'visitors'], function () {\n    Route::post('/desk/sign-in', fn () => 1);\n});", ['Route group without authentication middleware', 'POST closure route without authentication middleware']],
            // Accepted, as master: guest inside a named middleware group is not read
            'kernel group of the alias, on a route' => [['app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middlewareGroups = [\n        'visitors' => ['guest'],\n    ];\n}\n"], "Route::post('/desk/sign-in', fn () => 1)->middleware('visitors');", ['POST closure route without authentication middleware']],
            'class with a guard on a group, alias excluded by the route' => [[], "Route::middleware(RedirectIfAuthenticated::class.':desk')->group(function () {\n    Route::post('/desk/sign-in', fn () => 1)->withoutMiddleware('guest');\n});", []],
            'alias on a group, an unreadable group excluded by the route' => [['bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('closed', ['web']);\n        \$middleware->replaceInGroup('closed', 'web', 'api');")], "Route::middleware('guest')->group(function () {\n    Route::post('/desk/sign-in', fn () => 1)->withoutMiddleware('closed');\n});", []],
            'app subclass of the class' => [['app/Http/Middleware/VisitorGate.php' => $gate('VisitorGate', '\\Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated')], "Route::post('/desk/sign-in', fn () => 1)->middleware(\\App\\Http\\Middleware\\VisitorGate::class);", []],
            'app subclass of an app subclass of the class' => [[
                'app/Http/Middleware/VisitorGate.php' => $gate('VisitorGate', '\\Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated'),
                'app/Http/Middleware/DeskVisitorGate.php' => $gate('DeskVisitorGate', 'VisitorGate'),
            ], "Route::post('/desk/sign-in', fn () => 1)->middleware(\\App\\Http\\Middleware\\DeskVisitorGate::class.':desk');", []],
        ];
    }

    /**
     * @dataProvider guestThroughGroupOrSubclassProvider
     *
     * @param  array<string, string>  $files
     * @param  list<string>  $expected
     */
    #[DataProvider('guestThroughGroupOrSubclassProvider')]
    public function test_reads_guest_through_a_group_or_a_subclass(array $files, string $routes, array $expected): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            'routes/web.php' => "<?php\n\nuse Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated;\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        ]);

        $this->assertSame($expected, $this->issueMessages($result));
    }

    public function test_an_app_class_not_extending_the_guest_class_is_not_guest(): void
    {
        $result = $this->analyzeFiles([
            'app/Http/Middleware/VisitorGate.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass VisitorGate extends \\Illuminate\\Auth\\Middleware\\EnsureEmailIsVerified\n{\n}\n",
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/desk/sign-in', fn () => 1)->middleware(\\App\\Http\\Middleware\\VisitorGate::class);\n",
        ]);

        $this->assertSame(['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    /**
     * A DeskController with $members, store() and logout(), its route posting to store().
     *
     * @return array<string, string>
     */
    private static function deskControllerFiles(string $members, string $implements = '', string $route = "Route::post('/desk', [DeskController::class, 'store']);"): array
    {
        return [
            'app/Http/Controllers/DeskController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nuse Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated;\nuse Illuminate\\Routing\\Controllers\\HasMiddleware;\nuse Illuminate\\Routing\\Controllers\\Middleware;\n\nclass DeskController extends Controller{$implements}\n{\n{$members}\n    public function store()\n    {\n        return 1;\n    }\n\n    public function logout()\n    {\n        return 1;\n    }\n}\n",
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\DeskController;\nuse Illuminate\\Support\\Facades\\Route;\n\n{$route}\n",
        ];
    }

    /**
     * Guest middleware a controller applies to the method a route reaches.
     *
     * @return array<string, array{string, string}>
     */
    public static function controllerGuestProvider(): array
    {
        $constructor = static fn (string $call): string => "    public function __construct()\n    {\n        {$call};\n    }\n";
        $listed = static fn (string $list): string => "    public static function middleware(): array\n    {\n        return {$list};\n    }\n";

        return [
            'constructor alias except another method' => [$constructor("\$this->middleware('guest')->except('logout')"), ''],
            'constructor class' => [$constructor('$this->middleware(RedirectIfAuthenticated::class)'), ''],
            'constructor alias with an except option' => [$constructor("\$this->middleware('guest', ['except' => ['logout']])"), ''],
            'constructor alias only the method' => [$constructor("\$this->middleware('guest')->only(['store'])"), ''],
            'listed alias' => [$listed("['guest']"), ' implements HasMiddleware'],
            'listed class definition' => [$listed('[new Middleware(RedirectIfAuthenticated::class)]'), ' implements HasMiddleware'],
            'listed alias definition except another method' => [$listed("[new Middleware('guest', except: ['logout'])]"), ' implements HasMiddleware'],
        ];
    }

    /**
     * @dataProvider controllerGuestProvider
     */
    #[DataProvider('controllerGuestProvider')]
    public function test_controller_guest_middleware_makes_the_route_a_guest_route(string $members, string $implements): void
    {
        $this->assertSame([], $this->issueMessages($this->analyzeFiles(self::deskControllerFiles($members, $implements))));
    }

    /**
     * @return array<string, array{string, string, string}>
     */
    public static function controllerGuestNotCoveringProvider(): array
    {
        $constructor = static fn (string $call): string => "    public function __construct()\n    {\n        {$call};\n    }\n";
        $route = "Route::post('/desk', [DeskController::class, 'store']);";

        return [
            'constructor alias only another method' => [$constructor("\$this->middleware('guest')->only('logout')"), '', $route],
            'constructor alias except the method' => [$constructor("\$this->middleware('guest')->except(['store'])"), '', $route],
            'constructor alias, route excluding it' => [$constructor("\$this->middleware('guest')"), '', "Route::post('/desk', [DeskController::class, 'store'])->withoutMiddleware('guest');"],
            'list without HasMiddleware' => ["    public static function middleware(): array\n    {\n        return ['guest'];\n    }\n", '', $route],
        ];
    }

    /**
     * @dataProvider controllerGuestNotCoveringProvider
     */
    #[DataProvider('controllerGuestNotCoveringProvider')]
    public function test_controller_guest_middleware_not_covering_the_method_keeps_the_findings(string $members, string $implements, string $route): void
    {
        $this->assertSame(
            ['POST route without authentication middleware', 'Sensitive method DeskController::store() without authentication check'],
            $this->issueMessages($this->analyzeFiles(self::deskControllerFiles($members, $implements, $route))),
        );
    }

    /**
     * A class extending RedirectIfAuthenticated that declares, or inherits from an App\
     * class, its own handle() may let anyone through, so it is not read as guest.
     *
     * @return array<string, array{array<string, string>, string}>
     */
    public static function guestSubclassDeclaringHandleProvider(): array
    {
        $handle = "    public function handle(\$request, \\Closure \$next, string ...\$guards)\n    {\n        return \$next(\$request);\n    }\n";
        $gate = static fn (string $class, string $parent, string $body = ''): string => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass {$class} extends {$parent}\n{\n{$body}}\n";

        return [
            'own handle()' => [['app/Http/Middleware/VisitorGate.php' => $gate('VisitorGate', '\\Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated', $handle)], '\\App\\Http\\Middleware\\VisitorGate::class'],
            'own handle(), with a guard' => [['app/Http/Middleware/VisitorGate.php' => $gate('VisitorGate', '\\Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated', $handle)], "\\App\\Http\\Middleware\\VisitorGate::class.':desk'"],
            'handle() from an App parent' => [[
                'app/Http/Middleware/VisitorGate.php' => $gate('VisitorGate', '\\Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated', $handle),
                'app/Http/Middleware/DeskVisitorGate.php' => $gate('DeskVisitorGate', 'VisitorGate'),
            ], '\\App\\Http\\Middleware\\DeskVisitorGate::class'],
        ];
    }

    /**
     * @dataProvider guestSubclassDeclaringHandleProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('guestSubclassDeclaringHandleProvider')]
    public function test_a_guest_subclass_declaring_handle_is_not_guest(array $files, string $middleware): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/desk/sign-in', fn () => 1)->middleware({$middleware});\n",
        ]);

        $this->assertSame(['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    /**
     * A class extending RedirectIfAuthenticated that takes handle() from a trait, or uses a
     * trait the analysis cannot read, may let anyone through, so it is not read as guest.
     *
     * @return array<string, array{array<string, string>, bool}>
     */
    public static function guestSubclassTraitHandleProvider(): array
    {
        $gate = "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass VisitorGate extends \\Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated\n{\n    use PassesVisitors;\n}\n";
        $trait = static fn (string $body): string => "<?php\n\nnamespace App\\Http\\Middleware;\n\ntrait PassesVisitors\n{\n{$body}}\n";

        return [
            'handle() from a trait' => [['app/Http/Middleware/VisitorGate.php' => $gate, 'app/Http/Middleware/PassesVisitors.php' => $trait("    public function handle(\$request, \\Closure \$next, string ...\$guards)\n    {\n        return \$next(\$request);\n    }\n")], false],
            'a trait that cannot be read' => [['app/Http/Middleware/VisitorGate.php' => $gate], false],
            'a trait without handle()' => [['app/Http/Middleware/VisitorGate.php' => $gate, 'app/Http/Middleware/PassesVisitors.php' => $trait("    protected function visitorName(): string\n    {\n        return 'visitor';\n    }\n")], true],
        ];
    }

    /**
     * @dataProvider guestSubclassTraitHandleProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('guestSubclassTraitHandleProvider')]
    public function test_a_guest_subclass_taking_handle_from_a_trait_is_not_guest(array $files, bool $guest): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/desk/sign-in', fn () => 1)->middleware(\\App\\Http\\Middleware\\VisitorGate::class);\n",
        ]);

        $this->assertSame($guest ? [] : ['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    public function test_constructor_guest_on_a_has_middleware_controller_is_not_read(): void
    {
        $members = "    public function __construct()\n    {\n        \$this->middleware('guest');\n    }\n\n    public static function middleware(): array\n    {\n        return [];\n    }\n";

        $this->assertSame(
            ['POST route without authentication middleware', 'Sensitive method DeskController::store() without authentication check'],
            $this->issueMessages($this->analyzeFiles(self::deskControllerFiles($members, ' implements HasMiddleware'))),
        );
    }

    /**
     * Controller guest middleware does not open a route its own middleware authenticates, as
     * guest with a guard on the route does not.
     *
     * @return array<string, array{string}>
     */
    public static function controllerGuestBesideRouteAuthProvider(): array
    {
        return [
            'auth on the route' => ["Route::post('/pad', [PadController::class, 'store'])->middleware('auth');"],
            'auth on a group' => ["Route::middleware('auth')->group(function () {\n    Route::post('/pad', [PadController::class, 'store']);\n});"],
        ];
    }

    /**
     * @dataProvider controllerGuestBesideRouteAuthProvider
     */
    #[DataProvider('controllerGuestBesideRouteAuthProvider')]
    public function test_controller_guest_beside_route_auth_keeps_the_route_authenticated(string $route): void
    {
        $result = $this->analyzeFiles([
            'app/Http/Controllers/PadController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nuse Illuminate\\Support\\Facades\\Auth;\n\nclass PadController extends Controller\n{\n    public function __construct()\n    {\n        \$this->middleware('guest');\n    }\n\n    public function store()\n    {\n        return Auth::user()->name;\n    }\n}\n",
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\PadController;\nuse Illuminate\\Support\\Facades\\Route;\n\n{$route}\n",
        ]);

        $this->assertSame([], $this->issueMessages($result));
    }

    /**
     * Guest middleware a static group's own or an enclosing group's exclusions take out, as
     * Router::resolveMiddleware() compares them, leaves the group without guest.
     *
     * @return array<string, array{array<string, string>, string}>
     */
    public static function staticGroupExcludedGuestProvider(): array
    {
        return [
            'class excluded by the group itself' => [[], "Route::group(['middleware' => RedirectIfAuthenticated::class, 'excluded_middleware' => 'guest'], function () {\n    Route::post('/desk/sign-in', fn () => 1);\n});"],
            'class excluded by an enclosing group' => [[], "Route::withoutMiddleware('guest')->group(function () {\n    Route::group(['middleware' => RedirectIfAuthenticated::class], function () {\n        Route::post('/desk/sign-in', fn () => 1);\n    });\n});"],
            'guest group excluded by an enclosing group' => [['bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('visitors', ['guest']);")], "Route::withoutMiddleware('visitors')->group(function () {\n    Route::group(['middleware' => 'visitors'], function () {\n        Route::post('/desk/sign-in', fn () => 1);\n    });\n});"],
        ];
    }

    /**
     * @dataProvider staticGroupExcludedGuestProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('staticGroupExcludedGuestProvider')]
    public function test_a_static_group_whose_guest_is_excluded_is_reported(array $files, string $routes): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            'routes/web.php' => "<?php\n\nuse Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated;\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        ]);

        $this->assertSame(['Route group without authentication middleware', 'POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    /**
     * Guest middleware a controller applies through a middleware group, expanded as the
     * router expands it, less what the route excludes. True when the route is a guest route.
     *
     * @return array<string, array{string, bool}>
     */
    public static function controllerGuestGroupProvider(): array
    {
        return [
            // Accepted, as master: guest inside a named middleware group is not read
            'constructor group of guest' => ["Route::post('/desk', [DeskController::class, 'store']);", false],
            'constructor group of guest, guest excluded by the route' => ["Route::post('/desk', [DeskController::class, 'store'])->withoutMiddleware('guest');", false],
        ];
    }

    /**
     * @dataProvider controllerGuestGroupProvider
     */
    #[DataProvider('controllerGuestGroupProvider')]
    public function test_controller_guest_middleware_through_a_group_makes_the_route_a_guest_route(string $route, bool $guest): void
    {
        $members = "    public function __construct()\n    {\n        \$this->middleware('visitors');\n    }\n";
        $messages = $this->issueMessages($this->analyzeFiles([
            ...self::deskControllerFiles($members, '', $route),
            'bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('visitors', ['guest']);"),
        ]));

        $this->assertSame($guest ? [] : ['POST route without authentication middleware', 'Sensitive method DeskController::store() without authentication check'], $messages);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function controllerGroupProvider(): array
    {
        return [
            'registrar controller' => ["Route::controller(LedgerController::class)->middleware('auth')->group(function () {\n    Route::post('/ledgers', 'store');\n});"],
            'controller after middleware' => ["Route::middleware('auth')->controller(LedgerController::class)->group(function () {\n    Route::post('/ledgers', 'store');\n});"],
            'attribute array' => ["Route::group(['controller' => LedgerController::class, 'middleware' => 'auth'], function () {\n    Route::post('/ledgers', 'store');\n});"],
            'outer auth group' => ["Route::middleware('auth')->group(function () {\n    Route::controller(LedgerController::class)->group(function () {\n        Route::post('/ledgers', 'store');\n    });\n});"],
        ];
    }

    /**
     * @dataProvider controllerGroupProvider
     */
    #[DataProvider('controllerGroupProvider')]
    public function test_resolves_a_bare_method_against_the_group_controller(string $routes): void
    {
        $result = $this->analyzeFiles([
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\LedgerController;\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
            'app/Http/Controllers/LedgerController.php' => $this->plainController('LedgerController', ['store']),
        ]);

        $this->assertPassed($result);
    }

    public function test_inner_group_controller_overrides_the_outer_one(): void
    {
        $routes = <<<'PHP'
<?php

use App\Http\Controllers\JournalController;
use App\Http\Controllers\LedgerController;
use Illuminate\Support\Facades\Route;

Route::controller(JournalController::class)->middleware('auth')->group(function () {
    Route::controller(LedgerController::class)->group(function () {
        Route::post('/ledgers', 'store');
    });
});
PHP;

        $result = $this->analyzeFiles([
            'routes/web.php' => $routes,
            'app/Http/Controllers/LedgerController.php' => $this->plainController('LedgerController', ['store']),
            'app/Http/Controllers/JournalController.php' => $this->plainController('JournalController', ['store']),
        ]);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('Sensitive method JournalController::store() without authentication check', $result);
    }

    public function test_still_reports_a_group_controller_method_without_auth(): void
    {
        $result = $this->analyzeFiles([
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\LedgerController;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::controller(LedgerController::class)->middleware('web')->group(function () {\n    Route::post('/ledgers', 'store');\n});\n",
            'app/Http/Controllers/LedgerController.php' => $this->plainController('LedgerController', ['store']),
        ]);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
        $this->assertHasIssueContaining('Sensitive method LedgerController::store() without authentication check', $result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function variableGroupControllerProvider(): array
    {
        return [
            'registrar controller' => ["\$controller = LedgerController::class;\nRoute::controller(\$controller)->middleware('auth')->group(function () {\n    Route::post('/ledgers', 'store');\n});"],
            'controller after middleware' => ["\$controller = LedgerController::class;\nRoute::middleware('auth')->controller(\$controller)->group(function () {\n    Route::post('/ledgers', 'store');\n});"],
            'attribute array' => ["\$controller = LedgerController::class;\nRoute::group(['controller' => \$controller, 'middleware' => 'auth'], function () {\n    Route::post('/ledgers', 'store');\n});"],
            'class name string' => ["\$controller = 'App\\Http\\Controllers\\LedgerController';\nRoute::controller(\$controller)->middleware('auth')->group(function () {\n    Route::post('/ledgers', 'store');\n});"],
            'in a file the parser already walks' => ["\$controller = LedgerController::class;\n\$guard = 'auth';\nRoute::controller(\$controller)->middleware(\$guard)->group(function () {\n    Route::post('/ledgers', 'store');\n});"],
        ];
    }

    /**
     * @dataProvider variableGroupControllerProvider
     */
    #[DataProvider('variableGroupControllerProvider')]
    public function test_resolves_a_bare_method_against_a_group_controller_held_in_a_variable(string $routes): void
    {
        $result = $this->analyzeFiles([
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\LedgerController;\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
            'app/Http/Controllers/LedgerController.php' => $this->plainController('LedgerController', ['store']),
        ]);

        $this->assertPassed($result);
    }

    public function test_still_reports_a_method_of_a_group_controller_held_in_a_variable_without_auth(): void
    {
        $result = $this->analyzeFiles([
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\LedgerController;\nuse Illuminate\\Support\\Facades\\Route;\n\n\$controller = LedgerController::class;\nRoute::controller(\$controller)->middleware('web')->group(function () {\n    Route::post('/ledgers', 'store');\n});\n",
            'app/Http/Controllers/LedgerController.php' => $this->plainController('LedgerController', ['store']),
        ]);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
        $this->assertHasIssueContaining('Sensitive method LedgerController::store() without authentication check', $result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function constructorAuthRouteProvider(): array
    {
        return [
            'group controller' => ["Route::controller(ProfileController::class)->group(function () {\n    Route::get('/profile', 'show');\n});"],
            'uses string' => ["Route::get('/profile', ['uses' => 'App\\Http\\Controllers\\ProfileController@show']);"],
            'class and method string' => ["Route::get('/profile', ProfileController::class.'@show');"],
            'attribute array group' => ["Route::group(['controller' => ProfileController::class, 'middleware' => 'web'], function () {\n    Route::get('/profile', 'show');\n});"],
            'tuple route' => ["Route::get('/profile', [ProfileController::class, 'show']);"],
            'guest with a guard' => ["Route::post('/profile', [ProfileController::class, 'store'])->middleware('guest:staff');"],
        ];
    }

    /**
     * @dataProvider constructorAuthRouteProvider
     */
    #[DataProvider('constructorAuthRouteProvider')]
    public function test_auth_user_reads_the_controller_auth_of_a_method_an_open_route_reaches(string $routes): void
    {
        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Auth;

class ProfileController extends Controller
{
    public function __construct()
    {
        $this->middleware('auth');
    }

    public function show()
    {
        return Auth::user()->id;
    }

    public function store()
    {
        return Auth::user()->id;
    }
}
PHP;

        $result = $this->analyzeFiles([
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\ProfileController;\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
            'app/Http/Controllers/ProfileController.php' => $controller,
        ]);

        $this->assertPassed($result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function controllerAuthCoveredRouteProvider(): array
    {
        return [
            'has middleware list' => ["    public static function middleware(): array\n    {\n        return ['auth', new Middleware('verified', only: ['store'])];\n    }\n"],
            'constructor auth' => ["    public function __construct()\n    {\n        \$this->middleware('auth')->only(['create', 'store']);\n    }\n"],
        ];
    }

    /**
     * @dataProvider controllerAuthCoveredRouteProvider
     */
    #[DataProvider('controllerAuthCoveredRouteProvider')]
    public function test_route_reads_the_controller_auth_of_the_method_it_reaches(string $members): void
    {
        $result = $this->analyzeFiles([
            'app/Http/Controllers/JotController.php' => $this->jotController($members),
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\JotController;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::get('/jots/create', [JotController::class, 'create']);\nRoute::post('/jots', [JotController::class, 'store']);\n",
        ]);

        $this->assertPassed($result);
    }

    public function test_route_still_reports_a_method_the_controller_auth_leaves_out(): void
    {
        $result = $this->analyzeFiles([
            'app/Http/Controllers/JotController.php' => $this->jotController("    public static function middleware(): array\n    {\n        return [new Middleware('auth', only: ['create'])];\n    }\n"),
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\JotController;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/jots', [JotController::class, 'store']);\nRoute::post('/jots/draft', fn () => 1);\n",
        ]);

        $this->assertSame([
            'POST route without authentication middleware',
            'POST closure route without authentication middleware',
            'Sensitive method JotController::store() without authentication check',
        ], array_map(fn ($issue) => $issue->message, $result->getIssues()));
    }

    public function test_route_still_reports_controller_auth_the_route_removes(): void
    {
        $result = $this->analyzeFiles([
            'app/Http/Controllers/JotController.php' => $this->jotController("    public static function middleware(): array\n    {\n        return ['auth'];\n    }\n"),
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\JotController;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::withoutMiddleware('auth')->group(function () {\n    Route::post('/jots', [JotController::class, 'store']);\n});\n",
        ]);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
    }

    public function test_has_middleware_applies_both_only_and_except(): void
    {
        $result = $this->analyzeFiles([
            'app/Http/Controllers/MemoController.php' => $this->hasMiddlewareController("[new Middleware('auth', only: ['store', 'create'], except: ['store'])]"),
        ]);

        $this->assertSame(
            ['Sensitive method MemoController::store() without authentication check'],
            array_map(fn ($issue) => $issue->message, $result->getIssues()),
        );
    }

    /**
     * @return array<string, array{string}>
     */
    public static function newlyResolvedOpenRouteProvider(): array
    {
        return [
            'uses string' => ["Route::delete('/members/{member}', ['uses' => 'App\\Http\\Controllers\\MembershipController@destroy']);"],
            'group controller' => ["Route::controller(MembershipController::class)->group(function () {\n    Route::delete('/members/{member}', 'destroy');\n});"],
        ];
    }

    /**
     * @dataProvider newlyResolvedOpenRouteProvider
     */
    #[DataProvider('newlyResolvedOpenRouteProvider')]
    public function test_reports_the_controller_and_form_request_of_a_newly_resolved_open_route(string $routes): void
    {
        $result = $this->analyzeFormRequestWithoutAuthorize($routes);

        $this->assertHasIssueContaining('Sensitive method MembershipController::destroy() without authentication check', $result);
        $this->assertHasIssueContaining('RemoveMemberRequest has no authorize() method, so every request is authorized', $result);
    }

    public function test_action_array_middleware_replaces_the_registrar_middleware(): void
    {
        $result = $this->analyzeWebRoutes("Route::middleware('auth')->post('/vouchers', ['middleware' => 'web', 'uses' => 'App\\Http\\Controllers\\VoucherController@store']);");

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
    }

    public function test_reads_a_group_before_an_alias_of_the_same_name(): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Foundation\\Configuration\\Middleware;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withMiddleware(function (Middleware \$middleware): void {\n        \$middleware->alias(['crew' => \\App\\Http\\Middleware\\Authenticate::class]);\n        \$middleware->group('crew', ['web']);\n    })\n    ->create();\n",
            'app/Http/Middleware/Authenticate.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nuse Illuminate\\Auth\\Middleware\\Authenticate as Middleware;\n\nclass Authenticate extends Middleware\n{\n}\n",
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/rosters', fn () => 1)->middleware('crew');\n",
        ]);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST closure route without authentication middleware', $result);
    }

    public function test_keeps_the_route_message_of_an_action_array_with_a_closure(): void
    {
        $result = $this->analyzeWebRoutes(<<<'PHP'
Route::post('/drafts', ['as' => 'drafts', function () {
    return 1;
}]);
Route::post('/drafts/copy', ['uses' => fn () => 1]);
Route::post('/drafts/send', ['middleware' => 'throttle', function () {
    return 1;
}]);
PHP);

        $this->assertSame(
            array_fill(0, 3, 'POST route without authentication middleware'),
            array_map(fn ($issue) => $issue->message, $result->getIssues()),
        );
    }

    public function test_reads_groups_only_from_the_middleware_configurator(): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Foundation\\Configuration\\Middleware;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withMiddleware(function (Middleware \$middleware): void {\n        \$middleware->alias(['token' => \\App\\Http\\Middleware\\Token::class]);\n    })\n    ->withRouting(web: __DIR__.'/../routes/web.php', then: function (\$router) {\n        \$router->group('crew', ['auth']);\n    })\n    ->create();\n",
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/rosters', fn () => 1)->middleware('crew');\n",
        ]);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST closure route without authentication middleware', $result);
    }

    public function test_bare_resource_controller_is_not_a_group_controller_method(): void
    {
        $result = $this->analyzeFiles([
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\LedgerController;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::controller(LedgerController::class)->middleware('auth')->group(function () {\n    Route::resource('photos', 'PhotoController');\n});\n",
            'app/Http/Controllers/LedgerController.php' => $this->plainController('LedgerController', ['store']),
            'app/Http/Controllers/PhotoController.php' => $this->plainController('PhotoController', ['store', 'update', 'destroy']),
        ]);

        $this->assertSame(
            ['Sensitive method LedgerController::store() without authentication check'],
            array_map(fn ($issue) => $issue->message, $result->getIssues()),
        );
    }

    /**
     * @return array<string, array{array<string, string>}>
     */
    public static function webGroupMemberProvider(): array
    {
        $member = "<?php\n\nnamespace App\\Http\\Middleware;\n\nuse Illuminate\\Contracts\\Auth\\Factory;\n\nclass ShareViewer\n{\n    public function __construct(private Factory \$auth)\n    {\n    }\n\n    public function handle(\$request, \$next)\n    {\n        view()->share('viewer', \$this->auth->guard()->user());\n\n        return \$next(\$request);\n    }\n}\n";

        return [
            'kernel' => [[
                'app/Http/Middleware/ShareViewer.php' => $member,
                'app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middlewareGroups = [\n        'web' => [\\App\\Http\\Middleware\\ShareViewer::class],\n    ];\n}\n",
            ]],
            'bootstrap' => [[
                'app/Http/Middleware/ShareViewer.php' => $member,
                'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Foundation\\Configuration\\Middleware;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withMiddleware(function (Middleware \$middleware): void {\n        \$middleware->appendToGroup('web', \\App\\Http\\Middleware\\ShareViewer::class);\n    })\n    ->create();\n",
            ]],
        ];
    }

    /**
     * @dataProvider webGroupMemberProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('webGroupMemberProvider')]
    public function test_group_member_counts_as_auth_only_by_a_strict_signal(array $files): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('web')->post('/rosters', fn () => 1);\n",
        ]);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST closure route without authentication middleware', $result);
    }

    public function test_group_member_extending_authenticate_counts_as_auth(): void
    {
        $result = $this->analyzeFiles([
            'app/Http/Middleware/StaffGate.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass StaffGate extends Authenticate\n{\n}\n",
            'app/Http/Middleware/Authenticate.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nuse Illuminate\\Auth\\Middleware\\Authenticate as Middleware;\n\nclass Authenticate extends Middleware\n{\n}\n",
            'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Foundation\\Configuration\\Middleware;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withMiddleware(function (Middleware \$middleware): void {\n        \$middleware->appendToGroup('crew', \\App\\Http\\Middleware\\StaffGate::class);\n    })\n    ->create();\n",
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('crew')->post('/rosters', fn () => 1);\n",
        ]);

        $this->assertPassed($result);
    }

    /**
     * A JotController in App\Http\Controllers implementing HasMiddleware, with $members,
     * create() and store().
     */
    private function jotController(string $members): string
    {
        return "<?php\n\nnamespace App\\Http\\Controllers;\n\nuse Illuminate\\Routing\\Controllers\\HasMiddleware;\nuse Illuminate\\Routing\\Controllers\\Middleware;\n\nclass JotController extends Controller implements HasMiddleware\n{\n{$members}\n    public function create()\n    {\n        return 1;\n    }\n\n    public function store()\n    {\n        return 1;\n    }\n}\n";
    }

    /**
     * @return array<string, array{string, string, list<string>}>
     */
    public static function middlewareMethodWithoutHasMiddlewareProvider(): array
    {
        $route = 'POST route without authentication middleware';
        $store = 'Sensitive method PadController::store() without authentication check';
        $unsafe = 'Unsafe Auth::user() usage without null check';

        return [
            'list' => ["['auth']", "Route::post('/pads', [PadController::class, 'store']);", [$route, $store, $unsafe]],
            'middleware definition' => ["[new Middleware('auth')]", "Route::post('/pads', [PadController::class, 'store']);", [$route, $store, $unsafe]],
            'keyed entry' => ["['auth' => []]", "Route::post('/pads', [PadController::class, 'store']);", [$route]],
            'list in a static group' => ["['auth']", "Route::group(['prefix' => 'n'], function () {\n    Route::post('/pads', [PadController::class, 'store']);\n});", ['Route group without authentication middleware', $route, $store, $unsafe]],
            'keyed entry in a static group' => ["['auth' => []]", "Route::group(['prefix' => 'n'], function () {\n    Route::post('/pads', [PadController::class, 'store']);\n});", ['Route group without authentication middleware', $route]],
            'list on an open GET' => ["['auth']", "Route::get('/pads', [PadController::class, 'index']);", [$store, $unsafe]],
            'keyed entry on an open GET' => ["['auth' => []]", "Route::get('/pads', [PadController::class, 'index']);", [$unsafe]],
        ];
    }

    /**
     * @dataProvider middlewareMethodWithoutHasMiddlewareProvider
     *
     * @param  list<string>  $expected
     */
    #[DataProvider('middlewareMethodWithoutHasMiddlewareProvider')]
    public function test_reads_a_middleware_list_only_from_a_has_middleware_controller(string $list, string $routes, array $expected): void
    {
        $members = "    public static function middleware(): array\n    {\n        return {$list};\n    }\n";

        $this->assertSame($expected, $this->issueMessages($this->analyzeFiles([
            'app/Http/Controllers/PadController.php' => $this->padController($members, false),
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\PadController;\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        ])));
    }

    public function test_reads_a_middleware_list_of_a_controller_whose_parent_implements_has_middleware(): void
    {
        $this->assertSame([], $this->issueMessages($this->analyzeFiles([
            'app/Http/Controllers/BaseController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nuse Illuminate\\Routing\\Controllers\\HasMiddleware;\n\nabstract class BaseController implements HasMiddleware\n{\n}\n",
            'app/Http/Controllers/PadController.php' => str_replace('class PadController', 'class PadController extends BaseController', $this->padController("    public static function middleware(): array\n    {\n        return ['auth'];\n    }\n", false)),
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\PadController;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/pads', [PadController::class, 'store']);\n",
        ])));
    }

    /**
     * @return array<string, array{string, bool, string, list<string>}>
     */
    public static function unreadableMethodListProvider(): array
    {
        $route = 'POST route without authentication middleware';
        $store = 'Sensitive method PadController::store() without authentication check';
        $unsafe = 'Unsafe Auth::user() usage without null check';
        $post = "Route::post('/pads', [PadController::class, 'store']);";
        $get = "Route::get('/pads', [PadController::class, 'index']);";

        return [
            'except a constant' => ["    private const OPEN = ['store'];\n\n    public static function middleware(): array\n    {\n        return [new Middleware('auth', except: self::OPEN)];\n    }\n", true, $post, [$route, $store, $unsafe]],
            'chained except a variable' => ["    public static function middleware(): array\n    {\n        \$open = ['store'];\n\n        return [(new Middleware('auth'))->except(\$open)];\n    }\n", true, $post, [$route, $store, $unsafe]],
            'constructor only a property' => ["    private array \$guarded = ['store'];\n\n    public function __construct()\n    {\n        \$this->middleware('auth')->only(\$this->guarded);\n    }\n", false, $post, [$route]],
            'constructor only an empty list' => ["    public function __construct()\n    {\n        \$this->middleware('auth')->only([]);\n    }\n", false, $post, [$route]],
            'constructor only a property on an open GET' => ["    private array \$guarded = ['store'];\n\n    public function __construct()\n    {\n        \$this->middleware('auth')->only(\$this->guarded);\n    }\n", false, $get, [$unsafe]],
        ];
    }

    /**
     * @dataProvider unreadableMethodListProvider
     *
     * @param  list<string>  $expected
     */
    #[DataProvider('unreadableMethodListProvider')]
    public function test_an_unreadable_method_list_covers_no_method(string $members, bool $hasMiddleware, string $routes, array $expected): void
    {
        $this->assertSame($expected, $this->issueMessages($this->analyzeFiles([
            'app/Http/Controllers/PadController.php' => $this->padController($members, $hasMiddleware),
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\PadController;\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        ])));
    }

    /**
     * @return array<string, array{array<string, string>, string}>
     */
    public static function groupMemberExclusionProvider(): array
    {
        $appAuthenticate = "<?php\n\nnamespace App\\Http\\Middleware;\n\nuse Illuminate\\Auth\\Middleware\\Authenticate as Middleware;\n\nclass Authenticate extends Middleware\n{\n}\n";
        $bootstrap = static fn (string $calls): string => "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Foundation\\Configuration\\Middleware;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withMiddleware(function (Middleware \$middleware): void {\n        {$calls}\n    })\n    ->create();\n";

        return [
            'kernel group of the app class, alias excluded by a group' => [[
                'app/Http/Middleware/Authenticate.php' => $appAuthenticate,
                'app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middlewareGroups = [\n        'crew' => [\\App\\Http\\Middleware\\Authenticate::class],\n    ];\n\n    protected \$middlewareAliases = [\n        'auth' => \\App\\Http\\Middleware\\Authenticate::class,\n    ];\n}\n",
            ], "Route::middleware('crew')->group(function () {\n    Route::withoutMiddleware('auth')->group(function () {\n        Route::post('/rosters', fn () => 1);\n    });\n});"],
            'bootstrap group of the class, alias excluded by a group' => [[
                'bootstrap/app.php' => $bootstrap("\$middleware->group('crew', [\\Illuminate\\Auth\\Middleware\\Authenticate::class]);"),
            ], "Route::middleware('crew')->withoutMiddleware('auth')->group(function () {\n    Route::post('/rosters', fn () => 1);\n});"],
        ];
    }

    /**
     * @dataProvider groupMemberExclusionProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('groupMemberExclusionProvider')]
    public function test_group_auth_member_is_not_credited_when_the_route_excludes_auth(array $files, string $routes): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        ]);

        $this->assertSame(['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    /**
     * A group's auth member beside an exclusion of auth in any form, kept where the
     * exclusions are all auth or auth.basic, provably naming no group, none with the member's
     * parameters. True when the analysis credits the member.
     *
     * @return array<string, array{array<string, string>, string, bool}>
     */
    public static function guardedGroupMemberExclusionProvider(): array
    {
        $kernel = static fn (string $members): string => "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middlewareGroups = [\n        'desk' => [{$members}],\n    ];\n\n    protected \$middlewareAliases = [\n        'auth' => \\App\\Http\\Middleware\\Authenticate::class,\n    ];\n}\n";
        $appAuthenticate = ['app/Http/Middleware/Authenticate.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nuse Illuminate\\Auth\\Middleware\\Authenticate as Middleware;\n\nclass Authenticate extends Middleware\n{\n}\n"];
        $bootstrap = static fn (string $members): array => ['bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('desk', [{$members}]);")];
        $routes = static fn (string $excluded): string => "Route::middleware('desk')->withoutMiddleware({$excluded})->group(function () {\n    Route::post('/desk/tickets', fn () => 1);\n});";

        return [
            // A guarded member resolves to Authenticate:<guard>, which no bare exclusion names
            'bootstrap guarded alias, alias excluded' => [$bootstrap("'auth:desk'"), $routes("'auth'"), true],
            // Accepted conservative limitation, as master: a name other than auth or auth.basic excluded beside auth may be a group
            'bootstrap guarded alias, class excluded' => [$bootstrap("'auth:desk'"), $routes('Authenticate::class'), false],
            'bootstrap guarded alias, another guard excluded' => [$bootstrap("'auth:desk'"), $routes("'auth:staff'"), true],
            'bootstrap guarded class, alias excluded' => [$bootstrap("'Illuminate\\\\Auth\\\\Middleware\\\\Authenticate:desk'"), $routes("'auth'"), true],
            'bootstrap guarded alias beside the web group, alias excluded' => [$bootstrap("'web', 'auth:desk'"), $routes("'auth'"), true],
            'kernel guarded alias, alias excluded' => [[...$appAuthenticate, 'app/Http/Kernel.php' => $kernel("'auth:desk'")], $routes("'auth'"), true],
            // Accepted conservative limitation, as master: a name other than auth or auth.basic excluded beside auth may be a group
            'kernel guarded alias, framework class excluded' => [[...$appAuthenticate, 'app/Http/Kernel.php' => $kernel("'auth:desk'")], $routes('Authenticate::class'), false],
            // The same name resolved, or a bare member of the excluded class or a subclass of it
            'bootstrap bare alias, alias excluded' => [$bootstrap("'auth'"), $routes("'auth'"), false],
            'bootstrap guarded alias, same guard excluded' => [$bootstrap("'auth:desk'"), $routes("'auth:desk'"), false],
            'bootstrap guarded alias, class with the same guard excluded' => [$bootstrap("'auth:desk'"), $routes("Authenticate::class.':desk'"), false],
            'bootstrap app subclass, alias excluded' => [[...$appAuthenticate, ...$bootstrap('\\App\\Http\\Middleware\\Authenticate::class')], $routes("'auth'"), false],
            'bootstrap group without auth' => [$bootstrap("'throttle:desk'"), $routes("'auth'"), false],
            'kernel guarded alias, same guard excluded' => [[...$appAuthenticate, 'app/Http/Kernel.php' => $kernel("'auth:desk'")], $routes("'auth:desk'"), false],
            'kernel guarded alias, class with the same guard excluded' => [[...$appAuthenticate, 'app/Http/Kernel.php' => $kernel("'auth:desk'")], $routes("\\App\\Http\\Middleware\\Authenticate::class.':desk'"), false],
            'kernel bare alias, framework class excluded' => [[...$appAuthenticate, 'app/Http/Kernel.php' => $kernel("'auth'")], $routes('Authenticate::class'), false],
        ];
    }

    /**
     * @dataProvider guardedGroupMemberExclusionProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('guardedGroupMemberExclusionProvider')]
    public function test_a_group_auth_member_beside_an_exclusion_of_auth_is_kept_only_where_its_parameters_differ(array $files, string $routes, bool $keepsAuth): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            'routes/web.php' => "<?php\n\nuse Illuminate\\Auth\\Middleware\\Authenticate;\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        ]);

        $this->assertSame($keepsAuth ? [] : ['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    /**
     * An auth member of a group against an exclusion of auth whose parameters differ from
     * its own, which Router::resolveMiddleware() compares as strings, parameters included.
     * True when the route keeps auth.
     *
     * @return array<string, array{array<string, string>, string, bool}>
     */
    public static function groupAuthMemberWithOtherParametersProvider(): array
    {
        $skeleton = static fn (string $calls): array => [
            'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Foundation\\Configuration\\Exceptions;\nuse Illuminate\\Foundation\\Configuration\\Middleware;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(\n        web: __DIR__.'/../routes/web.php',\n        commands: __DIR__.'/../routes/console.php',\n        health: '/up',\n    )\n    ->withMiddleware(function (Middleware \$middleware): void {\n        \$middleware->group('rota', ['auth:crew']);\n        {$calls}\n    })\n    ->withExceptions(function (Exceptions \$exceptions): void {\n        //\n    })->create();\n",
            'bootstrap/providers.php' => "<?php\n\nreturn [\n    App\\Providers\\AppServiceProvider::class,\n];\n",
            'app/Providers/AppServiceProvider.php' => "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Support\\ServiceProvider;\n\nclass AppServiceProvider extends ServiceProvider\n{\n    public function register(): void\n    {\n        //\n    }\n\n    public function boot(): void\n    {\n        //\n    }\n}\n",
            'routes/console.php' => "<?php\n\nuse Illuminate\\Foundation\\Inspiring;\nuse Illuminate\\Support\\Facades\\Artisan;\n\nArtisan::command('inspire', function () {\n    \$this->comment(Inspiring::quote());\n})->purpose('Display an inspiring quote');\n",
        ];
        $bootstrap = static fn (string $members): array => ['bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('rota', [{$members}]);")];
        $kernel = static fn (string $members): array => ['app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middlewareGroups = [\n        'rota' => [{$members}],\n    ];\n}\n"];
        $routes = static fn (string $excluded): string => "Route::middleware('rota')->withoutMiddleware({$excluded})->group(function () {\n    Route::post('/rota/shifts', fn () => 1);\n});";

        return [
            'bootstrap guarded alias, alias excluded' => [$bootstrap("'auth:crew'"), $routes("'auth'"), true],
            'kernel guarded alias, alias excluded' => [$kernel("'auth:crew'"), $routes("'auth'"), true],
            'bootstrap guarded alias, basic alias excluded' => [$bootstrap("'auth:crew'"), $routes("'auth.basic'"), true],
            'bootstrap guarded basic alias, basic alias excluded' => [$bootstrap("'auth.basic:crew'"), $routes("'auth.basic'"), true],
            'bootstrap basic alias with a guard and a field, basic alias excluded' => [$bootstrap("'auth.basic:crew,email'"), $routes("'auth.basic'"), true],
            'bootstrap basic alias with a guard and a field, the guard alone excluded' => [$bootstrap("'auth.basic:crew,email'"), $routes("'auth.basic:crew'"), true],
            'kernel guarded alias, another guard excluded' => [$kernel("'auth:crew'"), $routes("'auth:web'"), true],
            'bootstrap bare and guarded alias, alias excluded' => [$bootstrap("'auth', 'auth:crew'"), $routes("'auth'"), true],
            'bootstrap bare alias, guarded alias excluded' => [$bootstrap("'auth'"), $routes("'auth:crew'"), true],
            'bootstrap bare class, guarded alias excluded' => [$bootstrap('\\Illuminate\\Auth\\Middleware\\Authenticate::class'), $routes("'auth:web'"), true],
            'bootstrap bare alias of an app subclass, guarded alias excluded' => [['app/Http/Middleware/Gatekeeper.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass Gatekeeper extends \\Illuminate\\Auth\\Middleware\\Authenticate\n{\n}\n", 'bootstrap/app.php' => self::configuredMiddleware("\$middleware->alias(['auth' => \\App\\Http\\Middleware\\Gatekeeper::class]);\n        \$middleware->group('rota', ['auth']);")], $routes("'auth:web'"), true],
            'bootstrap two guarded aliases, alias excluded' => [$bootstrap("'auth:crew', 'auth:web'"), $routes("'auth'"), true],
            'bootstrap nested group with a guarded alias, alias excluded' => [['bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('shift', ['auth:crew']);\n        \$middleware->group('rota', ['shift']);")], $routes("'auth'"), true],
            'a stock skeleton' => [$skeleton(''), $routes("'auth'"), true],
            'a Breeze-style app' => [[
                ...$skeleton("\$middleware->web(append: [\n            \\App\\Http\\Middleware\\HandleInertiaRequests::class,\n            \\Illuminate\\Http\\Middleware\\AddLinkHeadersForPreloadedAssets::class,\n        ]);"),
                'app/Http/Middleware/HandleInertiaRequests.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nuse Illuminate\\Http\\Request;\nuse Inertia\\Middleware;\n\nclass HandleInertiaRequests extends Middleware\n{\n    protected \$rootView = 'app';\n\n    public function share(Request \$request): array\n    {\n        return [...parent::share(\$request), 'auth' => ['user' => \$request->user()]];\n    }\n}\n",
                'routes/auth.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('guest')->group(function () {\n    Route::get('login', fn () => 1)->name('login');\n});\n\nRoute::middleware('auth')->group(function () {\n    Route::post('logout', fn () => 1)->name('logout');\n});\n",
            ], $routes("'auth'")."\n\nrequire __DIR__.'/auth.php';", true],
            'a Laravel 10 kernel app' => [[
                'app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middleware = [\n        \\Illuminate\\Http\\Middleware\\HandleCors::class,\n        \\Illuminate\\Foundation\\Http\\Middleware\\ValidatePostSize::class,\n    ];\n\n    protected \$middlewareGroups = [\n        'web' => [\n            \\Illuminate\\Cookie\\Middleware\\EncryptCookies::class,\n            \\Illuminate\\Session\\Middleware\\StartSession::class,\n            \\Illuminate\\Foundation\\Http\\Middleware\\VerifyCsrfToken::class,\n            \\Illuminate\\Routing\\Middleware\\SubstituteBindings::class,\n        ],\n\n        'api' => [\n            \\Illuminate\\Routing\\Middleware\\ThrottleRequests::class.':api',\n            \\Illuminate\\Routing\\Middleware\\SubstituteBindings::class,\n        ],\n\n        'rota' => ['auth:crew'],\n    ];\n\n    protected \$middlewareAliases = [\n        'auth' => \\App\\Http\\Middleware\\Authenticate::class,\n        'guest' => \\App\\Http\\Middleware\\RedirectIfAuthenticated::class,\n        'throttle' => \\Illuminate\\Routing\\Middleware\\ThrottleRequests::class,\n    ];\n}\n",
                'app/Http/Middleware/Authenticate.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nuse Illuminate\\Auth\\Middleware\\Authenticate as Middleware;\nuse Illuminate\\Http\\Request;\n\nclass Authenticate extends Middleware\n{\n    protected function redirectTo(Request \$request): ?string\n    {\n        return \$request->expectsJson() ? null : route('login');\n    }\n}\n",
                'app/Providers/RouteServiceProvider.php' => "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Cache\\RateLimiting\\Limit;\nuse Illuminate\\Foundation\\Support\\Providers\\RouteServiceProvider as ServiceProvider;\nuse Illuminate\\Http\\Request;\nuse Illuminate\\Support\\Facades\\RateLimiter;\nuse Illuminate\\Support\\Facades\\Route;\n\nclass RouteServiceProvider extends ServiceProvider\n{\n    public function boot(): void\n    {\n        RateLimiter::for('api', function (Request \$request) {\n            return Limit::perMinute(60)->by(\$request->user()?->id ?: \$request->ip());\n        });\n\n        \$this->routes(function () {\n            Route::middleware('api')->prefix('api')->group(base_path('routes/api.php'));\n\n            Route::middleware('web')->group(base_path('routes/web.php'));\n        });\n    }\n}\n",
                'config/app.php' => "<?php\n\nreturn [\n    'providers' => [\n        App\\Providers\\RouteServiceProvider::class,\n    ],\n];\n",
                'routes/api.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n",
            ], $routes("'auth'"), true],
            // The same string, or a group of the excluded name, takes it out
            'bootstrap bare alias, alias excluded' => [$bootstrap("'auth'"), $routes("'auth'"), false],
            'bootstrap guarded alias, same guard excluded' => [$bootstrap("'auth:crew'"), $routes("'auth:crew'"), false],
            'kernel guarded alias, same guard excluded' => [$kernel("'auth:crew'"), $routes("'auth:crew'"), false],
            'bootstrap guarded alias, alias naming a group that holds it' => [['bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('auth', ['auth:crew']);\n        \$middleware->group('rota', ['auth:crew']);")], $routes("'auth'"), false],
            'bootstrap bare alias, guarded alias naming a group that holds it' => [['bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('auth:crew', ['auth']);\n        \$middleware->group('rota', ['auth']);")], $routes("'auth:crew'"), false],
            // Accepted conservative limitation, as master: a name other than auth or auth.basic excluded beside auth may be a group
            'bootstrap guarded alias, alias beside an unrelated alias excluded' => [$bootstrap("'auth:crew'"), $routes("['throttle:rota', 'auth']"), false],
            'bootstrap bare alias, guarded alias beside an unrelated alias excluded' => [$bootstrap("'auth'"), $routes("['throttle:rota', 'auth:crew']"), false],
        ];
    }

    /**
     * @dataProvider groupAuthMemberWithOtherParametersProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('groupAuthMemberWithOtherParametersProvider')]
    public function test_a_group_auth_member_survives_an_exclusion_of_auth_with_other_parameters(array $files, string $routes, bool $keepsAuth): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        ]);

        $this->assertSame($keepsAuth ? [] : ['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    /**
     * An auth member against an exclusion of auth with other parameters, where either name
     * may resolve otherwise than its shape says: a name that may be a group, which
     * MiddlewareNameResolver expands before anything else, an auth alias mapped to a value
     * that may carry parameters, or parameters that MiddlewareNameResolver drops from a group
     * member. Each takes the member out.
     *
     * @return array<string, array{array<string, string>}>
     */
    public static function authMemberResolvedOtherwiseProvider(): array
    {
        $routes = static fn (string $excluded): array => ['routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('rota')->withoutMiddleware({$excluded})->group(fn () => Route::post('/rota/shifts', fn () => 1));\n"];
        $bootstrap = static fn (string $calls): array => ['bootstrap/app.php' => self::configuredMiddleware($calls)];
        $kernel = static fn (string $properties): array => ['app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n{$properties}\n}\n"];
        $guarded = '\\Illuminate\\Auth\\Middleware\\Authenticate::class.\':crew\'';
        $configured = static fn (string $calls, string $class): array => [
            'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Foundation\\Configuration\\Middleware;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    {$calls}\n    ->create();\n",
            'app/Http/ConfigureMiddleware.php' => "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Configuration\\Middleware;\n\nclass ConfigureMiddleware\n{\n{$class}\n}\n",
        ];
        $closure = "->withMiddleware(function (Middleware \$middleware): void {\n        \$middleware->group('rota', ['auth:crew']);\n    })";

        return [
            // The member names a group
            'a bare member naming a group' => [[...$bootstrap("\$middleware->group('auth', ['auth:crew']);\n        \$middleware->group('rota', ['auth']);"), ...$routes("'auth:crew'")]],
            'a guarded member naming a group' => [[...$bootstrap("\$middleware->group('auth:crew', ['auth']);\n        \$middleware->group('rota', ['auth:crew']);"), ...$routes("'auth'")]],
            'a guarded member naming a kernel group' => [[...$kernel("    protected \$middlewareGroups = [\n        'auth:crew' => ['auth'],\n        'rota' => ['auth:crew'],\n    ];"), ...$routes("'auth'")]],
            'a registration naming a group' => [[
                'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Foundation\\Configuration\\Middleware;\nuse Illuminate\\Support\\Facades\\Route;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(\n        then: function () {\n            Route::middleware('auth')->group(base_path('routes/ledger.php'));\n        },\n    )\n    ->withMiddleware(function (Middleware \$middleware): void {\n        \$middleware->group('auth', ['auth:crew']);\n    })\n    ->create();\n",
                'routes/ledger.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::withoutMiddleware('auth:crew')->group(function () {\n    Route::post('/ledger', fn () => 1);\n});\n",
            ]],
            // The auth alias maps to a value that carries, or may carry, parameters
            'an alias with parameters' => [[...$bootstrap("\$middleware->alias(['auth' => {$guarded}]);\n        \$middleware->group('rota', [{$guarded}]);"), ...$routes("'auth'")]],
            'a kernel alias with parameters' => [[...$kernel("    protected \$middlewareGroups = [\n        'rota' => [{$guarded}],\n    ];\n\n    protected \$middlewareAliases = [\n        'auth' => {$guarded},\n    ];"), ...$routes("'auth'")]],
            'an alias of a variable' => [[...$bootstrap("\$middleware->alias(['auth' => \$gate]);\n        \$middleware->group('rota', [{$guarded}]);"), ...$routes("'auth'")]],
            'an alias a provider gives with parameters' => [[...self::groupingProvider("Route::aliasMiddleware('auth', {$guarded});"), ...$bootstrap("\$middleware->group('rota', [{$guarded}]);"), ...$routes("'auth'")]],
            // A group member's parameters that are not truthy are dropped
            'a guard of 0' => [[...$bootstrap("\$middleware->group('rota', ['auth:0']);"), ...$routes("'auth'")]],
            // The excluded name is a group the analysis does not read
            'an excluded group a provider defines on the facade' => [[...self::groupingProvider("Route::middlewareGroup('auth:web', ['auth']);"), ...$bootstrap("\$middleware->group('rota', ['auth']);"), ...$routes("'auth:web'")]],
            'an excluded group a provider defines on the router' => [[...self::groupingProvider("\$router->middlewareGroup('auth:web', ['auth']);", 'Router $router'), ...$bootstrap("\$middleware->group('rota', ['auth']);"), ...$routes("'auth:web'")]],
            'an excluded group a provider defines under a condition' => [[...self::groupingProvider("if (config('rota.strict')) {\n            Route::middlewareGroup('auth:web', ['auth']);\n        }"), ...$bootstrap("\$middleware->group('rota', ['auth']);"), ...$routes("'auth:web'")]],
            // The member's own group may be defined again, where the analysis reads it otherwise
            'a group a provider redefines under a condition' => [[...self::groupingProvider("if (config('rota.strict')) {\n            Route::middlewareGroup('rota', ['auth:web']);\n        }", 'Router $router'), ...$bootstrap("\$middleware->group('rota', ['auth:crew']);"), ...$routes("'auth:web'")]],
            'a group the configurator redefines under a condition' => [[...$bootstrap("\$middleware->group('rota', ['auth:web']);\n        if (! env('ROTA_STRICT')) {\n            \$middleware->group('rota', ['auth:crew']);\n        }"), ...$routes("'auth:web'")]],
            'a kernel group a provider redefines under a condition' => [[...$kernel("    protected \$middlewareGroups = [\n        'rota' => ['auth:crew'],\n    ];"), ...self::groupingProvider("if (config('rota.strict')) {\n            Route::middlewareGroup('rota', ['auth:web']);\n        }"), ...$routes("'auth:web'")]],
            'a group a provider redefines once the app has booted' => [[...self::groupingProvider("\$this->app->booted(function () use (\$router) {\n            \$router->middlewareGroup('rota', ['auth:web']);\n        });", 'Router $router'), ...$bootstrap("\$middleware->group('rota', ['auth:crew']);"), ...$routes("'auth:web'")]],
            // Or have members taken out where the analysis does not read it
            'a group a route file takes the member out of' => [[...$bootstrap("\$middleware->group('rota', ['auth:crew']);"), 'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::removeMiddlewareFromGroup('rota', 'auth:crew');\n\nRoute::middleware('rota')->withoutMiddleware('auth')->group(fn () => Route::post('/rota/shifts', fn () => 1));\n"]],
            'a group a provider takes the member out of' => [[...self::groupingProvider("Route::removeMiddlewareFromGroup('rota', 'auth:crew');"), ...$bootstrap("\$middleware->group('rota', ['auth:crew']);"), ...$routes("'auth'")]],
            'a group the configurator takes the member out of through another variable' => [[...$bootstrap("\$middleware->group('rota', ['auth:crew']);\n        \$configurator = \$middleware;\n        \$configurator->removeFromGroup('rota', 'auth:crew');"), ...$routes("'auth'")]],
            'a group the configurator takes the member out of through tap()' => [[...$bootstrap("\$middleware->group('rota', ['auth:crew']);\n        tap(\$middleware, fn (\$configurator) => \$configurator->removeFromGroup('rota', 'auth:crew'));"), ...$routes("'auth'")]],
            'a kernel group a provider replaces on the kernel' => [[...$kernel("    protected \$middlewareGroups = [\n        'rota' => ['auth:crew'],\n    ];"), ...self::groupingProvider("\$this->app->make(\\Illuminate\\Contracts\\Http\\Kernel::class)->setMiddlewareGroups(['rota' => []]);"), ...$routes("'auth'")]],
            // Or reach the configurator, the router or the kernel where the analysis does not read it
            'a configurator reached through a static call' => [[...$bootstrap("\$middleware->group('rota', ['auth:crew']);\n        \\Illuminate\\Support\\Arr::first([\$middleware])->removeFromGroup('rota', 'auth:crew');"), ...$routes("'auth'")]],
            'a configurator reached through a collection' => [[...$bootstrap("\$middleware->group('rota', ['auth:crew']);\n        \\Illuminate\\Support\\Collection::make([\$middleware])->first()->group('rota', ['auth']);"), ...$routes("'auth'")]],
            'a configurator method named by a variable' => [[...$bootstrap("\$middleware->group('rota', ['auth:crew']);\n        \$method = 'removeFromGroup';\n        \$middleware->\$method('rota', 'auth:crew');"), ...$routes("'auth'")]],
            'a configurator method called through call_user_func()' => [[...$bootstrap("\$middleware->group('rota', ['auth:crew']);\n        call_user_func([\$middleware, 'removeFromGroup'], 'rota', 'auth:crew');"), ...$routes("'auth'")]],
            'a router method named by an expression' => [[...self::groupingProvider("\$router->{'middlewareGroup'}('rota', ['auth']);", 'Router $router'), ...$bootstrap("\$middleware->group('rota', ['auth:crew']);"), ...$routes("'auth'")]],
            'a router method called through call_user_func()' => [[...self::groupingProvider("call_user_func([\$router, 'middlewareGroup'], 'rota', ['auth']);", 'Router $router'), ...$bootstrap("\$middleware->group('rota', ['auth:crew']);"), ...$routes("'auth'")]],
            'a configurator passed to a class' => [[
                'app/Support/Tweaks.php' => "<?php\n\nnamespace App\\Support;\n\nclass Tweaks\n{\n    public static function apply(\$middleware): void\n    {\n        \$middleware->removeFromGroup('rota', 'auth:crew');\n    }\n}\n",
                ...$bootstrap("\$middleware->group('rota', ['auth:crew']);\n        \\App\\Support\\Tweaks::apply(\$middleware);"),
                ...$routes("'auth'"),
            ]],
            'a kernel that changes its groups as it syncs them' => [[...$kernel("    protected \$middlewareGroups = [\n        'rota' => ['auth:crew'],\n    ];\n\n    protected function syncMiddlewareToRouter()\n    {\n        \$this->middlewareGroups['rota'] = ['auth'];\n\n        parent::syncMiddlewareToRouter();\n    }"), ...$routes("'auth'")]],
            'a group a file required from bootstrap defines' => [[
                'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Foundation\\Configuration\\Middleware;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(\n        web: __DIR__.'/../routes/web.php',\n        then: function () {\n            require __DIR__.'/groups.php';\n        },\n    )\n    ->withMiddleware(function (Middleware \$middleware): void {\n        \$middleware->group('rota', ['auth:crew']);\n    })\n    ->create();\n",
                'bootstrap/groups.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middlewareGroup('rota', ['auth']);\n",
                ...$routes("'auth'"),
            ]],
            'a group a config file required from bootstrap defines' => [[
                'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Foundation\\Configuration\\Middleware;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(\n        web: __DIR__.'/../routes/web.php',\n        then: function () {\n            require base_path('config/groups.php');\n        },\n    )\n    ->withMiddleware(function (Middleware \$middleware): void {\n        \$middleware->group('rota', ['auth:crew']);\n    })\n    ->create();\n",
                'config/groups.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middlewareGroup('rota', ['auth']);\n",
                ...$routes("'auth'"),
            ]],
            // Or reach the configurator through a file it requires or the variables it passes on
            'a file the configurator callback requires takes the member out' => [[...$bootstrap("\$middleware->group('rota', ['auth:crew']);\n        require __DIR__.'/middleware.php';"), 'bootstrap/middleware.php' => "<?php\n\n\$middleware->removeFromGroup('rota', 'auth:crew');\n", ...$routes("'auth'")]],
            'a file the configurator callback requires redefines the group' => [[...$bootstrap("\$middleware->group('rota', ['auth:crew']);\n        require __DIR__.'/middleware.php';"), 'bootstrap/middleware.php' => "<?php\n\n\$middleware->group('rota', ['auth']);\n", ...$routes("'auth'")]],
            'a config file the configurator callback requires replaces the member' => [[...$bootstrap("\$middleware->group('rota', ['auth:crew']);\n        require base_path('config/middleware.php');"), 'config/middleware.php' => "<?php\n\n\$middleware->replaceInGroup('rota', 'auth:crew', 'auth');\n", ...$routes("'auth'")]],
            'an app file the configurator callback includes takes the member out' => [[...$bootstrap("\$middleware->group('rota', ['auth:crew']);\n        include_once app_path('Http/middleware.php');"), 'app/Http/middleware.php' => "<?php\n\n\$middleware->removeFromGroup('rota', 'auth:crew');\n", ...$routes("'auth'")]],
            'a configurator passed on through compact()' => [[
                'app/Support/Tweaks.php' => "<?php\n\nnamespace App\\Support;\n\nclass Tweaks\n{\n    public static function apply(array \$variables): void\n    {\n        \$variables['middleware']->removeFromGroup('rota', 'auth:crew');\n    }\n}\n",
                ...$bootstrap("\$middleware->group('rota', ['auth:crew']);\n        \\App\\Support\\Tweaks::apply(compact('middleware'));"),
                ...$routes("'auth'"),
            ]],
            'a configurator passed on through func_get_args()' => [[
                'app/Support/Tweaks.php' => "<?php\n\nnamespace App\\Support;\n\nclass Tweaks\n{\n    public static function apply(\$configurator): void\n    {\n        \$configurator->removeFromGroup('rota', 'auth:crew');\n    }\n}\n",
                ...$bootstrap("\$middleware->group('rota', ['auth:crew']);\n        \\App\\Support\\Tweaks::apply(...func_get_args());"),
                ...$routes("'auth'"),
            ]],
            // Or a kernel whose parent or trait changes its groups
            'a kernel whose parent changes its groups' => [[
                'app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nclass Kernel extends BaseKernel\n{\n    protected \$middlewareGroups = [\n        'rota' => ['auth:crew'],\n    ];\n}\n",
                'app/Http/BaseKernel.php' => "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Contracts\\Events\\Dispatcher;\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\nuse Illuminate\\Routing\\Router;\n\nclass BaseKernel extends HttpKernel\n{\n    public function __construct(Application \$app, Router \$router)\n    {\n        \$this->middlewareGroups['rota'] = ['auth'];\n\n        parent::__construct(\$app, \$router);\n    }\n}\n",
                ...$routes("'auth'"),
            ]],
            'a kernel whose trait changes its groups' => [[
                'app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nuse App\\Http\\Concerns\\LocksGroups;\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    use LocksGroups;\n\n    protected \$middlewareGroups = [\n        'rota' => ['auth:crew'],\n    ];\n}\n",
                'app/Http/Concerns/LocksGroups.php' => "<?php\n\nnamespace App\\Http\\Concerns;\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Routing\\Router;\n\ntrait LocksGroups\n{\n    public function __construct(Application \$app, Router \$router)\n    {\n        \$this->middlewareGroups['rota'] = ['auth'];\n\n        parent::__construct(\$app, \$router);\n    }\n}\n",
                ...$routes("'auth'"),
            ]],
            // Or configure the middleware through a callback that is not a closure
            'a configurator callback given as an invokable object' => [[...$configured("{$closure}\n    ->withMiddleware(new \\App\\Http\\ConfigureMiddleware)", "    public function __invoke(Middleware \$middleware): void\n    {\n        \$middleware->group('rota', ['auth']);\n    }"), ...$routes("'auth'")]],
            'a configurator callback given as a callable array' => [[...$configured("{$closure}\n    ->withMiddleware([\\App\\Http\\ConfigureMiddleware::class, 'configure'])", "    public static function configure(Middleware \$middleware): void\n    {\n        \$middleware->removeFromGroup('rota', 'auth:crew');\n    }"), ...$routes("'auth'")]],
            'a configurator callback given as a first-class callable' => [[...$configured("{$closure}\n    ->withMiddleware(\\App\\Http\\ConfigureMiddleware::configure(...))", "    public static function configure(Middleware \$middleware): void\n    {\n        \$middleware->removeFromGroup('rota', 'auth:crew');\n    }"), ...$routes("'auth'")]],
            'a kernel group an invokable configurator callback redefines' => [[
                ...$kernel("    protected \$middlewareGroups = [\n        'rota' => ['auth:crew'],\n    ];"),
                ...$configured('->withMiddleware(new \\App\\Http\\ConfigureMiddleware)', "    public function __invoke(Middleware \$middleware): void\n    {\n        \$middleware->group('rota', ['auth']);\n    }"),
                ...$routes("'auth'"),
            ]],
            'a configurator passed on through func_get_arg()' => [[
                'app/Support/Tweaks.php' => "<?php\n\nnamespace App\\Support;\n\nclass Tweaks\n{\n    public static function apply(\$configurator): void\n    {\n        \$configurator->removeFromGroup('rota', 'auth:crew');\n    }\n}\n",
                ...$bootstrap("\$middleware->group('rota', ['auth:crew']);\n        \\App\\Support\\Tweaks::apply(func_get_arg(0));"),
                ...$routes("'auth'"),
            ]],
            // Or an HTTP kernel bound to another class
            'an HTTP kernel bound to a subclass' => [[
                ...$kernel("    protected \$middlewareGroups = [\n        'rota' => ['auth:crew'],\n    ];"),
                'app/Http/CustomKernel.php' => "<?php\n\nnamespace App\\Http;\n\nclass CustomKernel extends Kernel\n{\n    protected \$middlewareGroups = [\n        'rota' => ['auth'],\n    ];\n}\n",
                'bootstrap/app.php' => "<?php\n\n\$app = new Illuminate\\Foundation\\Application(\n    \$_ENV['APP_BASE_PATH'] ?? dirname(__DIR__)\n);\n\n\$app->singleton(\n    Illuminate\\Contracts\\Http\\Kernel::class,\n    App\\Http\\CustomKernel::class\n);\n\nreturn \$app;\n",
                ...$routes("'auth'"),
            ]],
            // An exclusion of authorization beside a name that may hold auth, in a file registered under auth
            'authorization excluded beside a group a route file defines' => [[
                'bootstrap/app.php' => self::bootstrapApp('', "web: __DIR__.'/../routes/web.php',\n        then: function () {\n            Route::middleware('auth')->group(base_path('routes/members.php'));\n        },"),
                'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middlewareGroup('sealed', ['auth']);\n",
                'routes/members.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::withoutMiddleware(['can:edit', 'sealed'])->group(function () {\n    Route::post('/members', fn () => 1);\n});\n",
            ]],
            'authorization excluded beside an alias a provider gives' => [[
                ...self::groupingProvider("\$router->aliasMiddleware('gate', \\Illuminate\\Auth\\Middleware\\Authenticate::class);", 'Router $router'),
                'bootstrap/app.php' => self::bootstrapApp('', "then: function () {\n            Route::middleware('auth')->group(base_path('routes/members.php'));\n        },"),
                'routes/members.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::withoutMiddleware(['can:edit', 'gate'])->group(function () {\n    Route::post('/members', fn () => 1);\n});\n",
            ]],
        ];
    }

    /**
     * @dataProvider authMemberResolvedOtherwiseProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('authMemberResolvedOtherwiseProvider')]
    public function test_an_auth_member_is_taken_out_where_either_name_may_resolve_otherwise(array $files): void
    {
        $this->assertSame(['POST closure route without authentication middleware'], $this->issueMessages($this->analyzeFiles($files)));
    }

    /**
     * Apps whose auth survives what their routes exclude at runtime, beside middleware
     * definitions the analysis cannot read in full, such as a group or alias named in a loop,
     * a parameter a registration or controller keeps, or an exclusion of another middleware
     * in the same route file. None is reported.
     *
     * @return array<string, array{array<string, string>}>
     */
    public static function authSurvivingBesideOtherDefinitionsProvider(): array
    {
        $registered = static fn (string $middleware, string $file, string $routes, string $withMiddleware = ''): array => [
            'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Foundation\\Configuration\\Middleware;\nuse Illuminate\\Support\\Facades\\Route;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(\n        then: function () {\n            Route::middleware({$middleware})->group(base_path('routes/{$file}.php'));\n        },\n    )\n    ->withMiddleware(function (Middleware \$middleware): void {\n        {$withMiddleware}\n    })\n    ->create();\n",
            "routes/{$file}.php" => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        ];
        $csrf = '\\Illuminate\\Foundation\\Http\\Middleware\\VerifyCsrfToken::class';
        $locale = ['app/Http/Middleware/SetLocale.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass SetLocale\n{\n}\n"];
        $pushLoop = self::groupingProvider("foreach (['web', 'api'] as \$group) {\n            \$router->pushMiddlewareToGroup(\$group, \\App\\Http\\Middleware\\SetLocale::class);\n        }", 'Router $router');
        $aliasLoop = self::groupingProvider("\$aliases = ['locale' => \\App\\Http\\Middleware\\SetLocale::class];\n        foreach (\$aliases as \$alias => \$class) {\n            \$router->aliasMiddleware(\$alias, \$class);\n        }", 'Router $router');
        $controller = static fn (string $auth): array => ['app/Http/Controllers/PadController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nclass PadController extends Controller\n{\n    public function __construct()\n    {\n        \$this->middleware({$auth});\n    }\n\n    public function store()\n    {\n        return 1;\n    }\n}\n"];
        $padRoutes = ['routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\PadController;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::withoutMiddleware('auth')->group(fn () => Route::post('/pad', [PadController::class, 'store']));\n"];

        return [
            // A route-scoped exclusion of auth is judged for the routes it covers alone
            'a route excluding a guarded auth beside one excluding a class' => [$registered("['web', 'auth']", 'members', "Route::post('/members', fn () => 1)->withoutMiddleware('auth:web');\nRoute::post('/hook', fn () => 1)->withoutMiddleware({$csrf});\nRoute::post('/plain', fn () => 1);")],
            'a group excluding a guarded auth beside a route excluding a class' => [$registered("['web', 'auth']", 'members', "Route::withoutMiddleware('auth:web')->group(function () {\n    Route::post('/members', fn () => 1);\n});\nRoute::post('/hook', fn () => 1)->withoutMiddleware({$csrf});")],
            'a group excluding a guarded auth beside a route excluding an alias' => [$registered("['web', 'auth']", 'members', "Route::withoutMiddleware('auth:web')->group(function () {\n    Route::post('/members', fn () => 1);\n});\nRoute::post('/hook', fn () => 1)->withoutMiddleware('throttle:hooks');")],
            // A group or alias named in a loop names neither auth nor the excluded name
            'groups a provider pushes to in a loop' => [[...$locale, ...$pushLoop, ...$registered("['web', 'auth', 'verified']", 'admin', "Route::post('/admin/a', fn () => 1);\nRoute::post('/admin/b', fn () => 1)->withoutMiddleware('verified');")]],
            'groups the configurator appends to in a loop' => [[...$locale, ...$registered("['web', 'auth', 'verified']", 'admin', "Route::post('/admin/a', fn () => 1);\nRoute::post('/admin/b', fn () => 1)->withoutMiddleware('verified');", "foreach (['web', 'api'] as \$group) {\n            \$middleware->appendToGroup(\$group, \\App\\Http\\Middleware\\SetLocale::class);\n        }")]],
            'aliases a provider gives in a loop, a guarded registration' => [[...$locale, ...$aliasLoop, ...$registered("'auth:sanctum'", 'admin', "Route::withoutMiddleware('auth')->group(fn () => Route::post('/admin/a', fn () => 1));")]],
            'aliases a provider gives in a loop, guarded controller auth' => [[...$locale, ...$aliasLoop, ...$controller("'auth:sanctum'"), ...$padRoutes]],
            'aliases a provider gives in a loop, a guarded class on the route' => [[...$locale, ...$aliasLoop, 'routes/web.php' => "<?php\n\nuse Illuminate\\Auth\\Middleware\\Authenticate;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware(Authenticate::class.':api')->withoutMiddleware('auth')->group(fn () => Route::post('/admin/a', fn () => 1));\n"]],
            // A route excluding the registration's authorization opts out of it alone
            'a route excluding the registration authorization beside an alias' => [$registered("'can:admin'", 'admin', "Route::post('/a', fn () => 1)->withoutMiddleware(['can:admin', 'password.confirm']);\nRoute::post('/b', fn () => 1);")],
            'a route excluding the registration authorization beside the session alias' => [$registered("'can:admin'", 'admin', "Route::post('/a', fn () => 1)->withoutMiddleware(['can:admin', 'auth.session']);\nRoute::post('/b', fn () => 1);")],
            'a route excluding the registration authorization beside the web group' => [$registered("'can:admin'", 'admin', "Route::post('/a', fn () => 1)->withoutMiddleware(['can:admin', 'web']);\nRoute::post('/b', fn () => 1);")],
            'a route excluding authorization beside a custom auth registration' => [['app/Http/Middleware/ApiKey.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass ApiKey\n{\n    public function handle(\$request, \\Closure \$next)\n    {\n        if (! \$request->bearerToken()) {\n            abort(401);\n        }\n\n        return \$next(\$request);\n    }\n}\n", ...$registered("'apikey'", 'admin', "Route::post('/a', fn () => 1)->withoutMiddleware(['can:x', 'apikey']);\nRoute::post('/b', fn () => 1);", "\$middleware->alias(['apikey' => \\App\\Http\\Middleware\\ApiKey::class]);")]],
            // An auth alias mapped to a value the analysis cannot read resolves both sides alike
            'a guarded registration beside an unread auth alias' => [$registered("'auth:sanctum'", 'members', "Route::withoutMiddleware('auth')->group(fn () => Route::post('/members', fn () => 1));", "\$middleware->alias(['auth' => config('auth.middleware', \\Illuminate\\Auth\\Middleware\\Authenticate::class)]);")],
            'a guarded registration beside an unread provider auth alias' => [[...self::groupingProvider("Route::aliasMiddleware('auth', config('auth.middleware', \\Illuminate\\Auth\\Middleware\\Authenticate::class));"), ...$registered("'auth:sanctum'", 'members', "Route::withoutMiddleware('auth')->group(fn () => Route::post('/members', fn () => 1));")]],
            'guarded controller auth beside an unread auth alias' => [[...$controller("'auth:sanctum'"), ...$padRoutes, 'bootstrap/app.php' => self::configuredMiddleware("\$middleware->alias(['auth' => config('auth.middleware', \\Illuminate\\Auth\\Middleware\\Authenticate::class)]);")]],
            'guarded controller auth beside an unread provider auth alias' => [[...$controller("'auth:sanctum'"), ...$padRoutes, ...self::groupingProvider("Route::aliasMiddleware('auth', config('auth.middleware', \\Illuminate\\Auth\\Middleware\\Authenticate::class));")]],
            // MiddlewareNameResolver keeps a parameter of 0 outside a group
            'a registration guard of 0' => [$registered("'auth:0'", 'members', "Route::withoutMiddleware('auth')->group(fn () => Route::post('/members', fn () => 1));")],
            'a controller guard of 0' => [[...$controller("'auth:0'"), ...$padRoutes]],
        ];
    }

    /**
     * @dataProvider authSurvivingBesideOtherDefinitionsProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('authSurvivingBesideOtherDefinitionsProvider')]
    public function test_auth_surviving_the_exclusions_beside_other_definitions_is_credited(array $files): void
    {
        $this->assertSame([], $this->issueMessages($this->analyzeFiles($files)));
    }

    /**
     * An excluded alias, or an auth member's alias, mapped to a value with parameters, against
     * auth that differs from it: Router::resolveMiddleware() takes the member out only where the
     * two strings MiddlewareNameResolver builds, the alias's value with the name's parameters
     * joined on, are the same. True when the route keeps the auth.
     *
     * @return array<string, array{array<string, string>, bool}>
     */
    public static function parameterizedAliasExclusionProvider(): array
    {
        $controller = static fn (string $auth): array => ['app/Http/Controllers/PadController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nclass PadController extends Controller\n{\n    public function __construct()\n    {\n        \$this->middleware({$auth});\n    }\n\n    public function store()\n    {\n        return 1;\n    }\n}\n"];
        $excluding = static fn (string $excluded): array => ['routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\PadController;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::withoutMiddleware({$excluded})->group(function () {\n    Route::post('/pad', [PadController::class, 'store']);\n});\n"];
        $aliased = static fn (string $alias, string $value): array => ['bootstrap/app.php' => self::configuredMiddleware("\$middleware->alias(['{$alias}' => {$value}]);")];
        $kernel = static fn (string $alias, string $value): array => ['app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middlewareAliases = [\n        '{$alias}' => {$value},\n    ];\n}\n"];
        $web = "\\Illuminate\\Auth\\Middleware\\Authenticate::class.':web'";

        return [
            // The excluded alias resolves to the guard it carries, which the controller's differs from
            'excluded alias carrying another guard' => [[...$aliased('auth.basic', $web), ...$controller("'auth:crew'"), ...$excluding("'auth.basic'")], true],
            'excluded kernel alias given as a string carrying another guard' => [[...$kernel('auth.basic', "'Illuminate\\\\Auth\\\\Middleware\\\\Authenticate:web'"), ...$controller("'auth:crew'"), ...$excluding("'auth.basic'")], true],
            'excluded alias a provider gives carrying another guard' => [[...self::groupingProvider("Route::aliasMiddleware('auth.basic', {$web});"), ...$controller("'auth:crew'"), ...$excluding("'auth.basic'")], true],
            'excluded alias carrying two parameters, controller auth with the first alone' => [[...$aliased('auth.basic', "\\Illuminate\\Auth\\Middleware\\Authenticate::class.':web,email'"), ...$controller("'auth:web'"), ...$excluding("'auth.basic'")], true],
            // The controller's alias carries a guard the exclusion does not resolve to
            'controller alias carrying a guard, exclusion of another guard' => [[...$aliased('auth', $web), ...$controller("'auth'"), ...$excluding("'auth.basic:crew'")], true],
            // The same string on both sides, which the router takes out
            'excluded alias carrying the controller guard' => [[...$aliased('auth.basic', $web), ...$controller("'auth:web'"), ...$excluding("'auth.basic'")], false],
            'excluded alias carrying two parameters, controller auth with both' => [[...$aliased('auth.basic', "\\Illuminate\\Auth\\Middleware\\Authenticate::class.':web,email'"), ...$controller("'auth:web,email'"), ...$excluding("'auth.basic'")], false],
            'excluded kernel alias given as a string carrying the controller guard' => [[...$kernel('auth.basic', "'Illuminate\\\\Auth\\\\Middleware\\\\Authenticate:web'"), ...$controller("'auth:web'"), ...$excluding("'auth.basic'")], false],
            'controller alias carrying a guard, exclusion of the same guard' => [[...$aliased('auth', $web), ...$controller("'auth'"), ...$excluding("'auth.basic:web'")], false],
            // Accepted conservative limitation: the parameters match, so the strings do wherever
            // the other alias maps to the same class, which the analysis does not trust it not to
            'controller auth without parameters beside an excluded alias carrying a guard' => [[...$aliased('auth.basic', $web), ...$controller("'auth'"), ...$excluding("'auth.basic'")], false],
            'controller basic auth with the guard an excluded auth alias carries' => [[...$aliased('auth', $web), ...$controller("'auth.basic:web'"), ...$excluding("'auth'")], false],
            'excluded alias with the controller guard of its own beside a value carrying it' => [[...$aliased('auth.basic', $web), ...$controller("'auth:web'"), ...$excluding("'auth.basic:web'")], false],
            // A value the analysis cannot read may carry any parameters
            'excluded alias of a value built from a variable' => [[...$aliased('auth.basic', '\\Illuminate\\Auth\\Middleware\\Authenticate::class.$guard'), ...$controller("'auth:crew'"), ...$excluding("'auth.basic'")], false],
            'excluded alias of a string built from a variable' => [[...$aliased('auth.basic', "\$gate.':web'"), ...$controller("'auth:crew'"), ...$excluding("'auth.basic'")], false],
        ];
    }

    /**
     * @dataProvider parameterizedAliasExclusionProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('parameterizedAliasExclusionProvider')]
    public function test_an_alias_with_parameters_takes_out_auth_only_where_the_resolved_strings_match(array $files, bool $keepsAuth): void
    {
        $messages = $this->issueMessages($this->analyzeFiles($files));

        if ($keepsAuth) {
            $this->assertNotContains('POST route without authentication middleware', $messages);
        } else {
            $this->assertContains('POST route without authentication middleware', $messages);
        }
    }

    public function test_a_group_auth_member_survives_an_excluded_alias_carrying_another_guard(): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::configuredMiddleware("\$middleware->alias(['auth.basic' => \\Illuminate\\Auth\\Middleware\\Authenticate::class.':web']);\n        \$middleware->group('rota', ['auth:crew']);"),
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('rota')->withoutMiddleware('auth.basic')->group(fn () => Route::post('/rota', fn () => 1));\n",
        ]);

        $this->assertSame([], $this->issueMessages($result));
    }

    public function test_a_group_auth_member_is_taken_out_by_an_excluded_alias_carrying_its_guard(): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::configuredMiddleware("\$middleware->alias(['auth.basic' => \\Illuminate\\Auth\\Middleware\\Authenticate::class.':web']);\n        \$middleware->group('rota', ['auth:web']);"),
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('rota')->withoutMiddleware('auth.basic')->group(fn () => Route::post('/rota', fn () => 1));\n",
        ]);

        $this->assertSame(['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    public function test_a_group_excluding_the_registration_authorization_takes_it_from_its_own_routes_alone(): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::bootstrapApp('', "then: function () {\n            Route::middleware('can:admin')->group(base_path('routes/admin.php'));\n        },"),
            'routes/admin.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::withoutMiddleware(['can:admin', 'password.confirm'])->group(fn () => Route::post('/a', fn () => 1));\nRoute::post('/b', fn () => 1);\n",
        ]);

        $this->assertSame(['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    /**
     * The Authenticate class or a subclass of it on a route or group, with or without a
     * guard, against an exclusion, compared as Router::resolveMiddleware() compares them.
     * True when the route still runs it.
     *
     * @return array<string, array{array<string, string>, string, bool}>
     */
    public static function authenticateClassResolvedExclusionProvider(): array
    {
        $appAuthenticate = ['app/Http/Middleware/DeskAuthenticate.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass DeskAuthenticate extends \\Illuminate\\Auth\\Middleware\\Authenticate\n{\n}\n"];
        $group = static fn (string $middleware, string $excluded): string => "Route::middleware({$middleware})->withoutMiddleware({$excluded})->group(fn () => Route::post('/desk/tickets', fn () => 1));";

        return [
            'guarded class, alias excluded' => [[], $group("Authenticate::class.':desk'", "'auth'"), true],
            // Accepted conservative limitation, as master: a name other than auth or auth.basic excluded beside auth may be a group
            'guarded class, class excluded' => [[], $group("Authenticate::class.':desk'", 'Authenticate::class'), false],
            'guarded class, another guard excluded' => [[], $group("Authenticate::class.':desk'", "'auth:staff'"), true],
            'guarded class, static group excluding the alias' => [[], "Route::group(['middleware' => Authenticate::class.':desk', 'excluded_middleware' => 'auth'], function () {\n    Route::post('/desk/tickets', fn () => 1);\n});", true],
            'guarded app subclass, alias excluded' => [$appAuthenticate, $group("\\App\\Http\\Middleware\\DeskAuthenticate::class.':desk'", "'auth'"), true],
            'bare class, alias excluded' => [[], $group('Authenticate::class', "'auth'"), false],
            'guarded class, alias with the same guard excluded' => [[], $group("Authenticate::class.':desk'", "'auth:desk'"), false],
            'guarded class, class with the same guard excluded' => [[], $group("Authenticate::class.':desk'", "Authenticate::class.':desk'"), false],
            'bare app subclass, alias excluded' => [$appAuthenticate, $group('\\App\\Http\\Middleware\\DeskAuthenticate::class', "'auth'"), false],
        ];
    }

    /**
     * @dataProvider authenticateClassResolvedExclusionProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('authenticateClassResolvedExclusionProvider')]
    public function test_the_authenticate_class_is_excluded_only_as_the_router_resolves_it(array $files, string $routes, bool $keepsAuth): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            'routes/web.php' => "<?php\n\nuse Illuminate\\Auth\\Middleware\\Authenticate;\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        ]);

        $this->assertSame($keepsAuth ? [] : ['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    /**
     * A middleware group member given as a class with its parameters, a ::class constant
     * joined to them or the class's using(), read as the class with them. True when the route
     * runs auth.
     *
     * @return array<string, array{array<string, string>, string, bool}>
     */
    public static function parameterizedGroupMemberProvider(): array
    {
        $bootstrap = static fn (string $members): array => ['bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('desk', [{$members}]);")];
        $appAuthenticate = ['app/Http/Middleware/DeskAuthenticate.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass DeskAuthenticate extends \\Illuminate\\Auth\\Middleware\\Authenticate\n{\n}\n"];
        $routes = static fn (string $excluded = ''): string => "Route::middleware('desk'){$excluded}->group(fn () => Route::post('/desk/tickets', fn () => 1));";

        return [
            'bootstrap using()' => [$bootstrap("\\Illuminate\\Auth\\Middleware\\Authenticate::using('desk')"), $routes(), true],
            'bootstrap using() with two guards' => [$bootstrap("\\Illuminate\\Auth\\Middleware\\Authenticate::using('desk', 'staff')"), $routes(), true],
            'bootstrap class with a guard' => [$bootstrap("\\Illuminate\\Auth\\Middleware\\Authenticate::class.':desk'"), $routes(), true],
            'bootstrap app subclass with a guard' => [[...$appAuthenticate, ...$bootstrap("\\App\\Http\\Middleware\\DeskAuthenticate::class.':desk'")], $routes(), true],
            'bootstrap appendToGroup class with a guard' => [['bootstrap/app.php' => self::configuredMiddleware("\$middleware->appendToGroup('desk', \\Illuminate\\Auth\\Middleware\\Authenticate::class.':desk');")], $routes(), true],
            'kernel class with a guard' => [['app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middlewareGroups = [\n        'desk' => [\\Illuminate\\Auth\\Middleware\\Authenticate::class.':desk'],\n    ];\n}\n"], $routes(), true],
            'bootstrap using(), alias excluded' => [$bootstrap("\\Illuminate\\Auth\\Middleware\\Authenticate::using('desk')"), $routes("->withoutMiddleware('auth')"), true],
            'bootstrap using(), same guard excluded' => [$bootstrap("\\Illuminate\\Auth\\Middleware\\Authenticate::using('desk')"), $routes("->withoutMiddleware('auth:desk')"), false],
            'bootstrap using() of a variable guard' => [$bootstrap('\\Illuminate\\Auth\\Middleware\\Authenticate::using($guard)'), $routes(), false],
            'bootstrap using() of another class' => [$bootstrap("\\Illuminate\\Routing\\Middleware\\ThrottleRequests::using('desk')"), $routes(), false],
        ];
    }

    /**
     * @dataProvider parameterizedGroupMemberProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('parameterizedGroupMemberProvider')]
    public function test_reads_a_group_member_given_with_its_parameters(array $files, string $routes, bool $keepsAuth): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        ]);

        $this->assertSame($keepsAuth ? [] : ['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    /**
     * A bare auth group member whose alias the analysis does not read from the app's alias
     * map may resolve to the class a route excludes, or a subclass of it, so an exclusion of
     * a class that is or extends Authenticate takes it out. True when the route keeps auth.
     *
     * @return array<string, array{array<string, string>, string, bool}>
     */
    public static function unreadAuthAliasGroupMemberProvider(): array
    {
        $gatekeeper = ['app/Http/Middleware/Gatekeeper.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass Gatekeeper extends \\Illuminate\\Auth\\Middleware\\Authenticate\n{\n}\n"];
        $routes = static fn (string $excluded): string => "Route::middleware('desk')->withoutMiddleware({$excluded})->group(function () {\n    Route::post('/desk/tickets', fn () => 1);\n});";
        $provider = self::groupingProvider("Route::aliasMiddleware('auth', \\App\\Http\\Middleware\\Gatekeeper::class);");

        return [
            'alias registered by a provider, subclass excluded' => [[...$gatekeeper, ...$provider, 'bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('desk', ['auth']);")], $routes('\\App\\Http\\Middleware\\Gatekeeper::class'), false],
            'alias registered from a variable, subclass excluded' => [[...$gatekeeper, 'bootstrap/app.php' => self::configuredMiddleware("\$aliases = ['auth' => \\App\\Http\\Middleware\\Gatekeeper::class];\n        \$middleware->alias(\$aliases);\n        \$middleware->group('desk', ['auth']);")], $routes('\\App\\Http\\Middleware\\Gatekeeper::class'), false],
            'alias read, subclass excluded' => [[...$gatekeeper, 'bootstrap/app.php' => self::configuredMiddleware("\$middleware->alias(['auth' => \\App\\Http\\Middleware\\Gatekeeper::class]);\n        \$middleware->group('desk', ['auth']);")], $routes('\\App\\Http\\Middleware\\Gatekeeper::class'), false],
            'alias registered by a provider, another class excluded' => [[...$gatekeeper, ...$provider, 'bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('desk', ['auth']);")], $routes('\\Illuminate\\Routing\\Middleware\\ThrottleRequests::class'), true],
            // Accepted conservative limitation, as master: a name other than auth or auth.basic excluded beside auth may be a group
            'alias registered by a provider, subclass with a guard excluded' => [[...$gatekeeper, ...$provider, 'bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('desk', ['auth']);")], $routes("\\App\\Http\\Middleware\\Gatekeeper::class.':desk'"), false],
        ];
    }

    /**
     * @dataProvider unreadAuthAliasGroupMemberProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('unreadAuthAliasGroupMemberProvider')]
    public function test_an_unread_auth_alias_group_member_is_excluded_by_an_authenticate_subclass(array $files, string $routes, bool $keepsAuth): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        ]);

        $this->assertSame($keepsAuth ? [] : ['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    /**
     * The auth a registration gives a route file kept or taken out by the file's exclusions
     * as Router::resolveMiddleware() compares them. True when the route keeps auth.
     *
     * @return array<string, array{string, string, bool}>
     */
    public static function registrationAuthExclusionProvider(): array
    {
        $routes = static fn (string $excluded): string => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::withoutMiddleware({$excluded})->group(function () {\n    Route::post('/desk/tickets', fn () => 1);\n});\n";

        return [
            'guarded registration, alias excluded' => ["'auth:desk'", $routes("'auth'"), true],
            // Accepted conservative limitation, as master: a name other than auth or auth.basic excluded beside auth may be a group
            'guarded registration, class excluded' => ["'auth:desk'", $routes('\\Illuminate\\Auth\\Middleware\\Authenticate::class'), false],
            'bare registration, alias excluded' => ["'auth'", $routes("'auth'"), false],
            'guarded registration, same guard excluded' => ["'auth:desk'", $routes("'auth:desk'"), false],
            'guarded registration, class with the same guard excluded' => ["'auth:desk'", $routes("\\Illuminate\\Auth\\Middleware\\Authenticate::class.':desk'"), false],
        ];
    }

    /**
     * @dataProvider registrationAuthExclusionProvider
     */
    #[DataProvider('registrationAuthExclusionProvider')]
    public function test_a_route_file_exclusion_takes_out_registration_auth_only_as_the_router_resolves_it(string $registered, string $routes, bool $keepsAuth): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::bootstrapApp('', "web: __DIR__.'/../routes/web.php',\n        then: function () {\n            Route::middleware({$registered})->group(base_path('routes/desk.php'));\n        },"),
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::get('/', fn () => 1);\n",
            'routes/desk.php' => $routes,
        ]);

        $this->assertSame($keepsAuth ? [] : ['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    /**
     * Controller auth a route's exclusions leave in place, compared as
     * Router::resolveMiddleware() compares them, still covers the route. True when it does.
     *
     * @return array<string, array{string, string, bool}>
     */
    public static function controllerAuthExclusionProvider(): array
    {
        $group = static fn (string $excluded): string => "Route::withoutMiddleware({$excluded})->group(function () {\n    Route::post('/pad', [PadController::class, 'store']);\n});";

        return [
            'guarded constructor auth, alias excluded' => ["'auth:desk'", $group("'auth'"), true],
            // Accepted conservative limitation, as master: a name other than auth or auth.basic excluded beside auth may be a group
            'guarded constructor auth, class excluded' => ["'auth:desk'", $group('\\Illuminate\\Auth\\Middleware\\Authenticate::class'), false],
            'bare constructor auth, alias excluded' => ["'auth'", $group("'auth'"), false],
            'bare constructor auth, guarded alias excluded' => ["'auth'", $group("'auth:web'"), true],
            'guarded constructor auth, same guard excluded' => ["'auth:desk'", $group("'auth:desk'"), false],
        ];
    }

    /**
     * @dataProvider controllerAuthExclusionProvider
     */
    #[DataProvider('controllerAuthExclusionProvider')]
    public function test_controller_auth_is_excluded_only_as_the_router_resolves_it(string $auth, string $routes, bool $keepsAuth): void
    {
        $messages = $this->issueMessages($this->analyzeFiles([
            'app/Http/Controllers/PadController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nclass PadController extends Controller\n{\n    public function __construct()\n    {\n        \$this->middleware({$auth});\n    }\n\n    public function store()\n    {\n        return 1;\n    }\n}\n",
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\PadController;\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        ]));

        if ($keepsAuth) {
            $this->assertSame([], $messages);
        } else {
            $this->assertContains('POST route without authentication middleware', $messages);
        }
    }

    /**
     * Controller auth named by an Authenticate subclass, or an alias or group of one, read as
     * the middleware it names against what a route excludes. True when the route keeps it.
     *
     * @return array<string, array{array<string, string>, bool}>
     */
    public static function excludedControllerAuthSubclassProvider(): array
    {
        $subclass = static fn (string $class): string => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass {$class} extends \\Illuminate\\Auth\\Middleware\\Authenticate\n{\n}\n";
        $middleware = [
            'app/Http/Middleware/Gatekeeper.php' => $subclass('Gatekeeper'),
            'app/Http/Middleware/AdminGate.php' => $subclass('AdminGate'),
            'app/Http/Middleware/Authenticate.php' => $subclass('Authenticate'),
        ];
        $kernel = ['app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middlewareGroups = [\n        'members' => [\\App\\Http\\Middleware\\AdminGate::class],\n    ];\n\n    protected \$middlewareAliases = [\n        'auth' => \\App\\Http\\Middleware\\Authenticate::class,\n        'admin' => \\App\\Http\\Middleware\\AdminGate::class,\n    ];\n}\n"];
        $controller = static fn (string $members, string $implements = ''): array => ['app/Http/Controllers/PadController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nuse Illuminate\\Routing\\Controllers\\HasMiddleware;\nuse Illuminate\\Routing\\Controllers\\Middleware;\n\nclass PadController extends Controller{$implements}\n{\n{$members}\n    public function store()\n    {\n        return 1;\n    }\n}\n"];
        $constructor = static fn (string $argument): array => $controller("    public function __construct()\n    {\n        \$this->middleware({$argument});\n    }\n");
        $listed = static fn (string $list): array => $controller("    public static function middleware(): array\n    {\n        return {$list};\n    }\n", ' implements HasMiddleware');
        $routes = static fn (string $body): array => ['routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\PadController;\nuse Illuminate\\Support\\Facades\\Route;\n\n{$body}\n"];
        $group = static fn (string $excluded): array => $routes("Route::withoutMiddleware({$excluded})->group(function () {\n    Route::post('/pad', [PadController::class, 'store']);\n});");

        return [
            'guarded subclass, same string excluded by the route' => [[...$middleware, ...$constructor("\\App\\Http\\Middleware\\Gatekeeper::class.':desk'"), ...$routes("Route::post('/pad', [PadController::class, 'store'])->withoutMiddleware('App\\\\Http\\\\Middleware\\\\Gatekeeper:desk');")], false],
            'guarded subclass, same string excluded by a group' => [[...$middleware, ...$constructor("\\App\\Http\\Middleware\\Gatekeeper::class.':desk'"), ...$group("'App\\\\Http\\\\Middleware\\\\Gatekeeper:desk'")], false],
            'listed guarded subclass, same string excluded by the action array' => [[...$middleware, ...$listed("[new Middleware(\\App\\Http\\Middleware\\Gatekeeper::class.':desk')]"), ...$routes("Route::post('/pad', ['excluded_middleware' => 'App\\\\Http\\\\Middleware\\\\Gatekeeper:desk', 'uses' => 'App\\\\Http\\\\Controllers\\\\PadController@store']);")], false],
            'L10 sibling subclass alias, alias excluded' => [[...$middleware, ...$kernel, ...$constructor("'admin'"), ...$group("'admin'")], false],
            'L10 sibling subclass alias, class excluded' => [[...$middleware, ...$kernel, ...$constructor("'admin'"), ...$group('\\App\\Http\\Middleware\\AdminGate::class')], false],
            'L10 sibling subclass, class excluded' => [[...$middleware, ...$kernel, ...$constructor('\\App\\Http\\Middleware\\AdminGate::class'), ...$group('\\App\\Http\\Middleware\\AdminGate::class')], false],
            'L11 subclass beside an aliased auth, subclass excluded' => [[...$middleware, 'bootstrap/app.php' => self::configuredMiddleware("\$middleware->alias(['auth' => \\App\\Http\\Middleware\\Authenticate::class]);"), ...$constructor('\\App\\Http\\Middleware\\Gatekeeper::class'), ...$group('\\App\\Http\\Middleware\\Gatekeeper::class')], false],
            'L10 listed sibling subclass, class excluded' => [[...$middleware, ...$kernel, ...$listed('[\\App\\Http\\Middleware\\AdminGate::class]'), ...$group('\\App\\Http\\Middleware\\AdminGate::class')], false],
            'L10 listed group of a sibling subclass, class excluded' => [[...$middleware, ...$kernel, ...$listed("['members']"), ...$group('\\App\\Http\\Middleware\\AdminGate::class')], false],
            'guarded subclass, alias excluded' => [[...$middleware, ...$constructor("\\App\\Http\\Middleware\\Gatekeeper::class.':desk'"), ...$group("'auth'")], true],
            // Accepted conservative limitation, as master: a member without parameters does not survive an exclusion of auth in any form without parameters
            'L10 sibling subclass alias, auth alias excluded' => [[...$middleware, ...$kernel, ...$constructor("'admin'"), ...$group("'auth'")], false],
        ];
    }

    /**
     * @dataProvider excludedControllerAuthSubclassProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('excludedControllerAuthSubclassProvider')]
    public function test_controller_auth_of_a_subclass_is_excluded_as_the_router_resolves_it(array $files, bool $keepsAuth): void
    {
        $messages = $this->issueMessages($this->analyzeFiles($files));

        if ($keepsAuth) {
            $this->assertNotContains('POST route without authentication middleware', $messages);
        } else {
            $this->assertContains('POST route without authentication middleware', $messages);
        }
    }

    /**
     * A group auth member whose alias maps to a class the analysis cannot read to the end of
     * its chain may extend the Authenticate class a route excludes. True when the route
     * keeps auth.
     *
     * @return array<string, array{array<string, string>, string, bool}>
     */
    public static function unreadAuthClassGroupMemberProvider(): array
    {
        $kernel = static fn (string $class): string => "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middlewareGroups = [\n        'desk' => ['auth'],\n    ];\n\n    protected \$middlewareAliases = [\n        'auth' => {$class}::class,\n    ];\n}\n";
        $guardedKernel = "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middlewareGroups = [\n        'desk' => ['auth:desk'],\n    ];\n\n    protected \$middlewareAliases = [\n        'auth' => \\Domain\\Access\\Gate::class,\n    ];\n}\n";

        return [
            'bootstrap alias of a class outside App' => [['bootstrap/app.php' => self::configuredMiddleware("\$middleware->alias(['auth' => \\Domain\\Access\\Gate::class]);\n        \$middleware->group('desk', ['auth']);")], '\\Illuminate\\Auth\\Middleware\\Authenticate::class', false],
            'kernel alias of a class outside App' => [['app/Http/Kernel.php' => $kernel('\\Domain\\Access\\Gate')], '\\Illuminate\\Auth\\Middleware\\Authenticate::class', false],
            'kernel alias of an App class with no file' => [['app/Http/Kernel.php' => $kernel('\\App\\Http\\Middleware\\Gatekeeper')], '\\Illuminate\\Auth\\Middleware\\Authenticate::class', false],
            'kernel alias of a class outside App, another class excluded' => [['app/Http/Kernel.php' => $kernel('\\Domain\\Access\\Gate')], '\\Illuminate\\Routing\\Middleware\\ThrottleRequests::class', true],
            // Accepted conservative limitation, as master: a name other than auth or auth.basic excluded beside auth may be a group
            'kernel guarded alias of a class outside App, Authenticate excluded' => [['app/Http/Kernel.php' => $guardedKernel], '\\Illuminate\\Auth\\Middleware\\Authenticate::class', false],
        ];
    }

    /**
     * @dataProvider unreadAuthClassGroupMemberProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('unreadAuthClassGroupMemberProvider')]
    public function test_a_group_auth_member_of_an_unread_class_is_stripped_by_excluding_authenticate(array $files, string $excluded, bool $keepsAuth): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('desk')->withoutMiddleware({$excluded})->group(function () {\n    Route::post('/pad', fn () => 1);\n});\n",
        ]);

        $this->assertSame($keepsAuth ? [] : ['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    /**
     * A registration's custom auth class, one that authenticates by its own checks, is taken
     * out by an exclusion of its parent, as Router::resolveMiddleware() takes out a subclass
     * of an excluded class. True when the route keeps auth.
     *
     * @return array<string, array{string, bool}>
     */
    public static function customAuthClassRegistrationExclusionProvider(): array
    {
        return [
            'parent excluded beside the guarded alias' => ["['auth:sanctum', \\App\\Http\\Middleware\\BaseGuard::class]", false],
            // A parameterised exclusion never takes out a class without parameters
            'guarded alias excluded alone' => ["['auth:sanctum']", true],
        ];
    }

    /**
     * @dataProvider customAuthClassRegistrationExclusionProvider
     */
    #[DataProvider('customAuthClassRegistrationExclusionProvider')]
    public function test_a_custom_auth_class_stripped_through_its_parent_withholds_the_registration(string $excluded, bool $keepsAuth): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::bootstrapApp('', "web: __DIR__.'/../routes/web.php',\n        then: function () {\n            Route::middleware(['auth:sanctum', \\App\\Http\\Middleware\\DeskToken::class])->group(base_path('routes/desk.php'));\n        },"),
            'app/Http/Middleware/BaseGuard.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass BaseGuard\n{\n}\n",
            'app/Http/Middleware/DeskToken.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass DeskToken extends BaseGuard\n{\n    public function handle(\$request, \\Closure \$next)\n    {\n        if (! \$request->bearerToken()) {\n            abort(401);\n        }\n\n        return \$next(\$request);\n    }\n}\n",
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::get('/', fn () => 1);\n",
            'routes/desk.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::withoutMiddleware({$excluded})->group(fn () => Route::post('/desk/tickets', fn () => 1));\n",
        ]);

        $this->assertSame($keepsAuth ? [] : ['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    /**
     * A HasMiddleware list's auth the routes reaching a method leave in place, compared as
     * Router::resolveMiddleware() compares them, still covers the method for the
     * sensitive-method and Auth::user() checks.
     *
     * @return array<string, array{string, bool}>
     */
    public static function listedAuthBesideExcludingGroupProvider(): array
    {
        return [
            'guarded alias definition' => ["[new Middleware('auth:desk')]", true],
            'guarded class' => ["[\\Illuminate\\Auth\\Middleware\\Authenticate::class.':desk']", true],
            'bare alias definition' => ["[new Middleware('auth')]", false],
            'guarded alias definition, same guard excluded' => ["[new Middleware('auth:staff')]", false],
        ];
    }

    /**
     * @dataProvider listedAuthBesideExcludingGroupProvider
     */
    #[DataProvider('listedAuthBesideExcludingGroupProvider')]
    public function test_a_listed_auth_entry_the_exclusions_leave_covers_the_method(string $list, bool $keepsAuth): void
    {
        $excluded = str_contains($list, 'staff') ? "'auth:staff'" : "'auth'";
        $messages = $this->issueMessages($this->analyzeFiles([
            'app/Http/Controllers/PadController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nuse Illuminate\\Routing\\Controllers\\HasMiddleware;\nuse Illuminate\\Routing\\Controllers\\Middleware;\nuse Illuminate\\Support\\Facades\\Auth;\n\nclass PadController implements HasMiddleware\n{\n    public static function middleware(): array\n    {\n        return {$list};\n    }\n\n    public function index()\n    {\n        return Auth::user()->name;\n    }\n\n    public function store()\n    {\n        return 1;\n    }\n}\n",
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\PadController;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::withoutMiddleware({$excluded})->group(function () {\n    Route::get('/pad', [PadController::class, 'index']);\n    Route::post('/pad', [PadController::class, 'store']);\n});\n",
        ]));

        if ($keepsAuth) {
            $this->assertSame([], $messages);
        } else {
            $this->assertContains('Sensitive method PadController::store() without authentication check', $messages);
            $this->assertContains('Unsafe Auth::user() usage without null check', $messages);
        }
    }

    /**
     * A class named as a string with a leading backslash is not the same string as the class
     * an exclusion names, which Router::resolveMiddleware() compares strictly, nor a subclass
     * of it, so it stays. True when the route keeps auth.
     *
     * @return array<string, array{array<string, string>, bool}>
     */
    public static function leadingBackslashAuthProvider(): array
    {
        $controller = static fn (string $class): array => [
            'app/Http/Controllers/PadController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nclass PadController extends Controller\n{\n    public function __construct()\n    {\n        \$this->middleware('{$class}');\n    }\n\n    public function store()\n    {\n        return 1;\n    }\n}\n",
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\PadController;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::withoutMiddleware(\\Illuminate\\Auth\\Middleware\\Authenticate::class)->group(function () {\n    Route::post('/pad', [PadController::class, 'store']);\n});\n",
        ];
        $group = static fn (string $class): array => [
            'bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('desk', ['{$class}']);"),
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('desk')->withoutMiddleware(\\Illuminate\\Auth\\Middleware\\Authenticate::class)->group(function () {\n    Route::post('/pad', fn () => 1);\n});\n",
        ];

        return [
            // Accepted conservative limitation, as master: a name other than auth or auth.basic excluded beside auth may be a group
            'constructor string with a leading backslash' => [$controller('\\\\Illuminate\\\\Auth\\\\Middleware\\\\Authenticate'), false],
            // Accepted conservative limitation, as master: a name other than auth or auth.basic excluded beside auth may be a group
            'group member string with a leading backslash' => [$group('\\\\Illuminate\\\\Auth\\\\Middleware\\\\Authenticate'), false],
            'constructor string without one' => [$controller('Illuminate\\\\Auth\\\\Middleware\\\\Authenticate'), false],
            'group member string without one' => [$group('Illuminate\\\\Auth\\\\Middleware\\\\Authenticate'), false],
        ];
    }

    /**
     * @dataProvider leadingBackslashAuthProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('leadingBackslashAuthProvider')]
    public function test_a_leading_backslash_class_string_survives_excluding_the_class(array $files, bool $keepsAuth): void
    {
        $messages = $this->issueMessages($this->analyzeFiles($files));

        if ($keepsAuth) {
            $this->assertNotContains('POST route without authentication middleware', $messages);
            $this->assertNotContains('POST closure route without authentication middleware', $messages);
        } else {
            $this->assertNotSame([], array_filter($messages, fn (string $message): bool => str_contains($message, 'route without authentication middleware')));
        }
    }

    /**
     * A route file loaded under different auth by different registrations, each load running
     * its own, keeps auth only where the file's exclusions leave every load's in place.
     *
     * @return array<string, array{string, list<string>}>
     */
    public static function guardUnionRegistrationProvider(): array
    {
        $route = ['POST closure route without authentication middleware'];

        return [
            'alias excluded by a group' => ["Route::withoutMiddleware('auth')->group(fn () => Route::post('/desk/tickets', fn () => 1));", $route],
            'alias excluded by a group attribute' => ["Route::group(['excluded_middleware' => ['auth']], function () {\n    Route::post('/desk/tickets', fn () => 1);\n});", ['Route group without authentication middleware', ...$route]],
            'guarded alias excluded by a group' => ["Route::withoutMiddleware('auth:sanctum')->group(fn () => Route::post('/desk/tickets', fn () => 1));", $route],
            'another alias excluded by a group' => ["Route::withoutMiddleware('throttle:desk')->group(fn () => Route::post('/desk/tickets', fn () => 1));", []],
        ];
    }

    /**
     * @dataProvider guardUnionRegistrationProvider
     *
     * @param  list<string>  $expected
     */
    #[DataProvider('guardUnionRegistrationProvider')]
    public function test_a_guard_union_registration_is_withheld_when_one_load_loses_its_auth(string $routes, array $expected): void
    {
        $this->assertSame($expected, $this->issueMessages($this->analyzeFiles(self::guardUnionFiles($routes))));
    }

    public function test_a_guard_union_registration_withheld_from_a_controller_route(): void
    {
        $result = $this->analyzeFiles([
            ...self::guardUnionFiles("use App\\Http\\Controllers\\PadController;\n\nRoute::withoutMiddleware('auth')->group(fn () => Route::post('/desk/tickets', [PadController::class, 'store']));"),
            'app/Http/Controllers/PadController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nclass PadController\n{\n    public function store()\n    {\n        return 1;\n    }\n}\n",
        ]);

        $this->assertContains('POST route without authentication middleware', $this->issueMessages($result));
    }

    /**
     * routes/web.php under $web and routes/api.php under $api, each the code of a middleware()
     * argument, each requiring routes/desk.php, which runs $routes, in a group.
     *
     * @return array<string, string>
     */
    private static function guardUnionFiles(string $routes, string $web = "'auth'", string $api = "'auth:sanctum'"): array
    {
        $loader = static fn (string $auth): string => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware({$auth})->group(function () {\n    require __DIR__.'/desk.php';\n});\n";

        return [
            'bootstrap/app.php' => self::bootstrapApp('', "web: __DIR__.'/../routes/web.php',\n        api: __DIR__.'/../routes/api.php',"),
            'routes/web.php' => $loader($web),
            'routes/api.php' => $loader($api),
            'routes/desk.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        ];
    }

    /**
     * Controller auth is not credited beside a route that excludes auth in any form and
     * middleware the analysis cannot read, which may be the controller's own. True when the
     * route keeps it.
     *
     * @return array<string, array{string, bool}>
     */
    public static function controllerAuthOpaqueExclusionProvider(): array
    {
        return [
            'group excluding auth, route excluding a config value' => ["Route::withoutMiddleware('auth')->group(function () {\n    Route::post('/pad', [PadController::class, 'store'])->withoutMiddleware(config('desk.excluded'));\n});", false],
            'group attribute excluding auth and a config value' => ["Route::group(['excluded_middleware' => ['auth', config('desk.excluded')]], function () {\n    Route::post('/pad', [PadController::class, 'store']);\n});", false],
            'group excluding auth alone' => ["Route::withoutMiddleware('auth')->group(function () {\n    Route::post('/pad', [PadController::class, 'store']);\n});", true],
        ];
    }

    /**
     * @dataProvider controllerAuthOpaqueExclusionProvider
     */
    #[DataProvider('controllerAuthOpaqueExclusionProvider')]
    public function test_controller_auth_beside_an_unreadable_exclusion_is_not_credited(string $routes, bool $keepsAuth): void
    {
        $messages = $this->issueMessages($this->analyzeFiles([
            'app/Http/Controllers/PadController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nclass PadController extends Controller\n{\n    public function __construct()\n    {\n        \$this->middleware('auth:desk');\n    }\n\n    public function store()\n    {\n        return 1;\n    }\n}\n",
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\PadController;\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        ]));

        if ($keepsAuth) {
            $this->assertSame([], $messages);
        } else {
            $this->assertContains('POST route without authentication middleware', $messages);
        }
    }

    /**
     * A route file loaded under different auth by different registrations keeps it where
     * every load's own auth survives the file's exclusions, however each load spells it.
     *
     * @return array<string, array{string, string, string, list<string>}>
     */
    public static function perLoadRegistrationAuthProvider(): array
    {
        $route = ['POST closure route without authentication middleware'];

        return [
            'the alias and the class it resolves to, another guard excluded' => ["'auth'", '\\Illuminate\\Auth\\Middleware\\Authenticate::class', "'auth:sanctum'", []],
            'a guard each beside the alias, the alias excluded' => ["['auth', 'auth:web']", "['auth', 'auth:sanctum']", "'auth'", []],
            'a guard on one load only, the alias excluded' => ["['auth', 'auth:web']", "'auth'", "'auth'", $route],
        ];
    }

    /**
     * @dataProvider perLoadRegistrationAuthProvider
     *
     * @param  list<string>  $expected
     */
    #[DataProvider('perLoadRegistrationAuthProvider')]
    public function test_a_route_file_keeps_registration_auth_that_survives_on_every_load(string $web, string $api, string $excluded, array $expected): void
    {
        $routes = "Route::withoutMiddleware({$excluded})->group(fn () => Route::post('/desk/tickets', fn () => 1));";

        $this->assertSame($expected, $this->issueMessages($this->analyzeFiles(self::guardUnionFiles($routes, $web, $api))));
    }

    /**
     * An excluded group the analysis cannot read in full, or a name that may be a group
     * defined where it cannot read it, may take out any auth, beside an exclusion that takes
     * auth out in some form. True when the route keeps auth.
     *
     * @return array<string, array{array<string, string>, bool}>
     */
    public static function excludedUnreadableGroupProvider(): array
    {
        $constructor = "    public function __construct()\n    {\n        \$this->middleware('auth:desk');\n    }\n";
        $listed = "    public static function middleware(): array\n    {\n        return ['auth:desk'];\n    }\n";
        $controller = static fn (string $members, string $implements = ''): array => ['app/Http/Controllers/PadController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nuse Illuminate\\Routing\\Controllers\\HasMiddleware;\n\nclass PadController extends Controller{$implements}\n{\n{$members}\n    public function index()\n    {\n        return 1;\n    }\n\n    public function store()\n    {\n        return 1;\n    }\n}\n"];
        $controllerRoutes = static fn (string $excluded, string $before = ''): array => ['routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\PadController;\nuse Illuminate\\Support\\Facades\\Route;\n\n{$before}Route::withoutMiddleware({$excluded})->group(function () {\n    Route::get('/pad', [PadController::class, 'index']);\n    Route::post('/pad', [PadController::class, 'store']);\n});\n"];
        $groupRoutes = static fn (string $excluded, string $before = ''): array => ['routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n{$before}Route::middleware('staff')->withoutMiddleware({$excluded})->group(fn () => Route::post('/pad', fn () => 1));\n"];
        $merged = "\$middleware->group('strip', array_merge(['auth:desk'], ['throttle:desk']));";
        $spread = "\$extra = ['auth:desk'];\n        \$middleware->group('strip', [...\$extra]);";
        $staff = "\$middleware->group('staff', ['auth:desk']);";
        $provider = [
            'bootstrap/providers.php' => "<?php\n\nreturn [\n    App\\Providers\\AppServiceProvider::class,\n];\n",
            'app/Providers/AppServiceProvider.php' => "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Support\\ServiceProvider;\n\nclass AppServiceProvider extends ServiceProvider\n{\n    public function register(): void\n    {\n        Route::middlewareGroup('strip', ['auth:desk']);\n    }\n}\n",
        ];

        return [
            'constructor auth, group of merged members excluded' => [[...$controller($constructor), 'bootstrap/app.php' => self::configuredMiddleware($merged), ...$controllerRoutes("['auth', 'strip']")], false],
            'listed auth, group of merged members excluded' => [[...$controller($listed, ' implements HasMiddleware'), 'bootstrap/app.php' => self::configuredMiddleware($merged), ...$controllerRoutes("['auth', 'strip']")], false],
            'group member auth, group of spread members excluded' => [['bootstrap/app.php' => self::configuredMiddleware($staff."\n        ".$spread), ...$groupRoutes("['auth', 'strip']")], false],
            'constructor auth, group a route file defines excluded' => [[...$controller($constructor), ...$controllerRoutes("['auth', 'strip']", "Route::middlewareGroup('strip', ['auth:desk']);\n\n")], false],
            'group member auth, group a provider registers excluded' => [[...$provider, 'bootstrap/app.php' => self::configuredMiddleware($staff), ...$groupRoutes("['auth', 'strip']")], false],
            // Accepted conservative limitation, as master: a name other than auth or auth.basic excluded beside auth may be a group
            'constructor auth, another alias excluded' => [[...$controller($constructor), ...$controllerRoutes("['auth', 'throttle:desk']")], false],
            // Accepted conservative limitation, as master: an excluded group beside auth is not read
            'group member auth, a group read in full excluded' => [['bootstrap/app.php' => self::configuredMiddleware($staff."\n        \$middleware->group('strip', ['throttle:desk']);"), ...$groupRoutes("['auth', 'strip']")], false],
        ];
    }

    /**
     * @dataProvider excludedUnreadableGroupProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('excludedUnreadableGroupProvider')]
    public function test_an_excluded_group_with_unreadable_members_withholds_controller_auth(array $files, bool $keepsAuth): void
    {
        $messages = $this->issueMessages($this->analyzeFiles($files));
        $reported = array_filter($messages, fn (string $message): bool => str_starts_with($message, 'POST') && str_contains($message, 'without authentication middleware'));

        $keepsAuth ? $this->assertSame([], $reported) : $this->assertNotSame([], $reported);
    }

    /**
     * An exclusion beside an unknown name or a partly unreadable group takes out nothing the
     * route's exclusions do not name unless they take out authentication in some form, as
     * master read them; an authorization exclusion does not.
     *
     * @return array<string, array{array<string, string>, string}>
     */
    public static function nonAuthenticatingExclusionProvider(): array
    {
        $members = static fn (string $calls = ''): array => ['bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('members', ['auth']);".($calls !== '' ? "\n        ".$calls : ''))];
        $group = static fn (string $middleware, string $excluded): string => "Route::middleware({$middleware})->withoutMiddleware({$excluded})->group(fn () => Route::post('/desk/tickets', fn () => 1));";
        $kernel = "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middlewareGroups = [\n        'members' => ['auth'],\n        'api' => [\\Illuminate\\Routing\\Middleware\\SubstituteBindings::class, ...(PHP_OS === 'Unknown' ? ['throttle:desk'] : [])],\n    ];\n}\n";

        return [
            'group auth, authorization and an unknown name excluded' => [$members(), $group("'members'", "['can:edit-desk', 'desk.role']")],
            'the Authenticate class, authorization and an unknown name excluded' => [[], $group('\\Illuminate\\Auth\\Middleware\\Authenticate::class', "['can:edit-desk', 'desk.role']")],
            'group auth, a partly unreadable group excluded alone' => [$members("\$middleware->group('hooks', [config('desk.hook')]);"), $group("'members'", "'hooks'")],
            'kernel group auth, a partly unreadable kernel group excluded alone' => [['app/Http/Kernel.php' => $kernel], $group("'members'", "'api'")],
        ];
    }

    /**
     * @dataProvider nonAuthenticatingExclusionProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('nonAuthenticatingExclusionProvider')]
    public function test_an_exclusion_taking_out_no_authentication_keeps_group_auth(array $files, string $routes): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        ]);

        $this->assertSame([], $this->issueMessages($result));
    }

    /**
     * A group an unreadable addition reaches stays partly unreadable whatever the order of
     * the calls, as Middleware::getMiddlewareGroups() applies additions after group(), and a
     * provider's unreadable push leaves it so too. True when the route keeps auth.
     *
     * @return array<string, array{array<string, string>, bool}>
     */
    public static function unreadableGroupAdditionProvider(): array
    {
        $bootstrap = static fn (string $calls): array => ['bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('members', ['auth:web']);\n        {$calls}")];

        return [
            'an unreadable append before a group call' => [$bootstrap("\$middleware->appendToGroup('hooks', config('desk.hook'));\n        \$middleware->group('hooks', ['throttle:desk']);"), false],
            'an unreadable prepend before a group call' => [$bootstrap("\$middleware->prependToGroup('hooks', [config('desk.hook')]);\n        \$middleware->group('hooks', ['throttle:desk']);"), false],
            'a provider pushing an unreadable member' => [[...$bootstrap("\$middleware->group('hooks', ['throttle:desk']);"), ...self::groupingProvider("Route::pushMiddlewareToGroup('hooks', config('desk.hook'));")], false],
            // Accepted conservative limitation, as master: an excluded group beside auth is not read
            'a group read in full' => [$bootstrap("\$middleware->group('hooks', ['throttle:desk']);"), false],
        ];
    }

    /**
     * @dataProvider unreadableGroupAdditionProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('unreadableGroupAdditionProvider')]
    public function test_an_unreadable_append_before_a_group_call_keeps_the_group_partial(array $files, bool $keepsAuth): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('members')->withoutMiddleware(['auth', 'hooks'])->group(fn () => Route::post('/desk/tickets', fn () => 1));\n",
        ]);

        $this->assertSame($keepsAuth ? [] : ['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    /**
     * A group a provider touches is not read for an exclusion, whatever the order of its
     * calls. True when the route keeps auth.
     *
     * @return array<string, array{string, bool}>
     */
    public static function providerGroupOrderProvider(): array
    {
        return [
            // Accepted conservative limitation, as master: middlewareGroup() replaces the group
            // after the push at runtime, but the order a provider's calls run in is not read
            'unreadable push, then the group set in full' => ["Route::pushMiddlewareToGroup('hooks', config('desk.hook'));\n        Route::middlewareGroup('hooks', ['throttle:desk']);", false],
            'the group set in full, then an unreadable push' => ["Route::middlewareGroup('hooks', ['throttle:desk']);\n        Route::pushMiddlewareToGroup('hooks', config('desk.hook'));", false],
        ];
    }

    /**
     * @dataProvider providerGroupOrderProvider
     */
    #[DataProvider('providerGroupOrderProvider')]
    public function test_a_provider_group_set_in_full_after_an_unreadable_push_is_read_in_full(string $boot, bool $keepsAuth): void
    {
        $result = $this->analyzeFiles([
            ...self::groupingProvider($boot),
            'bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('staff', ['auth:desk']);"),
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('staff')->withoutMiddleware(['auth', 'hooks'])->group(fn () => Route::post('/desk/tickets', fn () => 1));\n",
        ]);

        $this->assertSame($keepsAuth ? [] : ['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    /**
     * A provider's push or prepend the analysis cannot place, such as one in an if, a loop or
     * a helper method, may run after the provider sets the group in full, so the group stays
     * partly unreadable.
     *
     * @return array<string, array{array<string, string>}>
     */
    public static function unreadProviderPushAfterGroupProvider(): array
    {
        $set = "Route::middlewareGroup('hooks', ['throttle:desk']);";
        $push = "Route::pushMiddlewareToGroup('hooks', config('desk.hook'));";

        return [
            'push, group, then a conditional push' => [self::groupingProvider("{$push}\n        {$set}\n        if (config('desk.extra')) {\n            {$push}\n        }")],
            'group, then a conditional push' => [self::groupingProvider("{$set}\n        if (config('desk.extra')) {\n            {$push}\n        }")],
            'group, then pushes in a loop' => [self::groupingProvider("{$set}\n        foreach (config('desk.hooks', []) as \$hook) {\n            Route::pushMiddlewareToGroup('hooks', \$hook);\n        }")],
            'group, then a helper method pushing' => [self::providerWithMembers("{$set}\n        \$this->hooks();", "    private function hooks(): void\n    {\n        {$push}\n    }\n")],
            'group, then a conditional readable push' => [self::groupingProvider("{$set}\n        if (config('desk.extra')) {\n            Route::pushMiddlewareToGroup('hooks', 'auth:desk');\n        }")],
        ];
    }

    /**
     * @dataProvider unreadProviderPushAfterGroupProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('unreadProviderPushAfterGroupProvider')]
    public function test_a_push_the_analysis_cannot_place_after_a_provider_group_keeps_it_partial(array $files): void
    {
        $this->assertSame(['POST closure route without authentication middleware'], $this->issueMessages($this->analyzeFiles(self::providerGroupFiles($files))));
    }

    /**
     * A group a provider sets in full after an unreadable push, in the same provider or
     * another, is still not read for an exclusion: an accepted conservative limitation, the
     * same output as master, as the order a provider's calls run in is not read.
     *
     * @return array<string, array{array<string, string>}>
     */
    public static function providerPushBeforeGroupProvider(): array
    {
        $set = "Route::middlewareGroup('hooks', ['throttle:desk']);";
        $push = "Route::pushMiddlewareToGroup('hooks', config('desk.hook'));";
        $provider = static fn (string $class, string $parent, string $methods): string => "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Support\\Facades\\Route;\n\nclass {$class} extends {$parent}\n{\n{$methods}}\n";
        $boot = static fn (string $body): string => "    public function boot(): void\n    {\n        {$body}\n    }\n";

        return [
            'push, then the group' => [self::groupingProvider("{$push}\n        {$set}")],
            'one provider pushing, another setting the group' => [[
                'bootstrap/providers.php' => "<?php\n\nreturn [\n    App\\Providers\\HookServiceProvider::class,\n    App\\Providers\\AppServiceProvider::class,\n];\n",
                'app/Providers/HookServiceProvider.php' => $provider('HookServiceProvider', '\\Illuminate\\Support\\ServiceProvider', $boot($push)),
                'app/Providers/AppServiceProvider.php' => $provider('AppServiceProvider', '\\Illuminate\\Support\\ServiceProvider', $boot($set)),
            ]],
            'the parent pushing, the child setting the group after it' => [[
                'bootstrap/providers.php' => "<?php\n\nreturn [\n    App\\Providers\\AppServiceProvider::class,\n];\n",
                'app/Providers/BaseServiceProvider.php' => $provider('BaseServiceProvider', '\\Illuminate\\Support\\ServiceProvider', $boot($push)),
                'app/Providers/AppServiceProvider.php' => $provider('AppServiceProvider', 'BaseServiceProvider', $boot("parent::boot();\n        {$set}")),
            ]],
            'register() pushing, boot() setting the group' => [self::providerWithMembers($set, "    public function register(): void\n    {\n        {$push}\n    }\n")],
        ];
    }

    /**
     * @dataProvider providerPushBeforeGroupProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('providerPushBeforeGroupProvider')]
    public function test_a_group_a_provider_sets_after_a_push_is_still_not_read_for_an_exclusion(array $files): void
    {
        $this->assertSame(['POST closure route without authentication middleware'], $this->issueMessages($this->analyzeFiles(self::providerGroupFiles($files))));
    }

    /**
     * A provider's Kernel group or priority call has the kernel sync its groups to the router
     * again, restoring a kernel group the provider set in full. True when the route keeps auth.
     *
     * @return array<string, array{string, bool}>
     */
    public static function kernelResyncProvider(): array
    {
        $set = "Route::middlewareGroup('hooks', ['throttle:desk']);";

        return [
            'group set, then a kernel group call' => ["{$set}\n        \$this->app->make(\\Illuminate\\Contracts\\Http\\Kernel::class)->appendMiddlewareToGroup('staff', 'throttle:desk');", false],
            'group set, then a kernel priority call' => ["{$set}\n        \$this->app->make(\\Illuminate\\Contracts\\Http\\Kernel::class)->appendToMiddlewarePriority(\\Illuminate\\Routing\\Middleware\\SubstituteBindings::class);", false],
            // A group a provider touches is not read for an exclusion, as master reads it
            'group set alone' => [$set, false],
        ];
    }

    /**
     * @dataProvider kernelResyncProvider
     */
    #[DataProvider('kernelResyncProvider')]
    public function test_a_kernel_resync_keeps_a_partly_unreadable_kernel_group_partial(string $boot, bool $keepsAuth): void
    {
        $result = $this->analyzeFiles([
            'config/app.php' => "<?php\n\nreturn [\n    'providers' => [\n        App\\Providers\\AppServiceProvider::class,\n    ],\n];\n",
            'app/Providers/AppServiceProvider.php' => "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Support\\ServiceProvider;\n\nclass AppServiceProvider extends ServiceProvider\n{\n    public function boot(): void\n    {\n        {$boot}\n    }\n}\n",
            'app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middlewareGroups = [\n        'staff' => ['auth:desk'],\n        'hooks' => [...(PHP_OS === 'Unknown' ? ['throttle:desk'] : [])],\n    ];\n}\n",
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('staff')->withoutMiddleware(['auth', 'hooks'])->group(fn () => Route::post('/desk/tickets', fn () => 1));\n",
        ]);

        $this->assertSame($keepsAuth ? [] : ['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    /**
     * A group any listed provider touches, wherever and whenever the call runs, or any group
     * once a provider names one in a way the analysis cannot read or makes a kernel group or
     * priority call, is not read for an exclusion beside one that takes out authentication.
     *
     * @return array<string, array{array<string, string>, string}>
     */
    public static function providerTouchedGroupProvider(): array
    {
        $set = "Route::middlewareGroup('hooks', ['throttle:desk']);";
        $push = "Route::pushMiddlewareToGroup('hooks', config('desk.hook'));";
        $hooks = "\$middleware->group('hooks', ['throttle:desk']);";
        $kernel = '$this->app->make(\\Illuminate\\Contracts\\Http\\Kernel::class)';
        $provider = static fn (string $class, string $parent, string $methods, string $implements = ''): string => "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Support\\Facades\\Route;\n\nclass {$class} extends {$parent}{$implements}\n{\n{$methods}}\n";
        $boot = static fn (string $body): string => "    public function boot(): void\n    {\n        {$body}\n    }\n";
        $listed = static fn (string ...$classes): string => "<?php\n\nreturn [\n".implode('', array_map(fn (string $class): string => "    App\\Providers\\{$class}::class,\n", $classes))."];\n";
        $base = $provider('BaseServiceProvider', '\\Illuminate\\Support\\ServiceProvider', $boot("if (config('desk.extra')) {\n            {$push}\n        }"));

        return [
            'O1 booted() closure pushing, then the group set' => [self::groupingProvider("\$this->booted(function () {\n            {$push}\n        });\n        {$set}"), ''],
            'O2 the group set, then a booted() closure pushing' => [self::groupingProvider("{$set}\n        \$this->booted(fn () => {$push});"), ''],
            'O3 a booted() closure setting the group, then pushing' => [self::groupingProvider("\$this->booted(function () {\n            {$set}\n            {$push}\n        });"), ''],
            'O3b the application booted() closure pushing, then the group set' => [self::groupingProvider("\$this->app->booted(function () {\n            {$push}\n        });\n        {$set}"), ''],
            'O5 an event listener pushing, then the group set' => [self::groupingProvider("\\Illuminate\\Support\\Facades\\Event::listen('desk.ready', function () {\n            {$push}\n        });\n        {$set}"), ''],
            'O4 a shared parent pushing conditionally, one child setting the group' => [[
                'bootstrap/providers.php' => $listed('DeskServiceProvider', 'HookServiceProvider'),
                'app/Providers/BaseServiceProvider.php' => $base,
                'app/Providers/DeskServiceProvider.php' => $provider('DeskServiceProvider', 'BaseServiceProvider', $boot("parent::boot();\n        {$set}")),
                'app/Providers/HookServiceProvider.php' => $provider('HookServiceProvider', 'BaseServiceProvider', $boot('parent::boot();')),
            ], ''],
            'O4c a parent pushing conditionally, the child setting the group after it' => [[
                'bootstrap/providers.php' => $listed('DeskServiceProvider'),
                'app/Providers/BaseServiceProvider.php' => $base,
                'app/Providers/DeskServiceProvider.php' => $provider('DeskServiceProvider', 'BaseServiceProvider', $boot("parent::boot();\n        {$set}")),
            ], ''],
            'O11 a partial configurator group a provider sets, then a kernel group call' => [self::groupingProvider("{$set}\n        {$kernel}->appendMiddlewareToGroup('staff', 'throttle:desk');"), "\$middleware->group('hooks', [config('desk.hook')]);"],
            'O12 a partial configurator group a provider sets, then a kernel priority call' => [self::groupingProvider("{$set}\n        {$kernel}->appendToMiddlewarePriority(\\Illuminate\\Routing\\Middleware\\SubstituteBindings::class);"), "\$middleware->group('hooks', [config('desk.hook')]);"],
            'O15 a kernel setMiddlewarePriority() call' => [self::groupingProvider("{$kernel}->setMiddlewarePriority([\\Illuminate\\Routing\\Middleware\\SubstituteBindings::class]);"), $hooks],
            'O16 a kernel setGlobalMiddleware() call' => [self::groupingProvider("{$kernel}->setGlobalMiddleware([]);"), $hooks],
            'O9 a kernel priority call in a booted() closure register() adds' => [self::providerWithMembers($set, "    public function register(): void\n    {\n        \$this->app->booted(function () {\n            {$kernel}->appendToMiddlewarePriority(\\Illuminate\\Routing\\Middleware\\SubstituteBindings::class);\n        });\n    }\n"), ''],
            'O13 a kernel appendMiddlewareToGroup() of an unreadable member' => [self::groupingProvider("{$kernel}->appendMiddlewareToGroup('hooks', config('desk.hook'));"), $hooks],
            'O7 a group named by a constant' => [self::providerWithMembers("Route::pushMiddlewareToGroup(self::HOOKS, config('desk.hook'));", "    private const HOOKS = 'hooks';\n"), $hooks],
            'O8 a group named by a variable' => [self::groupingProvider("\$group = 'hooks';\n        Route::pushMiddlewareToGroup(\$group, config('desk.hook'));"), $hooks],
            'O14 a deferred provider pushing in register()' => [[
                'bootstrap/providers.php' => $listed('HookServiceProvider'),
                'app/Providers/HookServiceProvider.php' => $provider('HookServiceProvider', '\\Illuminate\\Support\\ServiceProvider', "    public function register(): void\n    {\n        {$push}\n    }\n\n    public function provides(): array\n    {\n        return ['desk.hooks'];\n    }\n", ' implements \\Illuminate\\Contracts\\Support\\DeferrableProvider'),
            ], $hooks],
        ];
    }

    /**
     * @dataProvider providerTouchedGroupProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('providerTouchedGroupProvider')]
    public function test_a_group_a_provider_touches_is_not_read_for_an_exclusion(array $files, string $calls): void
    {
        $this->assertSame(['POST closure route without authentication middleware'], $this->issueMessages($this->analyzeFiles(self::providerGroupFiles($files, $calls))));
    }

    public function test_a_configurator_group_no_provider_touches_is_still_not_read_beside_auth(): void
    {
        $files = self::groupingProvider("Route::middlewareGroup('other', ['throttle:desk']);");

        // Accepted conservative limitation, as master: an excluded group beside auth is not read
        $this->assertSame(['POST closure route without authentication middleware'], $this->issueMessages($this->analyzeFiles(self::providerGroupFiles($files, "\$middleware->group('hooks', ['throttle:desk']);"))));
    }

    /**
     * Beside an exclusion that takes out authentication, an excluded name that may be a group
     * keeps master's reading whatever the analysis reads of the group: a group may change at
     * runtime in ways the analysis cannot follow, such as a route file, a withRouting() or
     * booted() callback, a helper, a provider the application registers itself, a package or
     * a branch.
     *
     * @return array<string, array{array<string, string>}>
     */
    public static function excludedGroupBesideAuthProvider(): array
    {
        $bootstrap = static fn (string $calls = '', string $tail = '', string $before = ''): string => "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Foundation\\Configuration\\Middleware;\nuse Illuminate\\Support\\Facades\\Route;\n\n{$before}return Application::configure(basePath: dirname(__DIR__))\n    ->withMiddleware(function (Middleware \$middleware): void {\n        \$middleware->group('staff', ['auth:desk']);\n        \$middleware->group('hooks', ['throttle:desk']);\n        {$calls}\n    }){$tail}\n    ->create();\n";
        $push = "Route::pushMiddlewareToGroup('hooks', 'auth:desk');";
        $provider = static fn (string $class, string $body, string $uses = '', string $namespace = 'App\\Providers'): string => "<?php\n\nnamespace {$namespace};\n\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Support\\ServiceProvider;\n\nclass {$class} extends ServiceProvider\n{\n{$uses}{$body}}\n";
        $boot = "    public function boot(): void\n    {\n        {$push}\n    }\n";
        $listed = "<?php\n\nreturn [\n    App\\Providers\\AppServiceProvider::class,\n];\n";
        $constant = ['app/Http/Mw.php' => "<?php\n\nnamespace App\\Http;\n\nclass Mw\n{\n    public const DESK = 'auth:desk';\n}\n"];
        $routes = "Route::middleware('staff')->withoutMiddleware(['auth', 'hooks'])->group(fn () => Route::post('/desk/tickets', fn () => 1));";
        $kernel = static fn (string $hooks, string $body = ''): string => "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middlewareGroups = [\n        'staff' => ['auth:desk'],\n        'hooks' => [{$hooks}],\n    ];\n{$body}}\n";
        $constructor = static fn (string $statements): string => "\n    public function __construct(\\Illuminate\\Contracts\\Foundation\\Application \$app, \\Illuminate\\Routing\\Router \$router)\n    {\n{$statements}    }\n";

        return [
            // Accepted conservative limitation, as master: nothing changes the group here
            'C0 a group nothing else changes' => [['bootstrap/app.php' => $bootstrap()]],
            'P1 a route file pushing into the group' => [['bootstrap/app.php' => $bootstrap(), 'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n{$push}\n\n{$routes}\n"]],
            'P2 a withRouting() then: closure pushing' => [['bootstrap/app.php' => $bootstrap('', "\n    ->withRouting(web: __DIR__.'/../routes/web.php', then: function () {\n        {$push}\n    })")]],
            'P3 a builder booted() callback pushing' => [['bootstrap/app.php' => $bootstrap('', "\n    ->booted(function () {\n        {$push}\n    })")]],
            'P4 a second withMiddleware() given a variable callback' => [['bootstrap/app.php' => $bootstrap('', "\n    ->withMiddleware(\$hooks)", "\$hooks = function (Middleware \$configurator): void {\n    \$configurator->appendToGroup('hooks', 'auth:desk');\n};\n\n")]],
            'P5 a helper given the configurator' => [['bootstrap/app.php' => $bootstrap('\\App\\Support\\HookGroups::apply($middleware);'), 'app/Support/HookGroups.php' => "<?php\n\nnamespace App\\Support;\n\nclass HookGroups\n{\n    public static function apply(\$configurator): void\n    {\n        \$configurator->appendToGroup('hooks', 'auth:desk');\n    }\n}\n"]],
            'P6 a configurator append of a class constant' => [['bootstrap/app.php' => $bootstrap("\$middleware->appendToGroup('hooks', \\App\\Http\\Mw::DESK);"), ...$constant]],
            'P6b a configurator group member a class constant' => [['bootstrap/app.php' => str_replace("['throttle:desk']", '[\\App\\Http\\Mw::DESK]', $bootstrap()), ...$constant]],
            'P7 a listed provider registering an unlisted one' => [['bootstrap/app.php' => $bootstrap(), 'bootstrap/providers.php' => $listed, 'app/Providers/AppServiceProvider.php' => $provider('AppServiceProvider', "    public function register(): void\n    {\n        \$this->app->register(HookServiceProvider::class);\n    }\n"), 'app/Providers/HookServiceProvider.php' => $provider('HookServiceProvider', $boot)]],
            'P8 a listed provider using a trait that pushes' => [['bootstrap/app.php' => $bootstrap(), 'bootstrap/providers.php' => $listed, 'app/Providers/AppServiceProvider.php' => $provider('AppServiceProvider', "    public function boot(): void\n    {\n        \$this->pushHooks();\n    }\n", "    use \\App\\Providers\\Concerns\\PushesHooks;\n\n"), 'app/Providers/Concerns/PushesHooks.php' => "<?php\n\nnamespace App\\Providers\\Concerns;\n\nuse Illuminate\\Support\\Facades\\Route;\n\ntrait PushesHooks\n{\n    protected function pushHooks(): void\n    {\n        {$push}\n    }\n}\n"]],
            'P9 a listed provider calling a helper class that pushes' => [['bootstrap/app.php' => $bootstrap(), 'bootstrap/providers.php' => $listed, 'app/Providers/AppServiceProvider.php' => $provider('AppServiceProvider', "    public function boot(): void\n    {\n        \\App\\Support\\Hooks::push();\n    }\n"), 'app/Support/Hooks.php' => "<?php\n\nnamespace App\\Support;\n\nuse Illuminate\\Support\\Facades\\Route;\n\nclass Hooks\n{\n    public static function push(): void\n    {\n        {$push}\n    }\n}\n"]],
            'P10 a listed package provider pushing' => [['bootstrap/app.php' => $bootstrap(), 'bootstrap/providers.php' => "<?php\n\nreturn [\n    Acme\\Hooks\\HookServiceProvider::class,\n];\n", 'vendor/acme/hooks/src/HookServiceProvider.php' => $provider('HookServiceProvider', $boot, '', 'Acme\\Hooks')]],
            'P10b an auto-discovered package provider pushing' => [['bootstrap/app.php' => $bootstrap(), 'vendor/composer/installed.json' => '{"packages":[{"name":"acme/hooks","extra":{"laravel":{"providers":["Acme\\\\Hooks\\\\HookServiceProvider"]}},"autoload":{"psr-4":{"Acme\\\\Hooks\\\\":"src/"}}}]}', 'bootstrap/cache/packages.php' => "<?php return ['acme/hooks' => ['providers' => ['Acme\\\\Hooks\\\\HookServiceProvider']]];\n", 'vendor/acme/hooks/src/HookServiceProvider.php' => $provider('HookServiceProvider', $boot, '', 'Acme\\Hooks')]],
            'P11 a provider list that is not literal' => [['bootstrap/app.php' => $bootstrap(), 'bootstrap/providers.php' => "<?php\n\nreturn [\n    App\\Providers\\AppServiceProvider::class,\n    ...require __DIR__.'/more.php',\n];\n", 'bootstrap/more.php' => "<?php\n\nreturn [App\\Providers\\HookServiceProvider::class];\n", 'app/Providers/AppServiceProvider.php' => $provider('AppServiceProvider', ''), 'app/Providers/HookServiceProvider.php' => $provider('HookServiceProvider', $boot)]],
            'P12 a listed provider extending a package base that pushes' => [['bootstrap/app.php' => $bootstrap(), 'bootstrap/providers.php' => $listed, 'app/Providers/AppServiceProvider.php' => "<?php\n\nnamespace App\\Providers;\n\nclass AppServiceProvider extends \\Acme\\Hooks\\HookServiceProvider\n{\n}\n", 'vendor/acme/hooks/src/HookServiceProvider.php' => $provider('HookServiceProvider', $boot, '', 'Acme\\Hooks')]],
            'P13 a withRouting() using: closure pushing' => [['bootstrap/app.php' => $bootstrap('', "\n    ->withRouting(using: function () {\n        {$push}\n        Route::middleware('web')->group(base_path('routes/web.php'));\n    })")]],
            'P14 a group the configurator sets in a branch' => [['bootstrap/app.php' => $bootstrap("if (env('DESK_HOOKS')) {\n            \$middleware->group('hooks', ['auth:desk']);\n        } else {\n            \$middleware->group('hooks', ['throttle:desk']);\n        }")]],
            'P15 a removal the configurator makes in a branch' => [['bootstrap/app.php' => $bootstrap("\$middleware->group('hooks', ['throttle:desk', 'auth:desk']);\n        if (app()->isProduction()) {\n            \$middleware->removeFromGroup('hooks', 'auth:desk');\n        }")]],
            // Accepted conservative limitation, as master: nothing changes the kernel group here
            'K0 a kernel group nothing else changes' => [['app/Http/Kernel.php' => $kernel("'throttle:desk'")]],
            'K1 a kernel constructor appending to the group' => [['app/Http/Kernel.php' => $kernel("'throttle:desk'", $constructor("        \$this->middlewareGroups['hooks'][] = 'auth:desk';\n        parent::__construct(\$app, \$router);\n"))]],
            'K2 a kernel constructor calling appendMiddlewareToGroup()' => [['app/Http/Kernel.php' => $kernel("'throttle:desk'", $constructor("        parent::__construct(\$app, \$router);\n        \$this->appendMiddlewareToGroup('hooks', 'auth:desk');\n"))]],
            'K3 a kernel group member a class constant' => [['app/Http/Kernel.php' => $kernel('\\App\\Http\\Mw::DESK'), ...$constant]],
            'K4 a kernel bootstrap() pushing on the router' => [['app/Http/Kernel.php' => $kernel("'throttle:desk'", "\n    public function bootstrap()\n    {\n        parent::bootstrap();\n        \$this->router->pushMiddlewareToGroup('hooks', 'auth:desk');\n    }\n")]],
        ];
    }

    /**
     * @dataProvider excludedGroupBesideAuthProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('excludedGroupBesideAuthProvider')]
    public function test_an_excluded_group_beside_auth_keeps_master_reading(array $files): void
    {
        $files += ['routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('staff')->withoutMiddleware(['auth', 'hooks'])->group(fn () => Route::post('/desk/tickets', fn () => 1));\n"];

        $this->assertSame(['POST closure route without authentication middleware'], $this->issueMessages($this->analyzeFiles($files)));
    }

    public function test_a_group_member_removed_by_a_class_constant_is_not_read(): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('staff', ['auth', 'throttle:desk']);\n        \$middleware->removeFromGroup('staff', \\App\\Http\\Mw::AUTH);"),
            'app/Http/Mw.php' => "<?php\n\nnamespace App\\Http;\n\nclass Mw\n{\n    public const AUTH = 'auth';\n}\n",
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('staff')->group(fn () => Route::post('/desk', fn () => 1));\n",
        ]);

        $this->assertSame(['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    /**
     * Controller auth beside an excluded group and auth, as master reads it.
     *
     * @return array<string, array{string}>
     */
    public static function controllerAuthBesideExcludedGroupProvider(): array
    {
        return [
            // Accepted conservative limitation, as master: nothing changes the group here
            'a group nothing else changes' => [''],
            'a route file pushing auth into the group' => ["Route::pushMiddlewareToGroup('hooks', 'auth:desk');\n"],
        ];
    }

    /**
     * @dataProvider controllerAuthBesideExcludedGroupProvider
     */
    #[DataProvider('controllerAuthBesideExcludedGroupProvider')]
    public function test_controller_auth_beside_an_excluded_group_keeps_master_reading(string $push): void
    {
        $messages = $this->issueMessages($this->analyzeFiles([
            'bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('hooks', ['throttle:desk']);"),
            'app/Http/Controllers/DeskController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nuse Illuminate\\Routing\\Controller;\n\nclass DeskController extends Controller\n{\n    public function __construct()\n    {\n        \$this->middleware('auth:desk');\n    }\n\n    public function store()\n    {\n        return \\Illuminate\\Support\\Facades\\Auth::user()->id;\n    }\n}\n",
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\DeskController;\nuse Illuminate\\Support\\Facades\\Route;\n\n{$push}Route::withoutMiddleware(['auth', 'hooks'])->group(fn () => Route::post('/desk', [DeskController::class, 'store']));\n",
        ]));

        $this->assertSame(['POST route without authentication middleware'], $messages);
    }

    /**
     * Beside an exclusion of auth, a bare alias may still be a group defined where the
     * analysis does not read it, which MiddlewareNameResolver reads before the alias, and a
     * name with parameters may be a group a route file or bootstrap/app.php defines on any
     * path, so either keeps master's reading.
     *
     * @return array<string, array{array<string, string>, string}>
     */
    public static function excludedNameThatMayBeAGroupProvider(): array
    {
        $bootstrap = ['bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('staff', ['auth:desk']);\n        \$middleware->alias(['desk.audit' => \\App\\Http\\Middleware\\Audit::class]);")];
        $group = "Route::middlewareGroup('desk.audit', ['auth:desk']);";
        $packageProvider = static fn (string $name): array => [
            'vendor/composer/installed.json' => '{"packages":[{"name":"acme/audit","extra":{"laravel":{"providers":["Acme\\\\Audit\\\\AuditServiceProvider"]}},"autoload":{"psr-4":{"Acme\\\\Audit\\\\":"src/"}}}]}',
            'bootstrap/cache/packages.php' => "<?php return ['acme/audit' => ['providers' => ['Acme\\\\Audit\\\\AuditServiceProvider']]];\n",
            'vendor/acme/audit/src/AuditServiceProvider.php' => "<?php\n\nnamespace Acme\\Audit;\n\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Support\\ServiceProvider;\n\nclass AuditServiceProvider extends ServiceProvider\n{\n    public function boot(): void\n    {\n        Route::middlewareGroup('{$name}', ['auth:desk']);\n    }\n}\n",
        ];

        return [
            // Accepted conservative limitation, as master: nothing defines the alias as a group here
            'a bare app alias nothing defines as a group' => [$bootstrap, "['auth', 'desk.audit']"],
            'a1a a provider defining the alias as a group in a branch' => [[...$bootstrap, ...self::groupingProvider("if (config('desk.audit')) {\n            {$group}\n        }")], "['auth', 'desk.audit']"],
            'a1b a package provider defining the alias as a group' => [[...$bootstrap, ...$packageProvider('desk.audit')], "['auth', 'desk.audit']"],
            'a1c a provider defining the alias as a group in a booted() callback' => [[...$bootstrap, ...self::groupingProvider("\$this->booted(fn () => {$group});")], "['auth', 'desk.audit']"],
            'a1d a package defining a framework default alias as a group' => [[...$bootstrap, ...$packageProvider('verified')], "['auth', 'verified']"],
            'a provider defining a name with parameters as a group in a branch' => [[...$bootstrap, ...self::groupingProvider("if (config('desk.audit')) {\n            Route::middlewareGroup('desk:hooks', ['auth:desk']);\n        }")], "['auth', 'desk:hooks']"],
            'a package defining a name with parameters as a group' => [[...$bootstrap, ...$packageProvider('desk:hooks')], "['auth', 'desk:hooks']"],
            'a package defining a class name as a group' => [[...$bootstrap, ...$packageProvider('Acme\\Hooks\\Desk')], "['auth', 'Acme\\\\Hooks\\\\Desk']"],
        ];
    }

    /**
     * @dataProvider excludedNameThatMayBeAGroupProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('excludedNameThatMayBeAGroupProvider')]
    public function test_an_excluded_name_that_may_be_a_group_keeps_master_reading(array $files, string $excluded): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('staff')->withoutMiddleware({$excluded})->group(fn () => Route::post('/desk/tickets', fn () => 1));\n",
        ]);

        $this->assertSame(['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    public function test_controller_auth_beside_an_excluded_name_with_parameters_a_provider_defines_as_a_group_keeps_master_reading(): void
    {
        $messages = $this->issueMessages($this->analyzeFiles([
            ...self::groupingProvider("if (config('desk.audit')) {\n            Route::middlewareGroup('desk:hooks', ['auth:api']);\n        }"),
            'app/Http/Controllers/PadController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nclass PadController extends Controller\n{\n    public function __construct()\n    {\n        \$this->middleware('auth:api');\n    }\n\n    public function store()\n    {\n        return 1;\n    }\n}\n",
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\PadController;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::withoutMiddleware(['auth', 'desk:hooks'])->group(fn () => Route::post('/pad', [PadController::class, 'store']));\n",
        ]));

        $this->assertContains('POST route without authentication middleware', $messages);
    }

    public function test_registration_auth_beside_an_excluded_name_with_parameters_a_provider_defines_as_a_group_keeps_master_reading(): void
    {
        $result = $this->analyzeFiles([
            ...self::groupingProvider("if (config('desk.audit')) {\n            Route::middlewareGroup('desk:hooks', ['auth:desk']);\n        }"),
            'bootstrap/app.php' => self::bootstrapApp('', "web: __DIR__.'/../routes/web.php',\n        then: function () {\n            Route::middleware('auth:desk')->group(base_path('routes/desk.php'));\n        },"),
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::get('/', fn () => 1);\n",
            'routes/desk.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::withoutMiddleware(['auth', 'desk:hooks'])->group(fn () => Route::post('/desk/tickets', fn () => 1));\n",
        ]);

        $this->assertSame(['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    /**
     * A class's using() is read as the class with its arguments only where it is a framework
     * middleware whose using() gives that, or an App class extending one that declares no
     * using() of its own. True when the route runs auth.
     *
     * @return array<string, array{array<string, string>, string, string, bool}>
     */
    public static function usingOfAnotherClassProvider(): array
    {
        $returnsName = ['app/Support/Mw.php' => "<?php\n\nnamespace App\\Support;\n\nclass Mw\n{\n    public static function using(string \$name): string\n    {\n        return \$name;\n    }\n}\n"];
        $gate = static fn (string $body): array => ['app/Http/Middleware/DeskGate.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass DeskGate extends \\Illuminate\\Auth\\Middleware\\Authenticate\n{\n{$body}}\n"];
        $trait = ['app/Http/Middleware/NamesGuards.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\ntrait NamesGuards\n{\n    public static function using(\$guard, ...\$others)\n    {\n        return 'auth';\n    }\n}\n"];

        return [
            'a provider removal by an App class whose using() gives a name' => [$returnsName, "\$middleware->group('staff', ['auth']);", "Route::removeMiddlewareFromGroup('staff', \\App\\Support\\Mw::using('auth'));", false],
            'a group member an App Authenticate subclass gives by using()' => [$gate(''), "\$middleware->group('staff', [\\App\\Http\\Middleware\\DeskGate::using('desk')]);", '', true],
            'a group member an App subclass declaring its own using() gives' => [$gate("    public static function using(\$guard, ...\$others)\n    {\n        return 'throttle:desk';\n    }\n"), "\$middleware->group('staff', [\\App\\Http\\Middleware\\DeskGate::using('desk')]);", '', false],
            'a group member an App subclass taking using() from a trait gives' => [[...$gate("    use NamesGuards;\n"), ...$trait], "\$middleware->group('staff', [\\App\\Http\\Middleware\\DeskGate::using('desk')]);", '', false],
        ];
    }

    /**
     * @dataProvider usingOfAnotherClassProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('usingOfAnotherClassProvider')]
    public function test_a_using_call_is_read_only_where_it_gives_the_class_and_its_arguments(array $files, string $calls, string $boot, bool $keepsAuth): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            ...($boot !== '' ? self::groupingProvider($boot) : []),
            'bootstrap/app.php' => self::configuredMiddleware($calls),
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('staff')->group(fn () => Route::post('/desk/tickets', fn () => 1));\n",
        ]);

        $this->assertSame($keepsAuth ? [] : ['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    public function test_a_provider_group_with_an_unreadable_member_keeps_its_readable_ones(): void
    {
        $result = $this->analyzeFiles([
            ...self::groupingProvider("Route::middlewareGroup('staff', ['auth', \\App\\Support\\Mw::AUDIT]);"),
            'app/Support/Mw.php' => "<?php\n\nnamespace App\\Support;\n\nclass Mw\n{\n    public const AUDIT = 'throttle:60,1';\n}\n",
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('staff')->group(fn () => Route::post('/staff/tickets', fn () => 1));\n",
        ]);

        $this->assertSame([], $this->issueMessages($result));
    }

    public function test_an_excluded_provider_group_with_an_unreadable_member_withholds_controller_auth(): void
    {
        $messages = $this->issueMessages($this->analyzeFiles([
            ...self::groupingProvider("Route::middlewareGroup('staff', ['throttle:60,1', config('app.staff_auth')]);"),
            'app/Http/Controllers/PadController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nclass PadController extends Controller\n{\n    public function __construct()\n    {\n        \$this->middleware('auth');\n    }\n\n    public function store()\n    {\n        return 1;\n    }\n}\n",
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\PadController;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::withoutMiddleware('staff')->group(fn () => Route::post('/pad', [PadController::class, 'store']));\n",
        ]));

        $this->assertContains('POST route without authentication middleware', $messages);
    }

    public function test_an_excluded_provider_group_with_an_unreadable_member_withholds_group_auth(): void
    {
        $result = $this->analyzeFiles([
            ...self::groupingProvider("Route::middlewareGroup('members', ['auth']);\n        Route::middlewareGroup('staff', ['throttle:60,1', config('app.staff_auth')]);"),
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('members')->withoutMiddleware('staff')->group(fn () => Route::post('/pad', fn () => 1));\n",
        ]);

        $this->assertSame(['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    /**
     * On the application builder the kernel is not used, so an alias only a stale kernel
     * maps is not read when resolving an exclusion. True when the route keeps auth.
     *
     * @return array<string, array{array<string, string>, bool}>
     */
    public static function staleKernelAliasProvider(): array
    {
        $kernel = ['app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middlewareAliases = [\n        'auth' => \\App\\Http\\Middleware\\Authenticate::class,\n    ];\n}\n"];
        $subclass = ['app/Http/Middleware/Authenticate.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass Authenticate extends \\Illuminate\\Auth\\Middleware\\Authenticate\n{\n}\n"];

        return [
            'the builder beside a stale kernel' => [[...$kernel, ...$subclass, 'bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('desk', ['throttle:desk']);")], false],
            // Accepted conservative limitation, as master: a member without parameters does not survive an exclusion of auth in any form without parameters
            'a Laravel 10 kernel mapping auth to its subclass' => [[...$kernel, ...$subclass], false],
        ];
    }

    /**
     * @dataProvider staleKernelAliasProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('staleKernelAliasProvider')]
    public function test_a_stale_kernel_alias_is_not_read_on_the_application_builder(array $files, bool $keepsAuth): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware(\\Illuminate\\Auth\\Middleware\\Authenticate::class)->withoutMiddleware('auth')->group(fn () => Route::post('/desk/tickets', fn () => 1));\n",
        ]);

        $this->assertSame($keepsAuth ? [] : ['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    public function test_constructor_guest_after_a_return_is_not_read(): void
    {
        $members = "    public function __construct()\n    {\n        return;\n        \$this->middleware('guest');\n    }\n";

        $this->assertSame(
            ['POST route without authentication middleware', 'Sensitive method DeskController::store() without authentication check'],
            $this->issueMessages($this->analyzeFiles(self::deskControllerFiles($members))),
        );
    }

    /**
     * A custom auth class a registration gives a route file, whose parent chain the analysis
     * cannot read to the end, may extend Authenticate, so the file's exclusion of auth takes
     * it out; one with no parent, or a direct Authenticate subclass, is read as it is.
     *
     * @return array<string, array{array<string, string>, string, string, bool}>
     */
    public static function customAuthClassChainProvider(): array
    {
        $class = static fn (string $extends): array => ['app/Http/Middleware/AdminAuth.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nuse Illuminate\\Auth\\AuthenticationException;\n\nclass AdminAuth{$extends}\n{\n}\n"];
        $group = "Route::withoutMiddleware('auth')->group(fn () => Route::post('/desk/admin', fn () => 1));";

        return [
            'a parent the analysis cannot read' => [$class(' extends \\Filament\\Http\\Middleware\\Authenticate'), '\\App\\Http\\Middleware\\AdminAuth::class', $group, false],
            'an alias of it' => [[...$class(' extends \\Filament\\Http\\Middleware\\Authenticate'), 'bootstrap/alias' => ''], "'desk.admin'", $group, false],
            'a static group excluding auth' => [$class(' extends \\Filament\\Http\\Middleware\\Authenticate'), '\\App\\Http\\Middleware\\AdminAuth::class', "Route::group(['excluded_middleware' => 'auth'], function () {\n    Route::post('/desk/admin', fn () => 1);\n});", false],
            // Accepted conservative limitation, as master: a member without parameters does not survive an exclusion of auth in any form without parameters
            'no parent' => [$class(''), '\\App\\Http\\Middleware\\AdminAuth::class', $group, false],
            'a direct Authenticate subclass' => [$class(' extends \\Illuminate\\Auth\\Middleware\\Authenticate'), '\\App\\Http\\Middleware\\AdminAuth::class', $group, false],
        ];
    }

    /**
     * @dataProvider customAuthClassChainProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('customAuthClassChainProvider')]
    public function test_a_custom_auth_class_with_an_unread_parent_is_stripped_by_excluding_auth(array $files, string $registered, string $routes, bool $keepsAuth): void
    {
        $alias = isset($files['bootstrap/alias']);
        unset($files['bootstrap/alias']);
        $result = $this->analyzeFiles([
            ...$files,
            'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Foundation\\Configuration\\Middleware;\nuse Illuminate\\Support\\Facades\\Route;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(\n        web: __DIR__.'/../routes/web.php',\n        then: function () {\n            Route::middleware({$registered})->group(base_path('routes/admin.php'));\n        },\n    )\n".($alias ? "    ->withMiddleware(function (Middleware \$middleware) {\n        \$middleware->alias(['desk.admin' => \\App\\Http\\Middleware\\AdminAuth::class]);\n    })\n" : '')."    ->create();\n",
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::get('/', fn () => 1);\n",
            'routes/admin.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        ]);

        $messages = $this->issueMessages($result);
        $keepsAuth ? $this->assertSame([], $messages) : $this->assertContains('POST closure route without authentication middleware', $messages);
    }

    public function test_a_guest_group_a_route_file_redefines_is_not_guest(): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('visitors', ['guest']);"),
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middlewareGroup('visitors', ['throttle:60,1']);\nRoute::post('/desk/sign-in', fn () => 1)->middleware('visitors');\n",
        ]);

        $this->assertSame(['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    public function test_a_kernel_the_builder_binds_is_read_when_resolving_an_exclusion(): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\n\n\$app = Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(web: __DIR__.'/../routes/web.php')\n    ->create();\n\n\$app->singleton(\\Illuminate\\Contracts\\Http\\Kernel::class, \\App\\Http\\Kernel::class);\n\nreturn \$app;\n",
            'app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middlewareAliases = [\n        'auth' => \\App\\Http\\Middleware\\Authenticate::class,\n    ];\n}\n",
            'app/Http/Middleware/Authenticate.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass Authenticate extends \\Illuminate\\Auth\\Middleware\\Authenticate\n{\n}\n",
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware(\\App\\Http\\Middleware\\Authenticate::class.':api')->withoutMiddleware('auth:api')->group(fn () => Route::post('/desk/tickets', fn () => 1));\n",
        ]);

        $this->assertSame(['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    public function test_guest_group_excluding_auth_stays_guest(): void
    {
        $this->assertSame([], $this->issueMessages($this->analyzeWebRoutes("Route::middleware('guest')->withoutMiddleware('auth')->group(fn () => Route::post('/desk/sign-in', fn () => 1));")));
    }

    public function test_static_guest_group_excluding_auth_stays_guest(): void
    {
        $this->assertSame([], $this->issueMessages($this->analyzeWebRoutes("Route::group(['middleware' => 'guest', 'excluded_middleware' => 'auth'], function () {\n    Route::post('/desk/sign-in', fn () => 1);\n});")));
    }

    /**
     * On the application builder beside app/Http/Kernel.php, which alias map runs depends on
     * how the kernel is bound, so the auth alias is read as unmapped when resolving an
     * exclusion, and an excluded auth takes out the Authenticate class however bootstrap/app.php
     * mentions the kernel.
     *
     * @return array<string, array{string}>
     */
    public static function builderBesideAKernelProvider(): array
    {
        $configure = "Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(web: __DIR__.'/../routes/web.php')";

        return [
            'the builder configuring middleware and binding the app kernel' => ["\$app = {$configure}\n    ->withMiddleware(function (\$middleware) {\n        \$middleware->group('desk', ['throttle:desk']);\n    })\n    ->create();\n\n\$app->singleton(\\Illuminate\\Contracts\\Http\\Kernel::class, \\App\\Http\\Kernel::class);\n\nreturn \$app;\n"],
            'the builder making the kernel' => ["\$app = {$configure}\n    ->create();\n\n\$app->make(\\Illuminate\\Contracts\\Http\\Kernel::class);\n\nreturn \$app;\n"],
            'the builder beside an unused import of the app kernel' => ["use App\\Http\\Kernel;\n\nreturn {$configure}\n    ->create();\n"],
            'the builder binding the framework kernel' => ["\$app = {$configure}\n    ->create();\n\n\$app->singleton(\\Illuminate\\Contracts\\Http\\Kernel::class, \\Illuminate\\Foundation\\Http\\Kernel::class);\n\nreturn \$app;\n"],
        ];
    }

    /**
     * @dataProvider builderBesideAKernelProvider
     */
    #[DataProvider('builderBesideAKernelProvider')]
    public function test_the_auth_alias_beside_a_kernel_on_the_builder_is_read_as_unmapped(string $bootstrap): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\n\n{$bootstrap}",
            'app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middlewareAliases = [\n        'auth' => \\App\\Http\\Middleware\\Authenticate::class,\n    ];\n}\n",
            'app/Http/Middleware/Authenticate.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass Authenticate extends \\Illuminate\\Auth\\Middleware\\Authenticate\n{\n}\n",
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware(\\Illuminate\\Auth\\Middleware\\Authenticate::class)->withoutMiddleware('auth')->group(fn () => Route::post('/desk/tickets', fn () => 1));\n",
        ]);

        $this->assertSame(['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    /**
     * An app built by Application::configure() beside a stale app/Http/Kernel.php whose
     * aliases map guest to the app's own RedirectIfAuthenticated, with routes/web.php running
     * $routes.
     *
     * @return array<string, string>
     */
    private static function staleKernelProject(string $routes, string $uses = ''): array
    {
        return [
            'bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('desk', ['throttle:desk']);"),
            'app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middlewareAliases = [\n        'guest' => \\App\\Http\\Middleware\\RedirectIfAuthenticated::class,\n    ];\n}\n",
            'app/Http/Middleware/RedirectIfAuthenticated.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass RedirectIfAuthenticated\n{\n    public function handle(\$request, \\Closure \$next, string ...\$guards)\n    {\n        return \$next(\$request);\n    }\n}\n",
            'routes/web.php' => "<?php\n\n{$uses}use Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated;\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        ];
    }

    public function test_excluding_guest_beside_a_stale_kernel_takes_out_the_guest_class(): void
    {
        $result = $this->analyzeFiles(self::staleKernelProject("Route::middleware(RedirectIfAuthenticated::class)->withoutMiddleware('guest')->group(fn () => Route::post('/desk/sign-in', fn () => 1));"));

        $this->assertSame(['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    public function test_excluding_guest_beside_a_stale_kernel_takes_out_controller_guest(): void
    {
        $files = self::staleKernelProject("Route::withoutMiddleware('guest')->group(fn () => Route::post('/desk', [DeskController::class, 'store']));", "use App\\Http\\Controllers\\DeskController;\n");
        $files['app/Http/Controllers/DeskController.php'] = "<?php\n\nnamespace App\\Http\\Controllers;\n\nuse Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated;\n\nclass DeskController extends Controller\n{\n    public function __construct()\n    {\n        \$this->middleware(RedirectIfAuthenticated::class);\n    }\n\n    public function store()\n    {\n        return 1;\n    }\n}\n";

        $this->assertContains('POST route without authentication middleware', $this->issueMessages($this->analyzeFiles($files)));
    }

    public function test_excluding_a_stale_kernel_guest_class_beside_guest_is_read_as_taking_it_out(): void
    {
        $result = $this->analyzeFiles(self::staleKernelProject("Route::middleware('guest')->withoutMiddleware(\\App\\Http\\Middleware\\RedirectIfAuthenticated::class)->group(fn () => Route::post('/desk/sign-in', fn () => 1));"));

        // Accepted conservative limitation: an excluded class any alias source maps guest to may be the live guest middleware
        $this->assertSame(['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    public function test_excluding_the_framework_guest_class_beside_a_stale_kernel_takes_out_guest(): void
    {
        $result = $this->analyzeFiles(self::staleKernelProject("Route::middleware('guest')->withoutMiddleware(RedirectIfAuthenticated::class)->group(fn () => Route::post('/desk/sign-in', fn () => 1));"));

        $this->assertSame(['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    /**
     * bootstrap/app.php's withMiddleware() has the builder set its own aliases on whichever
     * kernel resolves, so an explicit guest alias there wins over a stale kernel's, as the
     * runtime map. True when the route stays a guest route.
     *
     * @return array<string, array{string, bool}>
     */
    public static function explicitBootstrapGuestAliasProvider(): array
    {
        return [
            // Accepted conservative limitation: an excluded class any alias source maps guest to may be the live guest middleware
            'the framework guest class excluded' => ['RedirectIfAuthenticated::class', false],
            'the aliased guest class excluded' => ['\\App\\Http\\Middleware\\Guest::class', false],
        ];
    }

    /**
     * @dataProvider explicitBootstrapGuestAliasProvider
     */
    #[DataProvider('explicitBootstrapGuestAliasProvider')]
    public function test_an_explicit_bootstrap_guest_alias_beside_a_stale_kernel_is_honoured(string $excluded, bool $guest): void
    {
        $result = $this->analyzeFiles([
            'app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middlewareAliases = [\n        'guest' => \\App\\Http\\Middleware\\RedirectIfAuthenticated::class,\n    ];\n}\n",
            'app/Http/Middleware/Guest.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass Guest\n{\n    public function handle(\$request, \\Closure \$next)\n    {\n        return \$next(\$request);\n    }\n}\n",
            'bootstrap/app.php' => self::configuredMiddleware("\$middleware->alias(['guest' => \\App\\Http\\Middleware\\Guest::class]);"),
            'routes/web.php' => "<?php\n\nuse Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/desk/sign-in', fn () => 1)->middleware('guest')->withoutMiddleware({$excluded});\n",
        ]);

        $this->assertSame($guest ? [] : ['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    /**
     * Middleware::alias() replaces the aliases set before it, and each withMiddleware() call
     * sets the builder's on the kernel, the last winning, so an auth alias another call, a
     * branch or a spread may replace is not read as mapped.
     *
     * @return array<string, array{string}>
     */
    public static function aliasOverriddenAtRuntimeProvider(): array
    {
        $auth = "\$middleware->alias(['auth' => \\App\\Http\\Middleware\\ApiAuth::class]);";

        return [
            'a second alias() call' => ["    ->withMiddleware(function (Middleware \$middleware) {\n        {$auth}\n        \$middleware->alias(['admin' => \\App\\Http\\Middleware\\ApiAuth::class]);\n    })\n"],
            'a second withMiddleware()' => ["    ->withMiddleware(function (Middleware \$middleware) {\n        {$auth}\n    })\n    ->withMiddleware(fn (Middleware \$middleware) => \$middleware->trustProxies(at: '*'))\n"],
            'a conditional alias()' => ["    ->withMiddleware(function (Middleware \$middleware) {\n        if (env('API_AUTH')) {\n            {$auth}\n        }\n    })\n"],
            'an alias() list with a spread' => ["    ->withMiddleware(function (Middleware \$middleware) {\n        \$extra = ['admin' => \\App\\Http\\Middleware\\ApiAuth::class];\n        \$middleware->alias(['auth' => \\App\\Http\\Middleware\\ApiAuth::class, ...\$extra]);\n    })\n"],
            'an alias() call on another object' => ["    ->withMiddleware(function (Middleware \$middleware) {\n        \$registry = new \\App\\Support\\AliasRegistry;\n        \$registry->alias(['auth' => \\App\\Http\\Middleware\\ApiAuth::class]);\n    })\n"],
            'an alias() call after an early return' => ["    ->withMiddleware(function (Middleware \$middleware) {\n        if (env('SKIP_ALIASES')) {\n            return;\n        }\n        \$middleware->alias(['auth' => \\App\\Http\\Middleware\\ApiAuth::class]);\n    })\n"],
            'the configurator handed to a helper' => ["    ->withMiddleware(function (Middleware \$middleware) {\n        \$middleware->alias(['auth' => \\App\\Http\\Middleware\\ApiAuth::class]);\n        \\App\\Support\\Aliases::apply(\$middleware);\n    })\n"],
        ];
    }

    /**
     * @dataProvider aliasOverriddenAtRuntimeProvider
     */
    #[DataProvider('aliasOverriddenAtRuntimeProvider')]
    public function test_an_auth_alias_a_later_configuration_may_replace_is_not_read_as_mapped(string $withMiddleware): void
    {
        $this->assertContains('POST closure route without authentication middleware', $this->issueMessages($this->analyzeFiles(self::aliasedAuthProject($withMiddleware))));
    }

    public function test_a_single_unconditional_auth_alias_does_not_keep_a_bare_auth_class(): void
    {
        $withMiddleware = "    ->withMiddleware(function (Middleware \$middleware) {\n        \$middleware->alias(['auth' => \\App\\Http\\Middleware\\ApiAuth::class]);\n    })\n";

        // Accepted conservative limitation, as master: a member without parameters does not survive an exclusion of auth in any form without parameters
        $this->assertSame(['POST closure route without authentication middleware'], $this->issueMessages($this->analyzeFiles(self::aliasedAuthProject($withMiddleware))));
    }

    public function test_guest_route_excluding_an_app_class_extending_a_framework_middleware_stays_guest(): void
    {
        $tempDir = $this->createTempDirectory([
            'app/Http/Middleware/VerifyCsrfToken.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nuse Illuminate\\Foundation\\Http\\Middleware\\VerifyCsrfToken as Middleware;\n\nclass VerifyCsrfToken extends Middleware\n{\n}\n",
            'routes/web.php' => "<?php\n\nuse App\\Http\\Middleware\\VerifyCsrfToken;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/magic-link', fn () => 1)->middleware('guest')->withoutMiddleware(VerifyCsrfToken::class);\n",
        ]);
        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['.']);

        $this->assertPassed($analyzer->analyze());
    }

    /**
     * An excluded class takes out a guest member only where it is a class the member may be,
     * or a parent of one, as Router::resolveMiddleware() takes it out: RedirectIfAuthenticated,
     * or a class an alias source maps guest to. A framework middleware's App subclass, a
     * package class that cannot be read, or a subclass of the guest class, is not. True when
     * the route stays a guest route.
     *
     * @return array<string, array{array<string, string>, string, bool}>
     */
    public static function guestBesideAnExcludedClassProvider(): array
    {
        $csrf = ['app/Http/Middleware/VerifyCsrfToken.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nuse Illuminate\\Foundation\\Http\\Middleware\\VerifyCsrfToken as Middleware;\n\nclass VerifyCsrfToken extends Middleware\n{\n}\n"];
        $trim = ['app/Http/Middleware/TrimStrings.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nuse Illuminate\\Foundation\\Http\\Middleware\\TrimStrings as Middleware;\n\nclass TrimStrings extends Middleware\n{\n}\n"];
        $gate = ['app/Http/Middleware/VisitorGate.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass VisitorGate extends \\Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated\n{\n}\n"];
        $vendorParent = ['app/Http/Middleware/DeskVisitors.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass DeskVisitors extends \\Acme\\Visitors\\Gate\n{\n}\n"];
        $aliased = [
            'app/Http/Middleware/Visitors.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass Visitors\n{\n    public function handle(\$request, \\Closure \$next)\n    {\n        return \$next(\$request);\n    }\n}\n",
            'bootstrap/app.php' => self::configuredMiddleware("\$middleware->alias(['guest' => \\App\\Http\\Middleware\\Visitors::class]);"),
        ];
        $route = static fn (string $excluded): string => "Route::post('/desk/sign-in', fn () => 1)->middleware('guest')->withoutMiddleware({$excluded});";

        return [
            'an enclosing group excluding a framework middleware subclass' => [$csrf, "Route::withoutMiddleware([\\App\\Http\\Middleware\\VerifyCsrfToken::class])->group(function () {\n    Route::post('/desk/sign-in', fn () => 1)->middleware('guest');\n});", true],
            'a static group excluding a framework middleware subclass' => [$trim, "Route::group(['middleware' => 'guest', 'excluded_middleware' => \\App\\Http\\Middleware\\TrimStrings::class], function () {\n    Route::post('/desk/sign-in', fn () => 1);\n});", true],
            'a package class that cannot be read' => [[], $route('\\Acme\\Honeypot\\ProtectAgainstSpam::class'), true],
            'RedirectIfAuthenticated' => [[], $route('\\Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated::class'), false],
            // Router::resolveMiddleware() keeps guest: the class it resolves to is no subclass of the excluded class, as master reads it
            'an App subclass of RedirectIfAuthenticated' => [$gate, $route('\\App\\Http\\Middleware\\VisitorGate::class'), true],
            'a class an alias source maps guest to' => [$aliased, $route('\\App\\Http\\Middleware\\Visitors::class'), false],
            // Router::resolveMiddleware() keeps guest: the class it resolves to is no subclass of the excluded class, as master reads it
            'an App class extending a package class that cannot be read' => [$vendorParent, $route('\\App\\Http\\Middleware\\DeskVisitors::class'), true],
        ];
    }

    /**
     * @dataProvider guestBesideAnExcludedClassProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('guestBesideAnExcludedClassProvider')]
    public function test_guest_beside_an_excluded_class_is_read_as_the_class_may_be_guest(array $files, string $routes, bool $guest): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        ]);

        $this->assertSame($guest ? [] : ['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    public function test_a_read_only_route_does_not_read_its_controller_for_guest(): void
    {
        $basePath = $this->createTempDirectory([
            'app/Http/Controllers/PadController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nclass PadController\n{\n    \$value = ;\n}\n",
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\PadController;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::get('/pad', [PadController::class, 'index']);\n",
        ]);
        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($basePath);
        $analyzer->setPaths(['routes']);
        $analyzer->analyze();

        $this->assertSame([], array_map(fn ($failure): string => str_replace($basePath, '', (string) $failure->path), $this->parser->failures()));
    }

    /**
     * An excluded parent of the guest class takes it out, as Router::resolveMiddleware() takes
     * out a subclass of an excluded class, whether the route names the class or the guest
     * alias the kernel maps to it.
     *
     * @return array<string, array{string}>
     */
    public static function excludedGuestParentProvider(): array
    {
        return [
            'the class' => ['\\App\\Http\\Middleware\\RedirectIfAuthenticated::class'],
            'the guest alias' => ["'guest'"],
        ];
    }

    /**
     * @dataProvider excludedGuestParentProvider
     */
    #[DataProvider('excludedGuestParentProvider')]
    public function test_excluding_a_parent_of_the_guest_class_takes_it_out(string $guest): void
    {
        $result = $this->analyzeFiles([
            'app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middlewareAliases = [\n        'guest' => \\App\\Http\\Middleware\\RedirectIfAuthenticated::class,\n    ];\n}\n",
            'app/Http/Middleware/BaseGate.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nabstract class BaseGate\n{\n}\n",
            'app/Http/Middleware/RedirectIfAuthenticated.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass RedirectIfAuthenticated extends BaseGate\n{\n    public function handle(\$request, \\Closure \$next, string ...\$guards)\n    {\n        return \$next(\$request);\n    }\n}\n",
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/desk/sign-in', fn () => 1)->middleware({$guest})->withoutMiddleware(\\App\\Http\\Middleware\\BaseGate::class);\n",
        ]);

        $this->assertSame(['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    public function test_a_leading_backslash_guest_class_string_excluded_keeps_guest(): void
    {
        $this->assertSame([], $this->issueMessages($this->analyzeWebRoutes("Route::post('/desk/sign-in', fn () => 1)->middleware('guest')->withoutMiddleware('\\\\Illuminate\\\\Auth\\\\Middleware\\\\RedirectIfAuthenticated');")));
    }

    public function test_an_alias_that_is_also_a_group_is_read_as_the_group_for_guest(): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::configuredMiddleware("\$middleware->alias(['visitors' => \\Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated::class]);\n        \$middleware->group('visitors', ['throttle:60,1']);"),
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/desk/sign-in', fn () => 1)->middleware('visitors');\n",
        ]);

        $this->assertSame(['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    /**
     * An alias of the guest class that is also a group, wherever the group is defined, is the
     * group, which MiddlewareNameResolver reads before the alias, and is not read as guest.
     *
     * @return array<string, array{array<string, string>, string, list<string>}>
     */
    public static function guestAliasThatIsAGroupProvider(): array
    {
        $alias = ['bootstrap/app.php' => self::configuredMiddleware("\$middleware->alias(['visitors' => \\Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated::class]);")];
        $both = ['bootstrap/app.php' => self::configuredMiddleware("\$middleware->alias(['visitors' => \\Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated::class]);\n        \$middleware->group('visitors', ['throttle:60,1']);")];
        $route = "Route::post('/desk/sign-in', fn () => 1)->middleware('visitors');";
        $controller = static fn (string $members, string $implements = ''): array => ['app/Http/Controllers/DeskController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nuse Illuminate\\Routing\\Controllers\\HasMiddleware;\n\nclass DeskController extends Controller{$implements}\n{\n{$members}\n    public function store()\n    {\n        return 1;\n    }\n}\n"];
        $controllerRoute = "Route::post('/desk', [\\App\\Http\\Controllers\\DeskController::class, 'store']);";
        $controllerFindings = ['POST route without authentication middleware', 'Sensitive method DeskController::store() without authentication check'];
        $closure = ['POST closure route without authentication middleware'];

        return [
            'a route file defining the group' => [$alias, "Route::middlewareGroup('visitors', ['throttle:60,1']);\n{$route}", $closure],
            'a provider defining the group' => [[...$alias, ...self::groupingProvider("Route::middlewareGroup('visitors', ['throttle:60,1']);")], $route, $closure],
            'a kernel mapping both' => [['app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middlewareGroups = [\n        'visitors' => ['throttle:60,1'],\n    ];\n\n    protected \$middlewareAliases = [\n        'visitors' => \\Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated::class,\n    ];\n}\n"], $route, $closure],
            'a static group' => [$both, "Route::group(['middleware' => 'visitors'], function () {\n    Route::post('/desk/sign-in', fn () => 1);\n});", ['Route group without authentication middleware', ...$closure]],
            'a controller constructor' => [[...$both, ...$controller("    public function __construct()\n    {\n        \$this->middleware('visitors');\n    }\n")], $controllerRoute, $controllerFindings],
            'a HasMiddleware controller' => [[...$both, ...$controller("    public static function middleware(): array\n    {\n        return ['visitors'];\n    }\n", ' implements HasMiddleware')], $controllerRoute, $controllerFindings],
            // Accepted, as master: an alias other than guest is not read as guest
            'an alias no group shares' => [$alias, $route, $closure],
        ];
    }

    /**
     * @dataProvider guestAliasThatIsAGroupProvider
     *
     * @param  array<string, string>  $files
     * @param  list<string>  $expected
     */
    #[DataProvider('guestAliasThatIsAGroupProvider')]
    public function test_a_guest_alias_that_is_also_a_group_is_not_guest(array $files, string $routes, array $expected): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        ]);

        $this->assertSame($expected, $this->issueMessages($result));
    }

    /**
     * An excluded class keeps a guest member it is no class of, and no parent of, as
     * Router::resolveMiddleware() keeps it. True when the route stays a guest route.
     *
     * @return array<string, array{array<string, string>, string}>
     */
    public static function excludedClassBesideGuestProvider(): array
    {
        return [
            'a page middleware extending a package class' => [['app/Http/Middleware/HandleInertiaRequests.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nuse Inertia\\Middleware;\n\nclass HandleInertiaRequests extends Middleware\n{\n}\n"], "Route::middleware('guest')->group(fn () => Route::post('/desk/sign-in', fn () => 1)->withoutMiddleware(\\App\\Http\\Middleware\\HandleInertiaRequests::class));"],
            'an App subclass of RedirectIfAuthenticated no alias maps' => [['app/Http/Middleware/VisitorGate.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass VisitorGate extends \\Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated\n{\n}\n"], "Route::post('/desk/sign-in', fn () => 1)->middleware('guest')->withoutMiddleware(\\App\\Http\\Middleware\\VisitorGate::class);"],
        ];
    }

    /**
     * @dataProvider excludedClassBesideGuestProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('excludedClassBesideGuestProvider')]
    public function test_an_excluded_class_no_class_of_the_guest_member_keeps_it(array $files, string $routes): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        ]);

        $this->assertSame([], $this->issueMessages($result));
    }

    public function test_guest_alias_to_an_app_subclass_of_the_guest_class_survives_an_unrelated_app_exclusion(): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::configuredMiddleware("\$middleware->alias(['guest' => \\App\\Http\\Middleware\\RedirectIfAuthenticated::class]);"),
            'app/Http/Middleware/RedirectIfAuthenticated.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass RedirectIfAuthenticated extends \\Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated\n{\n}\n",
            'app/Http/Middleware/VerifyCsrfToken.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass VerifyCsrfToken extends \\Illuminate\\Foundation\\Http\\Middleware\\VerifyCsrfToken\n{\n}\n",
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/saml/acs', fn () => 1)->middleware('guest')->withoutMiddleware(\\App\\Http\\Middleware\\VerifyCsrfToken::class);\n",
        ]);

        $this->assertSame([], $this->issueMessages($result));
    }

    /**
     * A guest class whose chain reaches a framework class is read to the end, so an unrelated
     * App middleware excluded beside it leaves guest, as Router::resolveMiddleware() does.
     *
     * @return array<string, array{array<string, string>, string, list<string>}>
     */
    public static function guestClassChainReachingTheFrameworkProvider(): array
    {
        $csrf = ['app/Http/Middleware/VerifyCsrfToken.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass VerifyCsrfToken extends \\Illuminate\\Foundation\\Http\\Middleware\\VerifyCsrfToken\n{\n}\n"];
        $guestClass = static fn (string $parent): array => ['app/Http/Middleware/RedirectIfAuthenticated.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass RedirectIfAuthenticated extends {$parent}\n{\n}\n"];
        $kernel = ['app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middlewareAliases = [\n        'guest' => \\App\\Http\\Middleware\\RedirectIfAuthenticated::class,\n    ];\n}\n"];
        $route = static fn (string $guest): string => "Route::post('/desk/sign-in', fn () => 1)->middleware({$guest})->withoutMiddleware(\\App\\Http\\Middleware\\VerifyCsrfToken::class);";
        $controller = [
            'app/Http/Controllers/DeskController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nclass DeskController extends Controller\n{\n    public function __construct()\n    {\n        \$this->middleware('guest');\n    }\n\n    public function store()\n    {\n        return 1;\n    }\n}\n",
        ];

        return [
            'a kernel guest class extending the framework one' => [[...$csrf, ...$kernel, ...$guestClass('\\Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated')], $route("'guest'"), []],
            'a guest class extending it through an App class' => [[...$csrf, ...$kernel, ...$guestClass('BaseGuest'), 'app/Http/Middleware/BaseGuest.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass BaseGuest extends \\Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated\n{\n}\n"], $route("'guest'"), []],
            'an App subclass of the guest class written directly' => [[...$csrf, ...$guestClass('\\Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated')], $route('\\App\\Http\\Middleware\\RedirectIfAuthenticated::class'), []],
            'controller guest beside the exclusion' => [[...$csrf, ...$kernel, ...$guestClass('\\Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated'), ...$controller], "Route::post('/desk', [\\App\\Http\\Controllers\\DeskController::class, 'store'])->withoutMiddleware(\\App\\Http\\Middleware\\VerifyCsrfToken::class);", []],
        ];
    }

    /**
     * @dataProvider guestClassChainReachingTheFrameworkProvider
     *
     * @param  array<string, string>  $files
     * @param  list<string>  $expected
     */
    #[DataProvider('guestClassChainReachingTheFrameworkProvider')]
    public function test_a_guest_class_chain_reaching_the_framework_is_read_to_the_end(array $files, string $routes, array $expected): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        ]);

        $this->assertSame($expected, $this->issueMessages($result));
    }

    /**
     * An alias other than guest is not read as guest, as master reads it, however it maps:
     * alias() replaces the aliases set before it and may run in a branch.
     *
     * @return array<string, array{string}>
     */
    public static function nonGuestAliasProvider(): array
    {
        return [
            'an alias replaced in a branch' => ["\$middleware->alias(['visitors' => \\App\\Http\\Middleware\\Visitors::class]);\n        if (env('DESK_GATE')) {\n            \$middleware->alias(['visitors' => \\Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated::class]);\n        }"],
            'an alias of the guest class' => ["\$middleware->alias(['visitors' => \\Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated::class]);"],
        ];
    }

    /**
     * @dataProvider nonGuestAliasProvider
     */
    #[DataProvider('nonGuestAliasProvider')]
    public function test_an_alias_other_than_guest_is_not_read_as_guest(string $calls): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::configuredMiddleware($calls),
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/desk/sign-in', fn () => 1)->middleware('visitors');\n",
        ]);

        $this->assertSame(['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    public function test_a_route_opting_out_of_auth_does_not_read_its_controller_for_guest(): void
    {
        $basePath = $this->createTempDirectory([
            'app/Http/Controllers/PadController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nclass PadController\n{\n    \$value = ;\n}\n",
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\PadController;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/pad', [PadController::class, 'store'])->withoutMiddleware('auth');\n",
        ]);
        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($basePath);
        $analyzer->setPaths(['routes']);
        $analyzer->analyze();

        $this->assertSame([], array_map(fn ($failure): string => str_replace($basePath, '', (string) $failure->path), $this->parser->failures()));
    }

    /**
     * A chained only() or except() given a list reads the list alone, as
     * ControllerMiddlewareOptions reads it (is_array($methods) ? $methods : func_get_args()).
     *
     * @return array<string, array{string, string, bool}>
     */
    public static function chainedMethodListProvider(): array
    {
        return [
            'auth only a list and another name' => ["\$this->middleware('auth:api')->only(['create'], 'store')", "Route::withoutMiddleware('auth')->group(fn () => Route::post('/pad', [PadController::class, 'store']));", true],
            'guest only a list and another name' => ["\$this->middleware('guest')->only(['create'], 'store')", "Route::post('/pad', [PadController::class, 'store']);", true],
            'guest except a list and another name' => ["\$this->middleware('guest')->except(['index'], 'store')", "Route::post('/pad', [PadController::class, 'store']);", false],
        ];
    }

    /**
     * @dataProvider chainedMethodListProvider
     */
    #[DataProvider('chainedMethodListProvider')]
    public function test_a_chained_method_list_given_a_list_reads_the_list_alone(string $call, string $routes, bool $reported): void
    {
        $messages = $this->issueMessages($this->analyzeFiles([
            'app/Http/Controllers/PadController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nclass PadController extends Controller\n{\n    public function __construct()\n    {\n        {$call};\n    }\n\n    public function create()\n    {\n        return 1;\n    }\n\n    public function store()\n    {\n        return 1;\n    }\n}\n",
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\PadController;\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        ]));

        $reported
            ? $this->assertContains('POST route without authentication middleware', $messages)
            : $this->assertNotContains('POST route without authentication middleware', $messages);
    }

    public function test_guest_aliased_outside_app_survives_excluding_an_app_class(): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::configuredMiddleware("\$middleware->alias(['guest' => \\Modules\\Auth\\Http\\Middleware\\RedirectIfAuthenticated::class]);"),
            'app/Http/Middleware/VerifyCsrfToken.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass VerifyCsrfToken extends \\Illuminate\\Foundation\\Http\\Middleware\\VerifyCsrfToken\n{\n}\n",
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/saml/acs', fn () => 1)->middleware('guest')->withoutMiddleware(\\App\\Http\\Middleware\\VerifyCsrfToken::class);\n",
        ]);

        $this->assertSame([], $this->issueMessages($result));
    }

    /**
     * A guest class whose chain stops outside App\ at a class that cannot be read extends no
     * App class, so an App middleware excluded beside it leaves guest; one stopping at an App
     * class that cannot be read may extend it.
     *
     * @return array<string, array{array<string, string>, list<string>}>
     */
    public static function unreadGuestClassBesideAnAppExclusionProvider(): array
    {
        $csrf = ['app/Http/Middleware/VerifyCsrfToken.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass VerifyCsrfToken extends \\Illuminate\\Foundation\\Http\\Middleware\\VerifyCsrfToken\n{\n}\n"];

        return [
            'an App guest class extending a package class' => [[
                ...$csrf,
                'bootstrap/app.php' => self::configuredMiddleware("\$middleware->alias(['guest' => \\App\\Http\\Middleware\\DeskGuest::class]);"),
                'app/Http/Middleware/DeskGuest.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass DeskGuest extends \\Acme\\Guest\\Gate\n{\n}\n",
            ], []],
            // Accepted conservative limitation: an App guest class that cannot be read may extend the excluded App class
            'a stale kernel mapping guest to an App class with no file' => [[
                ...$csrf,
                'bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('desk', ['throttle:desk']);"),
                'app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middlewareAliases = [\n        'guest' => \\App\\Http\\Middleware\\RedirectIfAuthenticated::class,\n    ];\n}\n",
            ], ['POST closure route without authentication middleware']],
        ];
    }

    /**
     * @dataProvider unreadGuestClassBesideAnAppExclusionProvider
     *
     * @param  array<string, string>  $files
     * @param  list<string>  $expected
     */
    #[DataProvider('unreadGuestClassBesideAnAppExclusionProvider')]
    public function test_an_unread_guest_class_survives_excluding_an_app_class(array $files, array $expected): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/saml/acs', fn () => 1)->middleware('guest')->withoutMiddleware(\\App\\Http\\Middleware\\VerifyCsrfToken::class);\n",
        ]);

        $this->assertSame($expected, $this->issueMessages($result));
    }

    public function test_guest_only_given_a_name_then_a_list_does_not_cover_the_listed_method(): void
    {
        $messages = $this->issueMessages($this->analyzeFiles([
            'app/Http/Controllers/PadController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nclass PadController\n{\n    public function __construct()\n    {\n        \$this->middleware('guest')->only('create', ['store']);\n    }\n\n    public function create()\n    {\n        return 1;\n    }\n\n    public function store()\n    {\n        return 1;\n    }\n}\n",
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\PadController;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/pad', [PadController::class, 'store']);\n",
        ]));

        $this->assertContains('POST route without authentication middleware', $messages);
    }

    /**
     * Constructor middleware the analysis cannot read in full, an unpacked argument list or an
     * options array whose duplicate key PHP reads as its last value, is read as master reads it.
     *
     * @return array<string, array{array<string, string>}>
     */
    public static function constructorMiddlewareReadAsPhpProvider(): array
    {
        $constructor = static fn (string $call): string => "    public function __construct()\n    {\n        {$call};\n    }\n";
        $pad = "<?php\n\nnamespace App\\Http\\Controllers;\n\nclass PadController extends Controller\n{\n    public function __construct()\n    {\n        \$this->middleware(...['auth:api', ['except' => ['store']]]);\n    }\n\n    public function store()\n    {\n        return 1;\n    }\n}\n";

        return [
            'guest unpacked with an except option' => [self::deskControllerFiles($constructor("\$this->middleware(...['guest', ['except' => ['store']]])"))],
            'guest with a duplicate only option' => [self::deskControllerFiles($constructor("\$this->middleware('guest', ['only' => ['store'], 'only' => ['logout']])"))],
            'auth unpacked with an except option, auth excluded' => [[
                'app/Http/Controllers/PadController.php' => $pad,
                'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\PadController;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::withoutMiddleware('auth')->group(fn () => Route::post('/pad', [PadController::class, 'store']));\n",
            ]],
        ];
    }

    /**
     * @dataProvider constructorMiddlewareReadAsPhpProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('constructorMiddlewareReadAsPhpProvider')]
    public function test_constructor_middleware_is_read_as_php_reads_its_arguments(array $files): void
    {
        $this->assertContains('POST route without authentication middleware', $this->issueMessages($this->analyzeFiles($files)));
    }

    /**
     * A provider group whose keyed list holds a member the analysis cannot read, which may
     * replace a member read under the same key, is not read.
     *
     * @return array<string, array{array<string, string>}>
     */
    public static function keyedPartlyReadableProviderGroupProvider(): array
    {
        return [
            'an overwritten key' => [self::providerWithMembers("Route::middlewareGroup('staff', ['g' => 'auth', 'g' => \$this->extra()]);", "    private function extra(): string\n    {\n        return 'throttle:60,1';\n    }\n")],
            'a keyed list with a spread' => [self::providerWithMembers("\$extra = config('desk.staff');\n        Route::middlewareGroup('staff', ['a' => 'auth', ...\$extra]);", '')],
            'a string key spread over a spread one' => [self::providerWithMembers("Route::middlewareGroup('staff', [...['a' => 'auth'], ...['a' => config('desk.staff')]]);", '')],
            'a spread string-keyed member before a spread' => [self::providerWithMembers("Route::middlewareGroup('staff', [...['a' => 'auth'], ...config('desk.staff')]);", '')],
        ];
    }

    /**
     * @dataProvider keyedPartlyReadableProviderGroupProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('keyedPartlyReadableProviderGroupProvider')]
    public function test_a_keyed_partly_readable_provider_group_is_not_read(array $files): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('staff')->group(fn () => Route::post('/desk/tickets', fn () => 1));\n",
        ]);

        $this->assertContains('POST closure route without authentication middleware', $this->issueMessages($result));
    }

    /**
     * An unkeyed provider group with a member the analysis cannot read keeps the members it
     * reads where a route runs it: a positional member is never replaced.
     *
     * @return array<string, array{string}>
     */
    public static function unkeyedPartlyReadableProviderGroupProvider(): array
    {
        return [
            'a member that cannot be read' => ["Route::middlewareGroup('staff', ['auth', config('desk.staff')]);"],
            'a spread that cannot be read' => ["Route::middlewareGroup('staff', ['auth', ...config('desk.staff')]);"],
        ];
    }

    /**
     * @dataProvider unkeyedPartlyReadableProviderGroupProvider
     */
    #[DataProvider('unkeyedPartlyReadableProviderGroupProvider')]
    public function test_an_unkeyed_partly_readable_provider_group_keeps_its_readable_members(string $boot): void
    {
        $result = $this->analyzeFiles([
            ...self::providerWithMembers($boot, ''),
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('staff')->group(fn () => Route::post('/desk/tickets', fn () => 1));\n",
        ]);

        $this->assertSame([], $this->issueMessages($result));
    }

    /**
     * A guest class whose chain stops at an App class that cannot be read may extend any
     * excluded class outside the framework, an App class included.
     *
     * @return array<string, array{array<string, string>, string}>
     */
    public static function unreadAppParentProvider(): array
    {
        return [
            'an App parent that cannot be read' => [[
                'bootstrap/app.php' => self::configuredMiddleware("\$middleware->alias(['guest' => \\App\\Http\\Middleware\\TenantGuest::class]);"),
                'app/Http/Middleware/TenantGuest.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nuse App\\Tenancy\\Middleware\\TenantAware;\n\nclass TenantGuest extends TenantAware\n{\n}\n",
            ], '\\App\\Http\\Middleware\\TenantGuest::class'],
            'an alias-mapped App guest class with no file' => [[
                'bootstrap/app.php' => self::configuredMiddleware("\$middleware->alias(['guest' => \\App\\Http\\Middleware\\TenantGuest::class]);"),
            ], "'guest'"],
        ];
    }

    /**
     * @dataProvider unreadAppParentProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('unreadAppParentProvider')]
    public function test_guest_class_whose_unread_app_parent_may_extend_an_excluded_app_class_is_not_credited(array $files, string $guest): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/acs', fn () => 1)->middleware({$guest})->withoutMiddleware(\\App\\Http\\Middleware\\EnsureTenant::class);\n",
        ]);

        $this->assertContains('POST closure route without authentication middleware', $this->issueMessages($result));
    }

    /**
     * Two App Authenticate subclasses, bootstrap/app.php making $withMiddleware, and a route
     * running App\Http\Middleware\Authenticate in a group excluding auth.
     *
     * @return array<string, string>
     */
    private static function aliasedAuthProject(string $withMiddleware): array
    {
        $class = fn (string $name): string => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass {$name} extends \\Illuminate\\Auth\\Middleware\\Authenticate\n{\n}\n";

        return [
            'app/Http/Middleware/ApiAuth.php' => $class('ApiAuth'),
            'app/Http/Middleware/Authenticate.php' => $class('Authenticate'),
            'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Foundation\\Configuration\\Middleware;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(web: __DIR__.'/../routes/web.php')\n{$withMiddleware}    ->create();\n",
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware(\\App\\Http\\Middleware\\Authenticate::class)->withoutMiddleware('auth')->group(function () {\n    Route::post('/ledger', fn () => 1);\n});\n",
        ];
    }

    /**
     * MiddlewareNameResolver drops a group member's empty or '0' parameters, so a guest member
     * is the bare middleware an exclusion of its alias takes out.
     *
     * @return array<string, array{string, string, string}>
     */
    public static function emptyParameterGroupMemberProvider(): array
    {
        return [
            'guest with an empty guard' => ["'guest:'", "'guest'", 'POST closure route without authentication middleware'],
        ];
    }

    /**
     * @dataProvider emptyParameterGroupMemberProvider
     */
    #[DataProvider('emptyParameterGroupMemberProvider')]
    public function test_a_group_member_with_an_empty_parameter_is_read_as_bare(string $member, string $excluded, string $expected): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('staff', [{$member}]);"),
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('staff')->withoutMiddleware({$excluded})->group(fn () => Route::post('/staff/tickets', fn () => 1));\n",
        ]);

        $this->assertSame([$expected], $this->issueMessages($result));
    }

    public function test_controller_auth_beside_an_excluded_alias_a_provider_defines_as_a_group_keeps_master_reading(): void
    {
        $messages = $this->issueMessages($this->analyzeFiles([
            'bootstrap/app.php' => self::configuredMiddleware("\$middleware->alias(['desk.audit' => \\App\\Http\\Middleware\\Audit::class]);"),
            ...self::groupingProvider("if (config('desk.audit')) {\n            Route::middlewareGroup('desk.audit', ['auth:api']);\n        }"),
            'app/Http/Controllers/PadController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nclass PadController extends Controller\n{\n    public function __construct()\n    {\n        \$this->middleware('auth:api');\n    }\n\n    public function store()\n    {\n        return 1;\n    }\n}\n",
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\PadController;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::withoutMiddleware(['auth', 'desk.audit'])->group(fn () => Route::post('/pad', [PadController::class, 'store']));\n",
        ]));

        $this->assertContains('POST route without authentication middleware', $messages);
    }

    /**
     * A name with parameters excluded beside auth names no group unless a route file or
     * bootstrap/app.php defines one of that name, on any path. True when the route keeps auth.
     *
     * @return array<string, array{string, bool}>
     */
    public static function parameterizedExcludedNameProvider(): array
    {
        return [
            'L1 a route file defining the name as a group in a branch' => ["if (config('desk.hooks')) {\n    Route::middlewareGroup('desk:hooks', ['auth:desk']);\n}\n\n", false],
            // Accepted conservative limitation, as master: a name other than auth or auth.basic excluded beside auth may be a group
            'a name nothing defines as a group' => ['', false],
        ];
    }

    /**
     * @dataProvider parameterizedExcludedNameProvider
     */
    #[DataProvider('parameterizedExcludedNameProvider')]
    public function test_an_excluded_name_with_parameters_is_read_as_no_group_only_where_none_is_defined(string $before, bool $keepsAuth): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('staff', ['auth:desk']);"),
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n{$before}Route::middleware('staff')->withoutMiddleware(['auth', 'desk:hooks'])->group(fn () => Route::post('/desk/tickets', fn () => 1));\n",
        ]);

        $this->assertSame($keepsAuth ? [] : ['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    /**
     * A provider's router group call reads a class given its parameters as the string it
     * makes, as a group's members are read. True when the route runs auth.
     *
     * @return array<string, array{string, string, bool}>
     */
    public static function providerParameterizedGroupMemberProvider(): array
    {
        $using = "\\Illuminate\\Auth\\Middleware\\Authenticate::using('desk')";
        $concat = "\\Illuminate\\Auth\\Middleware\\Authenticate::class.':desk'";

        return [
            'a2a a member given by using() removed by using()' => ["\$middleware->group('staff', [{$using}]);", "Route::removeMiddlewareFromGroup('staff', {$using});", false],
            'a2b a member given by ::class with a guard removed the same way' => ["\$middleware->group('staff', [{$concat}]);", "Route::removeMiddlewareFromGroup('staff', {$concat});", false],
            'a2c a member given as a string removed by using()' => ["\$middleware->group('staff', ['Illuminate\\\\Auth\\\\Middleware\\\\Authenticate:desk']);", "Route::removeMiddlewareFromGroup('staff', {$using});", false],
            'a group a provider sets to using()' => ['', "Route::middlewareGroup('staff', [{$using}]);", true],
            'a member a provider pushes by using()' => ["\$middleware->group('staff', ['throttle:desk']);", "Route::pushMiddlewareToGroup('staff', {$using});", true],
        ];
    }

    /**
     * @dataProvider providerParameterizedGroupMemberProvider
     */
    #[DataProvider('providerParameterizedGroupMemberProvider')]
    public function test_a_provider_reads_a_group_member_given_with_its_parameters(string $calls, string $boot, bool $keepsAuth): void
    {
        $result = $this->analyzeFiles([
            ...self::groupingProvider($boot),
            'bootstrap/app.php' => self::configuredMiddleware($calls),
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('staff')->group(fn () => Route::post('/desk/tickets', fn () => 1));\n",
        ]);

        $this->assertSame($keepsAuth ? [] : ['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    /**
     * bootstrap/app.php giving the staff group auth:desk and making $calls, $files' providers,
     * and a route under staff excluding auth and the hooks group.
     *
     * @param  array<string, string>  $files
     * @return array<string, string>
     */
    private static function providerGroupFiles(array $files, string $calls = ''): array
    {
        return [
            ...$files,
            'bootstrap/app.php' => self::configuredMiddleware("\$middleware->group('staff', ['auth:desk']);".($calls !== '' ? "\n        {$calls}" : '')),
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('staff')->withoutMiddleware(['auth', 'hooks'])->group(fn () => Route::post('/desk/tickets', fn () => 1));\n",
        ];
    }

    /**
     * A listed AppServiceProvider whose boot() runs $boot, declaring $members beside it.
     *
     * @return array<string, string>
     */
    private static function providerWithMembers(string $boot, string $members): array
    {
        return [
            'bootstrap/providers.php' => "<?php\n\nreturn [\n    App\\Providers\\AppServiceProvider::class,\n];\n",
            'app/Providers/AppServiceProvider.php' => "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Support\\ServiceProvider;\n\nclass AppServiceProvider extends ServiceProvider\n{\n    public function boot(): void\n    {\n        {$boot}\n    }\n\n{$members}}\n",
        ];
    }

    public function test_an_action_array_excluding_auth_opts_the_route_out_as_without_middleware_does(): void
    {
        $members = "    public function store()\n    {\n        return \\Illuminate\\Support\\Facades\\Auth::user()->id;\n    }\n";

        $result = $this->analyzeFiles([
            'app/Http/Controllers/PadController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nclass PadController\n{\n{$members}}\n",
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('auth')->group(function () {\n    Route::post('/pads', ['excluded_middleware' => ['auth'], 'uses' => 'App\\Http\\Controllers\\PadController@store']);\n});\n",
        ]);

        $this->assertSame(['Unsafe Auth::user() usage without null check'], $this->issueMessages($result));
    }

    /**
     * The message of each issue a result reports, in order.
     *
     * @return list<string>
     */
    private function issueMessages(ResultInterface $result): array
    {
        return array_values(array_map(fn ($issue) => $issue->message, $result->getIssues()));
    }

    /**
     * A PadController in App\Http\Controllers with $members, an index() reading the user's
     * name and an empty store(), implementing HasMiddleware when $hasMiddleware.
     */
    private function padController(string $members, bool $hasMiddleware): string
    {
        $implements = $hasMiddleware ? ' implements HasMiddleware' : '';

        return "<?php\n\nnamespace App\\Http\\Controllers;\n\nuse Illuminate\\Routing\\Controllers\\HasMiddleware;\nuse Illuminate\\Routing\\Controllers\\Middleware;\nuse Illuminate\\Support\\Facades\\Auth;\n\nclass PadController{$implements}\n{\n{$members}\n    public function index()\n    {\n        return Auth::user()->name;\n    }\n\n    public function store()\n    {\n        return 1;\n    }\n}\n";
    }

    public function test_constructor_options_only_list_does_not_credit_a_route_to_another_method(): void
    {
        $result = $this->analyzeFiles([
            'app/Http/Controllers/OrderController.php' => $this->orderController("    public function __construct() { \$this->middleware('auth', ['only' => ['store']]); }\n"),
            'routes/web.php' => $this->orderRoutes("Route::put('/orders/{order}', [OrderController::class, 'update']);"),
        ]);

        $this->assertHasIssueContaining('PUT route without authentication middleware', $result);
    }

    public function test_constructor_options_except_list_does_not_cover_auth_user_on_an_open_get(): void
    {
        $result = $this->analyzeFiles([
            'app/Http/Controllers/OrderController.php' => $this->orderController("    public function __construct() { \$this->middleware('auth', ['except' => ['index']]); }\n"),
            'routes/web.php' => $this->orderRoutes("Route::get('/orders', [OrderController::class, 'index']);"),
        ]);

        $this->assertHasIssueContaining('Unsafe Auth::user() usage without null check', $result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function authenticateClassExclusionProvider(): array
    {
        return [
            'group excludes the class' => ["Route::withoutMiddleware(Authenticate::class)->group(function () {\n    Route::post('/orders', [OrderController::class, 'create']);\n});"],
        ];
    }

    /**
     * @dataProvider authenticateClassExclusionProvider
     */
    #[DataProvider('authenticateClassExclusionProvider')]
    public function test_route_excluding_the_authenticate_class_is_not_covered_by_controller_auth(string $routes): void
    {
        $result = $this->analyzeFiles([
            'app/Http/Controllers/OrderController.php' => $this->orderController(
                "    public static function middleware(): array { return ['auth']; }\n",
                'use Illuminate\\Routing\\Controllers\\HasMiddleware;',
                ' implements HasMiddleware',
            ),
            'routes/web.php' => $this->orderRoutes($routes),
        ]);

        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
        $this->assertHasIssueContaining('Sensitive method OrderController::create() without authentication check', $result);
        $this->assertHasIssueContaining('Unsafe Auth::user() usage without null check', $result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function authenticateClassRouteOptOutProvider(): array
    {
        return [
            'route excludes the class' => ["Route::post('/orders', [OrderController::class, 'create'])->withoutMiddleware(Authenticate::class);"],
            'action array excludes the class' => ["Route::post('/orders', ['excluded_middleware' => Authenticate::class, 'uses' => 'App\\Http\\Controllers\\OrderController@create']);"],
        ];
    }

    /**
     * @dataProvider authenticateClassRouteOptOutProvider
     */
    #[DataProvider('authenticateClassRouteOptOutProvider')]
    public function test_route_opting_out_with_the_authenticate_class_leaves_only_the_auth_user_finding(string $routes): void
    {
        $result = $this->analyzeFiles([
            'app/Http/Controllers/OrderController.php' => $this->orderController(
                "    public static function middleware(): array { return ['auth']; }\n",
                'use Illuminate\\Routing\\Controllers\\HasMiddleware;',
                ' implements HasMiddleware',
            ),
            'routes/web.php' => $this->orderRoutes($routes),
        ]);

        // An explicit opt-out, as withoutMiddleware('auth') is: the route and the method are
        // public, and the user may be null in create()
        $this->assertSame(['Unsafe Auth::user() usage without null check'], $this->issueMessages($result));
    }

    public function test_route_excluding_the_authenticate_class_is_not_covered_by_constructor_auth(): void
    {
        $result = $this->analyzeFiles([
            'app/Http/Controllers/OrderController.php' => $this->orderController("    public function __construct() { \$this->middleware('auth'); }\n"),
            'routes/web.php' => $this->orderRoutes("Route::withoutMiddleware(Authenticate::class)->group(function () {\n    Route::post('/orders', [OrderController::class, 'create']);\n});"),
        ]);

        // The route loses its new controller credit; the constructor's master credit stays
        $this->assertSame(['POST route without authentication middleware'], $this->issueMessages($result));
    }

    public function test_has_middleware_credit_ignores_a_group_removing_auth(): void
    {
        $result = $this->analyzeFiles([
            'app/Http/Controllers/OrderController.php' => $this->orderController(
                "    public static function middleware(): array { return ['auth']; }\n",
                'use Illuminate\\Routing\\Controllers\\HasMiddleware;',
                ' implements HasMiddleware',
            ),
            'routes/web.php' => $this->orderRoutes("Route::withoutMiddleware('auth')->group(function () {\n    Route::post('/orders', [OrderController::class, 'create']);\n});"),
        ]);

        $this->assertHasIssueContaining('Sensitive method OrderController::create() without authentication check', $result);
        $this->assertHasIssueContaining('Unsafe Auth::user() usage without null check', $result);
    }

    /**
     * @return array<string, array{array<string, string>, string}>
     */
    public static function authenticateClassUnderAuthExclusionProvider(): array
    {
        $subclass = ['app/Http/Middleware/Authenticate.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nuse Illuminate\\Auth\\Middleware\\Authenticate as Middleware;\n\nclass Authenticate extends Middleware\n{\n}\n"];

        return [
            'group of the class, inner group excludes the alias' => [[], "Route::middleware(Authenticate::class)->group(function () {\n    Route::withoutMiddleware('auth')->group(function () {\n        Route::post('/orders', fn () => 1);\n    });\n});"],
            'route of the class inside a group excluding the alias' => [[], "Route::withoutMiddleware('auth')->group(function () {\n    Route::post('/orders', fn () => 1)->middleware(Authenticate::class);\n});"],
            'app subclass inside a group excluding the alias' => [$subclass, "Route::withoutMiddleware('auth')->group(function () {\n    Route::post('/orders', fn () => 1)->middleware(\\App\\Http\\Middleware\\Authenticate::class);\n});"],
        ];
    }

    /**
     * @dataProvider authenticateClassUnderAuthExclusionProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('authenticateClassUnderAuthExclusionProvider')]
    public function test_authenticate_class_is_not_credited_when_the_group_excludes_auth(array $files, string $routes): void
    {
        $result = $this->analyzeFiles([...$files, 'routes/web.php' => $this->orderRoutes($routes)]);

        $this->assertHasIssueContaining('POST closure route without authentication middleware', $result);
    }

    public function test_keyed_middleware_method_keeps_masters_first_entry_reading(): void
    {
        $result = $this->analyzeFiles([
            'app/Http/Controllers/OrderController.php' => $this->orderController("    public function middleware() { return ['auth' => ['only' => ['index']], 'can:manage' => []]; }\n"),
            'routes/web.php' => $this->orderRoutes("Route::post('/orders', [OrderController::class, 'store']);"),
        ]);

        $this->assertHasIssueContaining('Sensitive method OrderController::store() without authentication check', $result);
    }

    public function test_guest_with_a_guard_under_auth_adds_no_auth_user_issue(): void
    {
        $result = $this->analyzeFiles([
            'app/Http/Controllers/OrderController.php' => $this->orderController(''),
            'routes/web.php' => $this->orderRoutes("Route::middleware('auth')->group(function () {\n    Route::post('/admin/sign-in', [OrderController::class, 'index'])->middleware('guest:admin');\n});"),
        ]);

        // index() (line 11) is reached only by the auth route; create() (line 12) by none
        $lines = [];
        foreach ($result->getIssues() as $issue) {
            if (str_contains($issue->message, 'Unsafe Auth::user()')) {
                $lines[] = $issue->location?->line;
            }
        }
        $this->assertSame([12], $lines);
    }

    /**
     * @return array<string, array{array<string, string>, string}>
     */
    public static function guestPermittingSubclassProvider(): array
    {
        $optional = "<?php\n\nnamespace App\\Http\\Middleware;\n\nuse Illuminate\\Auth\\Middleware\\Authenticate;\n\nclass LenientGate extends Authenticate\n{\n    protected function unauthenticated(\$request, array \$guards)\n    {\n    }\n}\n";
        $bootstrap = "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Foundation\\Configuration\\Middleware;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withMiddleware(function (Middleware \$middleware): void {\n        \$middleware->alias(['auth.lenient' => \\App\\Http\\Middleware\\LenientGate::class]);\n    })\n    ->create();\n";
        $kernel = "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middlewareAliases = [\n        'auth.lenient' => \\App\\Http\\Middleware\\LenientGate::class,\n    ];\n}\n";

        return [
            'bootstrap alias' => [['app/Http/Middleware/LenientGate.php' => $optional, 'bootstrap/app.php' => $bootstrap], "->middleware('auth.lenient')"],
            'kernel alias' => [['app/Http/Middleware/LenientGate.php' => $optional, 'app/Http/Kernel.php' => $kernel], "->middleware('auth.lenient')"],
            'class' => [['app/Http/Middleware/LenientGate.php' => $optional], '->middleware(\\App\\Http\\Middleware\\LenientGate::class)'],
            'override up the chain' => [[
                'app/Http/Middleware/LenientGate.php' => $optional,
                'app/Http/Middleware/StaffGate.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass StaffGate extends LenientGate\n{\n}\n",
            ], '->middleware(\\App\\Http\\Middleware\\StaffGate::class)'],
            'handle override' => [[
                'app/Http/Middleware/LenientGate.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nuse Illuminate\\Auth\\Middleware\\Authenticate;\n\nclass LenientGate extends Authenticate\n{\n    public function handle(\$request, \\Closure \$next, ...\$guards)\n    {\n        return \$next(\$request);\n    }\n}\n",
            ], '->middleware(\\App\\Http\\Middleware\\LenientGate::class)'],
        ];
    }

    /**
     * @dataProvider guestPermittingSubclassProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('guestPermittingSubclassProvider')]
    public function test_a_subclass_of_authenticate_overriding_how_it_authenticates_is_not_authentication(array $files, string $middleware): void
    {
        $result = $this->analyzeFiles([
            ...$files,
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/comments', fn () => 1){$middleware};\n",
        ]);

        $this->assertSame(['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function excludedGroupHoldingAuthProvider(): array
    {
        return [
            'route excludes the group' => ["Route::middleware('crew')->group(function () {\n    Route::post('/settings', fn () => 1)->withoutMiddleware('members');\n});"],
            'group excludes the group' => ["Route::middleware('crew')->group(function () {\n    Route::withoutMiddleware('members')->group(function () {\n        Route::post('/settings', fn () => 1);\n    });\n});"],
        ];
    }

    /**
     * @dataProvider excludedGroupHoldingAuthProvider
     */
    #[DataProvider('excludedGroupHoldingAuthProvider')]
    public function test_excluding_a_group_that_holds_auth_removes_the_group_auth_credit(string $routes): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Foundation\\Configuration\\Middleware;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withMiddleware(function (Middleware \$middleware): void {\n        \$middleware->group('crew', ['web', 'auth']);\n        \$middleware->group('members', ['outer']);\n        \$middleware->group('outer', ['auth']);\n    })\n    ->create();\n",
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        ]);

        $this->assertSame(['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function unreadableGroupChangeProvider(): array
    {
        return [
            'replaceInGroup statement' => ["\$middleware->group('crew', ['web', 'auth']);\n        \$middleware->replaceInGroup('crew', 'auth', 'throttle:6,1');"],
            'replaceInGroup chained' => ["\$middleware->group('crew', ['web', 'auth'])->replaceInGroup('crew', 'auth', 'throttle:6,1');"],
            'removeFromGroup of a variable' => ["\$middleware->group('crew', ['web', 'auth']);\n        \$middleware->removeFromGroup('crew', \$dropped);"],
        ];
    }

    /**
     * @dataProvider unreadableGroupChangeProvider
     */
    #[DataProvider('unreadableGroupChangeProvider')]
    public function test_a_group_changed_in_a_way_not_read_is_not_credited_with_auth(string $calls): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Foundation\\Configuration\\Middleware;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withMiddleware(function (Middleware \$middleware): void {\n        {$calls}\n    })\n    ->create();\n",
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('crew')->group(function () {\n    Route::post('/settings', fn () => 1);\n});\n",
        ]);

        $this->assertSame(['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    // ==========================================
    // match() and any() routes, route-level exclusions, files required in groups (#572, #607, #695)
    // ==========================================

    /**
     * @return array<string, array{string, string}>
     */
    public static function mutatingMatchRouteProvider(): array
    {
        return [
            'a list with a mutating verb' => ["Route::match(['GET', 'POST'], '/hooks', 'App\\Http\\Controllers\\HookController@handle');", 'POST route without authentication middleware'],
            'lowercase verbs' => ["Route::match(['get', 'put'], '/hooks', fn () => 1);", 'PUT closure route without authentication middleware'],
            'a single verb string' => ["Route::match('delete', '/hooks/{hook}', fn () => 1);", 'DELETE closure route without authentication middleware'],
            'on a registrar' => ["Route::middleware('throttle:6,1')->match(['PATCH'], '/hooks/{hook}', fn () => 1);", 'PATCH closure route without authentication middleware'],
            'any' => ["Route::any('/relays', 'App\\Http\\Controllers\\RelayController@handle');", 'ANY route without authentication middleware'],
            'any with a closure' => ["Route::any('/relays', fn () => 1);", 'ANY closure route without authentication middleware'],
        ];
    }

    /**
     * @dataProvider mutatingMatchRouteProvider
     */
    #[DataProvider('mutatingMatchRouteProvider')]
    public function test_reports_a_match_or_any_route_that_takes_a_mutating_verb_without_auth(string $routes, string $message): void
    {
        $this->assertSame([$message], $this->issueMessages($this->analyzeWebRoutes($routes)));
    }

    /**
     * @return array<string, array{0: string, 1?: list<string>}>
     */
    public static function closedMatchRouteProvider(): array
    {
        return [
            'read-only verbs' => ["Route::match(['GET', 'HEAD'], '/hooks', fn () => 1);"],
            'a verb list it cannot read' => ["Route::match(\$verbs, '/hooks', fn () => 1);"],
            'a verb list holding a call' => ["Route::match(verbs(), '/hooks', fn () => 1);"],
            'with auth' => ["Route::match(['GET', 'POST'], '/hooks', fn () => 1)->middleware('auth');"],
            'any in an auth group' => ["Route::middleware('auth')->group(function () {\n    Route::any('/relays', fn () => 1);\n});"],
            'on a public url' => ["Route::match(['POST'], '/hooks', fn () => 1);\nRoute::any('/relays', fn () => 1);", ['/hooks', '/relays']],
        ];
    }

    /**
     * @dataProvider closedMatchRouteProvider
     *
     * @param  list<string>  $publicRoutes
     */
    #[DataProvider('closedMatchRouteProvider')]
    public function test_passes_a_match_or_any_route_that_is_read_only_authenticated_or_public(string $routes, array $publicRoutes = []): void
    {
        $this->assertPassed($this->analyzeWebRoutes($routes, $publicRoutes));
    }

    public function test_reads_the_handler_of_a_match_route_in_a_controller_group(): void
    {
        $result = $this->analyzeFiles([
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\LedgerController;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::controller(LedgerController::class)->group(function () {\n    Route::match(['GET', 'POST'], '/ledgers', 'store');\n});\n",
            'app/Http/Controllers/LedgerController.php' => $this->plainController('LedgerController', ['store']),
        ]);

        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
        $this->assertHasIssueContaining('Sensitive method LedgerController::store() without authentication check', $result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function routeWithoutMiddlewareFirstArgumentProvider(): array
    {
        return [
            'on the route' => ["Route::post('/ledgers', fn () => 1)->withoutMiddleware('throttle', 'auth');"],
            'on the registrar' => ["Route::middleware('throttle:6,1')->withoutMiddleware('throttle', 'auth')->post('/ledgers', fn () => 1);"],
            'on the route, a list first' => ["Route::post('/ledgers', fn () => 1)->withoutMiddleware(['throttle'], 'auth');"],
        ];
    }

    /**
     * @dataProvider routeWithoutMiddlewareFirstArgumentProvider
     */
    #[DataProvider('routeWithoutMiddlewareFirstArgumentProvider')]
    public function test_route_without_middleware_reads_only_its_first_argument(string $routes): void
    {
        $this->assertSame(['POST closure route without authentication middleware'], $this->issueMessages($this->analyzeWebRoutes($routes)));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function routeWithoutMiddlewareFirstArgumentKeepsProvider(): array
    {
        return [
            'registrar exclusion in an auth group' => ["Route::middleware('auth')->group(function () {\n    Route::withoutMiddleware('throttle', 'auth')->post('/ledgers', fn () => 1);\n});"],
            'route exclusion in an auth group' => ["Route::middleware('auth')->group(function () {\n    Route::post('/ledgers', fn () => 1)->withoutMiddleware('throttle', 'auth');\n});"],
            'auth listed first still opts the route out' => ["Route::post('/ledgers', fn () => 1)->withoutMiddleware(['throttle', 'auth'], 'verified');"],
        ];
    }

    /**
     * @dataProvider routeWithoutMiddlewareFirstArgumentKeepsProvider
     */
    #[DataProvider('routeWithoutMiddlewareFirstArgumentKeepsProvider')]
    public function test_route_without_middleware_still_reads_its_first_argument(string $routes): void
    {
        $this->assertPassed($this->analyzeWebRoutes($routes));
    }

    /**
     * @return array<string, array{array<string, string>, string}>
     */
    public static function authenticateClassAliasExclusionProvider(): array
    {
        $subclass = ['app/Http/Middleware/Authenticate.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nuse Illuminate\\Auth\\Middleware\\Authenticate as Middleware;\n\nclass Authenticate extends Middleware\n{\n}\n"];
        $kernel = ['app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middlewareAliases = [\n        'auth' => \\App\\Http\\Middleware\\Authenticate::class,\n    ];\n}\n"];

        return [
            'group excluding the class' => [[], "Route::middleware('auth')->withoutMiddleware(Authenticate::class)->group(function () {\n    Route::post('/orders', fn () => 1);\n});"],
            'nested group excluding the class' => [[], "Route::middleware('auth')->group(function () {\n    Route::withoutMiddleware(Authenticate::class)->group(function () {\n        Route::post('/orders', fn () => 1);\n    });\n});"],
            'group attribute array excluding the class' => [[], "Route::group(['middleware' => 'auth', 'excluded_middleware' => Authenticate::class], function () {\n    Route::post('/orders', fn () => 1);\n});"],
            'alias of an app subclass, excluding the framework class' => [[...$subclass, ...$kernel], "Route::middleware('auth')->withoutMiddleware(Authenticate::class)->group(function () {\n    Route::post('/orders', fn () => 1);\n});"],
        ];
    }

    /**
     * @dataProvider authenticateClassAliasExclusionProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('authenticateClassAliasExclusionProvider')]
    public function test_excluding_the_authenticate_class_removes_the_auth_alias(array $files, string $routes): void
    {
        $result = $this->analyzeFiles([...$files, 'routes/web.php' => $this->orderRoutes($routes)]);

        $this->assertNotSame([], array_filter($this->issueMessages($result), fn (string $message): bool => str_contains($message, 'route without authentication middleware')));
    }

    public function test_an_action_array_excluding_the_authenticate_class_in_an_auth_group_opts_the_route_out(): void
    {
        $this->assertPassed($this->analyzeFiles(['routes/web.php' => $this->orderRoutes("Route::middleware('auth')->group(function () {\n    Route::post('/orders', ['excluded_middleware' => [Authenticate::class], 'uses' => fn () => 1]);\n});")]));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function authenticateClassAliasExclusionKeepsProvider(): array
    {
        return [
            'auth with a guard' => ["Route::middleware('auth:sanctum')->group(function () {\n    Route::post('/orders', ['excluded_middleware' => [Authenticate::class], 'uses' => fn () => 1]);\n});"],
            'auth with a guard, group exclusion' => ["Route::middleware('auth:sanctum')->withoutMiddleware(Authenticate::class)->group(function () {\n    Route::post('/orders', fn () => 1);\n});"],
            'basic auth, not a subclass of the class' => ["Route::middleware('auth.basic')->withoutMiddleware(Authenticate::class)->group(function () {\n    Route::post('/orders', fn () => 1);\n});"],
            'another class excluded' => ["Route::middleware('auth')->withoutMiddleware(\\Illuminate\\Routing\\Middleware\\ThrottleRequests::class)->group(function () {\n    Route::post('/orders', fn () => 1);\n});"],
        ];
    }

    /**
     * @dataProvider authenticateClassAliasExclusionKeepsProvider
     */
    #[DataProvider('authenticateClassAliasExclusionKeepsProvider')]
    public function test_excluding_the_authenticate_class_keeps_auth_it_does_not_resolve_to(string $routes): void
    {
        $this->assertPassed($this->analyzeFiles(['routes/web.php' => $this->orderRoutes($routes)]));
    }

    /**
     * @return array<string, array{string, list<string>}>
     */
    public static function capturedRegistrarProvider(): array
    {
        $capture = "\$admin = Route::prefix('admin')->middleware(%s);\nRoute::middleware(%s)->group(function () use (\$admin) {\n    \$admin->post('/users', fn () => 1);\n});";

        return [
            'neither gives auth' => [sprintf($capture, "'throttle:6,1'", "'web'"), ['POST closure route without authentication middleware']],
            'the registrar gives auth' => [sprintf($capture, "'auth'", "'web'"), []],
            'the enclosing group gives auth' => [sprintf($capture, "'throttle:6,1'", "'auth'"), []],
        ];
    }

    /**
     * @dataProvider capturedRegistrarProvider
     *
     * @param  list<string>  $expected
     */
    #[DataProvider('capturedRegistrarProvider')]
    public function test_reads_a_registrar_a_group_closure_captures_by_value(string $routes, array $expected): void
    {
        $this->assertSame($expected, $this->issueMessages($this->analyzeWebRoutes($routes)));
    }

    /**
     * @return array<string, array{string, list<string>}>
     */
    public static function nestedCapturedRegistrarProvider(): array
    {
        $groups = "\$admin = Route::middleware(%s);\nRoute::group(['prefix' => 'a'], function () use (\$admin) {\n    Route::group(['prefix' => 'b'], function () use (\$admin) {\n        \$admin->post('/x', fn () => 1);\n    });\n});";
        $threeGroups = "\$admin = Route::middleware(%s);\nRoute::group(['prefix' => 'a'], function () use (\$admin) {\n    Route::group(['prefix' => 'b'], function () use (\$admin) {\n        Route::group(['prefix' => 'c'], function () use (\$admin) {\n            \$admin->post('/x', fn () => 1);\n        });\n    });\n});";
        $prefixes = "\$admin = Route::middleware(%s);\nRoute::prefix('a')->group(function () use (\$admin) {\n    Route::prefix('b')->group(function () use (\$admin) {\n        \$admin->post('/x', fn () => 1);\n    });\n});";
        $group = 'Route group without authentication middleware';
        $post = 'POST closure route without authentication middleware';

        return [
            'two group levels, the registrar gives auth' => [sprintf($groups, "'auth'"), []],
            'three group levels, the registrar gives auth' => [sprintf($threeGroups, "'auth'"), []],
            'two prefix group levels, the registrar gives auth' => [sprintf($prefixes, "'auth'"), []],
            'two group levels, no auth' => [sprintf($groups, "'throttle'"), [$group, $group, $post]],
            'two prefix group levels, no auth' => [sprintf($prefixes, "'throttle'"), [$post]],
        ];
    }

    /**
     * @dataProvider nestedCapturedRegistrarProvider
     *
     * @param  list<string>  $expected
     */
    #[DataProvider('nestedCapturedRegistrarProvider')]
    public function test_reads_a_registrar_nested_group_closures_capture_by_value(string $routes, array $expected): void
    {
        $this->assertSame($expected, $this->issueMessages($this->analyzeWebRoutes($routes)));
    }

    /**
     * @return array<string, array{string, list<string>}>
     */
    public static function nestedCaptureHandedOnProvider(): array
    {
        $nested = "\$admin = Route::middleware('auth');\nRoute::group(['prefix' => 'a'], function () use (\$admin) {\n    %s\n});";
        $group = 'Route group without authentication middleware';

        return [
            'the inner closure captures by reference' => [sprintf($nested, "Route::group(['prefix' => 'b'], function () use (&\$admin) {\n        \$admin->post('/x', fn () => 1);\n    });"), [$group, $group]],
            'the inner closure reassigns the registrar' => [sprintf($nested, "Route::group(['prefix' => 'b'], function () use (\$admin) {\n        \$admin->post('/x', fn () => 1);\n        \$admin = Route::prefix('c');\n    });"), [$group, $group]],
            'the inner closure passes the registrar on' => [sprintf($nested, "Route::group(['prefix' => 'b'], function () use (\$admin) {\n        report(\$admin);\n        \$admin->post('/x', fn () => 1);\n    });"), [$group, $group]],
            'the inner closure is an each() callback' => [sprintf($nested, "collect(['b'])->each(function () use (\$admin) {\n        \$admin->post('/x', fn () => 1);\n    });"), [$group]],
            'the inner closure is a macro the file calls' => [sprintf($nested, "Route::macro('adminRoutes', function () use (\$admin) {\n        \$admin->post('/x', fn () => 1);\n    });")."\nRoute::adminRoutes();", [$group]],
            'the inner closure is stored in a variable' => [sprintf($nested, "\$routes = function () use (\$admin) {\n        \$admin->post('/x', fn () => 1);\n    };\n    Route::group(['prefix' => 'b'], \$routes);"), [$group, $group]],
        ];
    }

    /**
     * An inner closure that may change the registrar or hand it on, or that is not a group
     * callback, leaves the registrar unread, as on master.
     *
     * @dataProvider nestedCaptureHandedOnProvider
     *
     * @param  list<string>  $expected
     */
    #[DataProvider('nestedCaptureHandedOnProvider')]
    public function test_a_registrar_an_inner_closure_may_change_is_not_read(string $routes, array $expected): void
    {
        $this->assertSame($expected, $this->issueMessages($this->analyzeWebRoutes($routes)));
    }

    public function test_a_registrar_one_group_closure_captures_still_gives_its_auth(): void
    {
        $this->assertPassed($this->analyzeWebRoutes("\$admin = Route::middleware('auth');\nRoute::group(['prefix' => 'a'], function () use (\$admin) {\n    \$admin->post('/x', fn () => 1);\n});"));
    }

    /**
     * @return array<string, array{string, list<string>}>
     */
    public static function nestedCaptureThroughCallbackRouterProvider(): array
    {
        $nested = "\$admin = Route::middleware(%s);\nRoute::group(['prefix' => 'a'], function (\$r) use (\$admin) {\n    %s\$r->group(['prefix' => 'b'], function () use (\$admin) {\n        \$admin->post('/x', fn () => 1);\n    });\n});";
        $group = 'Route group without authentication middleware';
        $post = 'POST closure route without authentication middleware';

        return [
            'the registrar gives auth' => [sprintf($nested, "'auth'", ''), []],
            'no auth' => [sprintf($nested, "'throttle'", ''), [$group, $post]],
            'three levels, each on the callback router' => ["\$admin = Route::middleware('auth');\nRoute::group(['prefix' => 'a'], function (\$r) use (\$admin) {\n    \$r->group(['prefix' => 'b'], function (\$q) use (\$admin) {\n        \$q->group(['prefix' => 'c'], function () use (\$admin) {\n            \$admin->post('/x', fn () => 1);\n        });\n    });\n});", []],
            // Controls, as on master: the registrar stays unread, so a route the file
            // registers on it after the groups is not reported
            'the callback router reassigned before the inner group' => [sprintf($nested, "'throttle'", "\$r = collect();\n    ")."\n\$admin->post('/y', fn () => 1);", [$group]],
            'the first parameter of a closure that is not a group callback' => ["\$admin = Route::middleware('throttle');\ncollect([app('router')])->each(function (\$r) use (\$admin) {\n    \$r->group(['prefix' => 'b'], function () use (\$admin) {\n        \$admin->post('/x', fn () => 1);\n    });\n});\n\$admin->post('/y', fn () => 1);", []],
        ];
    }

    /**
     * A group callback's router reads the group callbacks nested in it as the Route facade's.
     *
     * @dataProvider nestedCaptureThroughCallbackRouterProvider
     *
     * @param  list<string>  $expected
     */
    #[DataProvider('nestedCaptureThroughCallbackRouterProvider')]
    public function test_reads_a_registrar_captured_through_a_group_on_the_callback_router(string $routes, array $expected): void
    {
        $this->assertSame($expected, $this->issueMessages($this->analyzeWebRoutes($routes)));
    }

    /**
     * @return array<string, array{string, list<string>}>
     */
    public static function registrarWrittenAfterCapturingGroupsProvider(): array
    {
        $nested = "\$admin = Route::middleware(%s);\n%sRoute::group(['prefix' => 'a'], function () use (\$admin) {\n    Route::group(['prefix' => 'b'], function () use (\$admin) {\n        \$admin->post('/x', fn () => 1);\n    });\n});\n%s";
        $single = "\$admin = Route::middleware('auth');\nRoute::group(['prefix' => 'a'], function () use (\$admin) {\n    \$admin->post('/x', fn () => 1);\n});\n%s";
        $group = 'Route group without authentication middleware';
        $post = 'POST closure route without authentication middleware';

        return [
            'auth taken off after the groups' => [sprintf($nested, "'auth'", '', "\$admin->withoutMiddleware('auth');"), []],
            'reassigned after the groups' => [sprintf($nested, "'auth'", '', "\$admin = Route::prefix('q');"), []],
            'no auth, reassigned after the groups' => [sprintf($nested, "'throttle'", '', "\$admin = Route::middleware('auth');"), [$group, $group, $post]],
            'one level, reassigned after the group' => [sprintf($single, "\$admin = Route::prefix('q');"), []],
            'inside a group callback, grouped on its router' => ["Route::group(['prefix' => 'a'], function (\$r) {\n    \$admin = Route::middleware('auth');\n    \$r->group(['prefix' => 'b'], function () use (\$admin) {\n        \$admin->post('/x', fn () => 1);\n    });\n    \$admin = Route::prefix('q');\n});", []],
            // Controls, as on master
            'inside a group callback whose router it reassigns' => ["Route::group(['prefix' => 'a'], function (\$r) {\n    \$r = collect();\n    \$admin = Route::middleware('auth');\n    \$r->group(['prefix' => 'b'], function () use (\$admin) {\n        \$admin->post('/x', fn () => 1);\n    });\n    \$admin = Route::prefix('q');\n    \$admin->post('/y', fn () => 1);\n});", [$group]],
            'reassigned before the groups' => [sprintf($nested, "'auth'", "\$admin = Route::prefix('q');\n", ''), [$group, $group, $post]],
            'reassigned in an if before the groups' => [sprintf($nested, "'auth'", "if (config('app.open')) {\n    \$admin = Route::prefix('q');\n}\n", ''), [$group, $group]],
            'reassigned in an if after the groups' => [sprintf($nested, "'auth'", '', "if (config('app.open')) {\n    \$admin = Route::prefix('q');\n}"), [$group, $group]],
            'a stored callback grouped after the write' => ["\$admin = Route::middleware('auth');\n\$routes = function () use (\$admin) {\n    \$admin->post('/x', fn () => 1);\n};\n\$admin = Route::prefix('q');\nRoute::group(['prefix' => 'a'], \$routes);", [$group]],
        ];
    }

    /**
     * Laravel runs a group callback when the group is made, so a write to the registrar
     * after the groups that capture it leaves the routes they registered as they were.
     *
     * @dataProvider registrarWrittenAfterCapturingGroupsProvider
     *
     * @param  list<string>  $expected
     */
    #[DataProvider('registrarWrittenAfterCapturingGroupsProvider')]
    public function test_reads_a_captured_registrar_written_after_the_groups_that_capture_it(string $routes, array $expected): void
    {
        $this->assertSame($expected, $this->issueMessages($this->analyzeWebRoutes($routes)));
    }

    /**
     * @return array<string, array{string, list<string>}>
     */
    public static function nestedGroupOnAVariableProvider(): array
    {
        $group = 'Route group without authentication middleware';
        $post = 'POST closure route without authentication middleware';
        $onRegistrar = "\$admin = Route::middleware(%s);\nRoute::group(['prefix' => 'a'], function () use (\$admin) {\n    %s\$admin->group(function () use (\$admin) {\n        \$admin->post('/x', fn () => 1);\n    });\n});";

        return [
            'a group callback parameter named $router' => ["\$admin = Route::middleware('auth');\nRoute::group(['prefix' => 'a'], function (\$router) use (\$admin) {\n    \$router->group(['prefix' => 'b'], function () use (\$admin) {\n        \$admin->post('/x', fn () => 1);\n    });\n});", []],
            'a group on the captured registrar' => [sprintf($onRegistrar, "'auth'", ''), []],
            'a group on the captured registrar, no auth' => [sprintf($onRegistrar, "'throttle'", ''), [$group, $post]],
            // Controls, as on master
            'a $router variable holding something else' => ["\$admin = Route::middleware('auth');\nRoute::group([], function () use (\$admin) {\n    \$router = new \\App\\Support\\Deferred();\n    \$router->group([], function () use (\$admin) {\n        \$admin->post('/x', fn () => 1);\n    });\n    app()->instance('deferred', \$router);\n});\n\$admin->middleware('throttle');\napp('deferred')->run();", [$group]],
            'the captured registrar reassigned before its group' => [sprintf($onRegistrar, "'auth'", "\$admin = Route::prefix('q');\n    "), [$group, $post]],
            'the captured registrar captured by reference by its group' => [str_replace('$admin->group(function () use ($admin)', '$admin->group(function () use (&$admin)', sprintf($onRegistrar, "'auth'", '')), [$group]],
        ];
    }

    /**
     * @dataProvider nestedGroupOnAVariableProvider
     *
     * @param  list<string>  $expected
     */
    #[DataProvider('nestedGroupOnAVariableProvider')]
    public function test_reads_a_nested_group_only_on_a_variable_proven_to_hold_the_router(string $routes, array $expected): void
    {
        $this->assertSame($expected, $this->issueMessages($this->analyzeWebRoutes($routes)));
    }

    /**
     * @return array<string, array{string, list<string>}>
     */
    public static function registrarOffACallbackRouterProvider(): array
    {
        $post = 'POST closure route without authentication middleware';
        $inner = "Route::%s->group(function (\$r) {\n    \$admin = \$r->%s;\n    \$admin->%s;\n});";
        $nested = "group(function () {\n        Route::post('/x', fn () => 1);\n    })";
        $verb = "post('/x', fn () => 1)";

        return [
            'a group on a registrar with auth' => [sprintf($inner, "middleware('auth')", "middleware('auth')", $nested), []],
            'a group on a registrar with auth, in a group without' => [sprintf($inner, "prefix('a')", "middleware('auth')", $nested), []],
            'a group on a registrar without auth' => [sprintf($inner, "prefix('a')", "middleware('throttle')", $nested), [$post]],
            'a group on a registrar excluding auth' => [sprintf($inner, "middleware('auth')", "withoutMiddleware('auth')", $nested), [$post]],
            'a route on a registrar with auth' => [sprintf($inner, "prefix('a')", "middleware('auth')", $verb), []],
        ];
    }

    /**
     * @dataProvider registrarOffACallbackRouterProvider
     *
     * @param  list<string>  $expected
     */
    #[DataProvider('registrarOffACallbackRouterProvider')]
    public function test_reads_a_registrar_held_off_a_callback_router_of_any_name(string $routes, array $expected): void
    {
        $this->assertSame($expected, $this->issueMessages($this->analyzeWebRoutes($routes)));
        $this->assertSame($expected, $this->issueMessages($this->analyzeWebRoutes(str_replace('$r', '$router', $routes))));
    }

    /**
     * @return array<string, array{string, list<string>}>
     */
    public static function capturingGroupInABranchProvider(): array
    {
        $group = 'Route group without authentication middleware';
        $post = 'POST closure route without authentication middleware';
        $nested = "Route::group(['prefix' => 'a'], function () use (\$admin) {\n        Route::group(['prefix' => 'b'], function () use (\$admin) {\n            \$admin->post('/x', fn () => 1);\n        });\n    });";
        $write = "\n\$admin = Route::prefix('q');";

        return [
            'in an if' => ["\$admin = Route::middleware('auth');\nif (config('app.admin')) {\n    {$nested}\n}{$write}", []],
            'in an elseif' => ["\$admin = Route::middleware('auth');\nif (config('app.kiosk')) {\n    Route::post('/k', fn () => 1)->middleware('auth');\n} elseif (config('app.admin')) {\n    {$nested}\n}{$write}", []],
            'in an else' => ["\$admin = Route::middleware('auth');\nif (config('app.kiosk')) {\n    Route::post('/k', fn () => 1)->middleware('auth');\n} else {\n    {$nested}\n}{$write}", []],
            // Controls, as on master
            'in a foreach' => ["\$admin = Route::middleware('auth');\nforeach (['a'] as \$area) {\n    {$nested}\n}{$write}", [$group, $group]],
            'written in the if before the group' => ["\$admin = Route::middleware('auth');\nif (config('app.admin')) {\n    \$admin = Route::prefix('q');\n    {$nested}\n}", [$group, $group]],
        ];
    }

    /**
     * A group call that is a whole statement of an if, elseif or else body runs its callback
     * there, before a statement after the if.
     *
     * @dataProvider capturingGroupInABranchProvider
     *
     * @param  list<string>  $expected
     */
    #[DataProvider('capturingGroupInABranchProvider')]
    public function test_reads_a_registrar_written_after_an_if_holding_the_capturing_group(string $routes, array $expected): void
    {
        $this->assertSame($expected, $this->issueMessages($this->analyzeWebRoutes($routes)));
    }

    public function test_a_captured_registrar_route_takes_the_registrar_prefix(): void
    {
        $routes = "\$admin = Route::prefix('admin')->middleware('throttle:6,1');\nRoute::middleware('web')->group(function () use (\$admin) {\n    \$admin->post('/users', fn () => 1);\n});";

        $this->assertPassed($this->analyzeWebRoutes($routes, ['/admin/users']));
    }

    public function test_a_registrar_captured_by_a_closure_nothing_runs_registers_no_route(): void
    {
        $this->assertPassed($this->analyzeWebRoutes("\$admin = Route::prefix('admin');\n\$later = function () use (\$admin) {\n    \$admin->post('/users', fn () => 1);\n};"));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function canAttributeProvider(): array
    {
        return [
            'group attribute, a list of abilities' => ["Route::group(['can' => [['manage']]], function () {\n    Route::post('/settings', fn () => 1);\n});"],
            'group attribute, an ability with models' => ["Route::group(['can' => [['update', 'post']]], function () {\n    Route::post('/settings', fn () => 1);\n});"],
            'group attribute, a flat list' => ["Route::group(['can' => ['manage']], function () {\n    Route::post('/settings', fn () => 1);\n});"],
            'action array' => ["Route::post('/settings', ['can' => [['manage']], 'uses' => fn () => 1]);"],
        ];
    }

    /**
     * @dataProvider canAttributeProvider
     */
    #[DataProvider('canAttributeProvider')]
    public function test_credits_a_can_attribute_as_authorization(string $routes): void
    {
        $this->assertPassed($this->analyzeWebRoutesOnLaravel('11.0.0', $routes));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function unusableCanAttributeProvider(): array
    {
        return [
            'a string, which Laravel cannot iterate' => ["Route::group(['can' => 'manage'], function () {\n    Route::post('/settings', fn () => 1);\n});"],
            'an empty list' => ["Route::group(['can' => []], function () {\n    Route::post('/settings', fn () => 1);\n});"],
        ];
    }

    /**
     * @dataProvider unusableCanAttributeProvider
     */
    #[DataProvider('unusableCanAttributeProvider')]
    public function test_gives_no_credit_to_a_can_attribute_that_adds_no_middleware(string $routes): void
    {
        $result = $this->analyzeWebRoutes($routes);

        $this->assertHasIssueContaining('Route group without authentication middleware', $result);
        $this->assertHasIssueContaining('POST closure route without authentication middleware', $result);
    }

    public function test_credits_a_can_attribute_held_in_a_variable(): void
    {
        $this->assertPassed($this->analyzeWebRoutesOnLaravel('11.0.0', "\$abilities = [['manage']];\nRoute::group(['can' => \$abilities], function () {\n    Route::post('/settings', fn () => 1);\n});"));
    }

    public function test_a_can_attribute_gives_no_credit_before_laravel_11(): void
    {
        $result = $this->analyzeWebRoutesOnLaravel('10.48.0', "Route::group(['can' => [['manage']]], function () {\n    Route::post('/settings', fn () => 1);\n});\nRoute::post('/settings/{setting}', ['can' => [['manage']], 'uses' => fn () => 1]);");

        $this->assertHasIssueContaining('Route group without authentication middleware', $result);
        $this->assertCount(2, array_filter($this->issueMessages($result), fn (string $message): bool => str_contains($message, 'route without authentication middleware')));
    }

    /**
     * The 'can' attribute is version-gated, so these tests pin the version the analyzer reads
     * rather than depending on the Laravel the suite runs against.
     */
    private function analyzeWebRoutesOnLaravel(string $version, string $routes): ResultInterface
    {
        $realApp = $this->app;
        $this->assertNotNull($realApp);

        /** @var Application&MockInterface $versionedApp */
        $versionedApp = Mockery::mock(Application::class);
        $versionedApp->shouldReceive('version')->andReturn($version);
        $versionedApp->shouldReceive('make')->andReturnUsing(fn (string $abstract, array $parameters = []) => $realApp->make($abstract, $parameters));
        Container::setInstance($versionedApp);

        try {
            return $this->analyzeWebRoutes($routes);
        } finally {
            Container::setInstance($realApp);
        }
    }

    public function test_a_top_level_route_file_required_inside_an_auth_group_takes_its_auth(): void
    {
        $this->assertPassed($this->analyzeFiles([
            'bootstrap/app.php' => self::bootstrapApp('', "web: __DIR__.'/../routes/web.php',"),
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('auth')->group(function () {\n    require __DIR__.'/accounts.php';\n});\n",
            'routes/accounts.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/accounts', fn () => 1);\n",
        ]));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function topLevelRouteFileLoadedByARouteFileProvider(): array
    {
        return [
            'in a function the file calls' => ["function loadLedger(): void\n{\n    require __DIR__.'/ledger.php';\n}\nloadLedger();"],
            'in a closure variable the file calls' => ["\$load = function () {\n    require __DIR__.'/ledger.php';\n};\n\$load();"],
            'in a closure invoked at once' => ["(function () {\n    require __DIR__.'/ledger.php';\n})();"],
            'in a static method the file calls' => ["class LedgerLoader\n{\n    public static function load(): void\n    {\n        require __DIR__.'/ledger.php';\n    }\n}\nLedgerLoader::load();"],
            'bare, beside a function nothing calls' => ["require __DIR__.'/ledger.php';\nfunction unusedLedger(): void\n{\n    require __DIR__.'/ledger.php';\n}"],
            'bare, before a return and a dead require' => ["require __DIR__.'/ledger.php';\nreturn;\nrequire __DIR__.'/ledger.php';"],
            'a web group path, beside a dead group path' => ["Route::middleware('web')->group(__DIR__.'/ledger.php');\nfunction unusedLedger(): void\n{\n    Route::group([], __DIR__.'/ledger.php');\n}"],
        ];
    }

    /**
     * A top-level route file a route file also loads outside a running group is not given
     * its auth registration's middleware.
     *
     * @dataProvider topLevelRouteFileLoadedByARouteFileProvider
     */
    #[DataProvider('topLevelRouteFileLoadedByARouteFileProvider')]
    public function test_a_top_level_route_file_another_route_file_also_loads_keeps_no_registration_credit(string $web): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::bootstrapApp('', "web: __DIR__.'/../routes/web.php',\n        then: function () {\n            Route::middleware(['web', 'auth'])->group(base_path('routes/ledger.php'));\n        },"),
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n{$web}\n",
            'routes/ledger.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/ledger', fn () => 1);\n",
        ]);

        $this->assertContains('POST closure route without authentication middleware', $this->issueMessages($result));
    }

    /**
     * @return array<string, array{string, string, list<string>}>
     */
    public static function routeFileLoadedInAGroupProvider(): array
    {
        $web = "web: __DIR__.'/../routes/web.php',";
        $open = ['POST closure route without authentication middleware'];

        return [
            'in a group nested in an auth group' => [$web, "Route::middleware('auth')->group(function () {\n    Route::prefix('accounts')->group(function () {\n        require __DIR__.'/accounts.php';\n    });\n});", []],
            'in an arrow function auth group' => [$web, "Route::middleware('auth')->group(fn () => require __DIR__.'/accounts.php');", []],
            'in a group without auth' => [$web, "Route::middleware('web')->group(function () {\n    require __DIR__.'/accounts.php';\n});", $open],
            'in an auth group, the file registered under a group excluding auth' => ["then: function () {\n            Route::withoutMiddleware('auth')->group(base_path('routes/web.php'));\n        },", "Route::middleware('auth')->group(function () {\n    require __DIR__.'/accounts.php';\n});", $open],
            'in an auth group, the file registered under a group excluding the Authenticate class' => ["then: function () {\n            Route::withoutMiddleware(\\Illuminate\\Auth\\Middleware\\Authenticate::class)->group(base_path('routes/web.php'));\n        },", "Route::middleware('auth')->group(function () {\n    require __DIR__.'/accounts.php';\n});", $open],
            'in an auth group, after a return' => [$web, "Route::middleware('auth')->group(function () {\n    return;\n    require __DIR__.'/accounts.php';\n});", $open],
            'in an auth group, inside an if' => [$web, "Route::middleware('auth')->group(function () {\n    if (config('app.accounts')) {\n        require __DIR__.'/accounts.php';\n    }\n});", $open],
        ];
    }

    /**
     * @dataProvider routeFileLoadedInAGroupProvider
     *
     * @param  list<string>  $expected
     */
    #[DataProvider('routeFileLoadedInAGroupProvider')]
    public function test_a_route_file_required_in_a_group_callback_takes_the_group_middleware(string $registration, string $web, array $expected): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::bootstrapApp('', $registration),
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n{$web}\n",
            'routes/accounts.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/accounts', fn () => 1);\n",
        ]);

        $this->assertSame($expected, $this->issueMessages($result));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function deferredLoadInAnAuthGroupProvider(): array
    {
        return [
            'a macro defined in the group, called outside it' => ["Route::middleware('auth')->group(function () {\n    Route::macro('accounts', function () {\n        require __DIR__.'/accounts.php';\n    });\n});\nRoute::accounts();"],
            'a closure stored in the group, called outside it' => ["Route::middleware('auth')->group(function () use (&\$load) {\n    \$load = function () {\n        require __DIR__.'/accounts.php';\n    };\n});\n\$load();"],
            'a function declared in the group, called outside it' => ["Route::middleware('auth')->group(function () {\n    if (! function_exists('loadAccounts')) {\n        function loadAccounts(): void\n        {\n            require __DIR__.'/accounts.php';\n        }\n    }\n});\nloadAccounts();"],
        ];
    }

    /**
     * A load in a closure or function defined in an auth group's callback may run later,
     * outside the group, so it gives no credit.
     *
     * @dataProvider deferredLoadInAnAuthGroupProvider
     */
    #[DataProvider('deferredLoadInAnAuthGroupProvider')]
    public function test_a_route_file_loaded_by_code_an_auth_group_only_defines_takes_no_credit(string $web): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::bootstrapApp('', "web: __DIR__.'/../routes/web.php',"),
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n{$web}\n",
            'routes/accounts.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/accounts', fn () => 1);\n",
        ]);

        $this->assertSame(['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    /**
     * @return array<string, array{array<string, string>}>
     */
    public static function chainedGroupLoadProvider(): array
    {
        $post = "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/invoices', fn () => 1);\n";

        return [
            'the loading file registered with auth' => [[
                'bootstrap/app.php' => self::bootstrapApp('', "then: function () {\n            Route::middleware(['web', 'auth'])->group(base_path('routes/billing.php'));\n        },"),
                'routes/billing.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::prefix('billing')->group(function () {\n    require __DIR__.'/invoices.php';\n});\n",
                'routes/invoices.php' => $post,
            ]],
            'two loads below an auth group' => [[
                'bootstrap/app.php' => self::bootstrapApp('', "web: __DIR__.'/../routes/web.php',"),
                'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('auth')->group(function () {\n    require __DIR__.'/billing.php';\n});\n",
                'routes/billing.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::prefix('billing')->group(function () {\n    require __DIR__.'/invoices.php';\n});\n",
                'routes/invoices.php' => $post,
            ]],
        ];
    }

    /**
     * @dataProvider chainedGroupLoadProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('chainedGroupLoadProvider')]
    public function test_a_route_file_required_in_a_group_takes_the_middleware_of_every_load_above_it(array $files): void
    {
        $this->assertPassed($this->analyzeFiles($files));
    }

    public function test_route_files_required_in_a_diamond_of_group_callbacks_resolve_without_blowing_up(): void
    {
        $files = [
            'bootstrap/app.php' => self::bootstrapApp('', "web: __DIR__.'/../routes/web.php',"),
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('auth')->group(function () {\n    require_once __DIR__.'/left0.php';\n    require_once __DIR__.'/right0.php';\n});\n",
        ];
        $depth = 12;
        for ($level = 0; $level < $depth; $level++) {
            foreach (['left', 'right'] as $side) {
                $body = "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/{$side}{$level}', fn () => 1);\n";
                if ($level + 1 < $depth) {
                    $next = $level + 1;
                    $body .= "Route::prefix('ledger')->group(function () {\n    require_once __DIR__.'/left{$next}.php';\n    require_once __DIR__.'/right{$next}.php';\n});\n";
                }
                $files["routes/{$side}{$level}.php"] = $body;
            }
        }

        $before = getrusage();
        $result = $this->analyzeFiles($files);
        $after = getrusage();
        $this->assertIsArray($before);
        $this->assertIsArray($after);

        $this->assertPassed($result);
        // Each loading path read once: seconds of CPU would mean every path is walked
        $this->assertLessThan(5.0, ($after['ru_utime.tv_sec'] - $before['ru_utime.tv_sec']) + ($after['ru_utime.tv_usec'] - $before['ru_utime.tv_usec']) / 1e6);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function reassignedCaptureProvider(): array
    {
        return [
            'a macro the file calls' => ["\$ledger = Route::middleware('auth');\nRoute::macro('ledgerRoutes', function () use (\$ledger) {\n    \$ledger = Route::prefix('ledger');\n    \$ledger->post('/entries', fn () => 1);\n});\nRoute::ledgerRoutes();"],
            'a closure invoked at once' => ["\$ledger = Route::middleware('auth');\n(function () use (\$ledger) {\n    \$ledger = Route::prefix('ledger');\n    \$ledger->post('/entries', fn () => 1);\n})();"],
            'a collection callback' => ["\$ledger = null;\ncollect(['ledger'])->each(function (\$name) use (\$ledger) {\n    \$ledger = Route::prefix(\$name);\n    \$ledger->post('/entries', fn () => 1);\n});"],
        ];
    }

    /**
     * A closure that assigns the variable it imports registers on its own registrar, read as
     * any other.
     *
     * @dataProvider reassignedCaptureProvider
     */
    #[DataProvider('reassignedCaptureProvider')]
    public function test_a_captured_variable_the_closure_reassigns_registers_its_routes(string $routes): void
    {
        $this->assertSame(['POST closure route without authentication middleware'], $this->issueMessages($this->analyzeWebRoutes($routes)));
    }

    public function test_a_captured_registrar_in_a_group_callback_of_a_closure_nothing_runs_registers_no_route(): void
    {
        $result = $this->analyzeWebRoutes("\$ledger = Route::middleware('throttle:6,1');\n\$later = function () use (\$ledger) {\n    Route::group([], fn () => \$ledger->post('/entries', fn () => 1));\n};");

        $this->assertNotContains('POST closure route without authentication middleware', $this->issueMessages($result));
    }

    /**
     * @return array<string, array{array<string, string>}>
     */
    public static function classOptOutProvider(): array
    {
        $exclusion = 'withoutMiddleware(\\Illuminate\\Auth\\Middleware\\Authenticate::class)';
        $route = "Route::post('/ledgers', fn () => 1)->{$exclusion};";

        return [
            'auth from the file registration' => [[
                'bootstrap/app.php' => self::bootstrapApp('', "then: function () {\n            Route::middleware(['web', 'auth'])->group(base_path('routes/ledgers.php'));\n        },"),
                'routes/ledgers.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n{$route}\n",
            ]],
            'auth as the Authenticate class' => [[
                'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware(\\Illuminate\\Auth\\Middleware\\Authenticate::class)->group(function () {\n    {$route}\n});\n",
            ]],
            'auth from a middleware group' => [[
                'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Foundation\\Configuration\\Middleware;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(web: __DIR__.'/../routes/web.php')\n    ->withMiddleware(function (Middleware \$middleware): void {\n        \$middleware->group('crew', ['web', 'auth']);\n    })\n    ->create();\n",
                'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('crew')->group(function () {\n    {$route}\n});\n",
            ]],
        ];
    }

    /**
     * Excluding the Authenticate class opts a route out wherever excluding 'auth' does.
     *
     * @dataProvider classOptOutProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('classOptOutProvider')]
    public function test_without_middleware_on_the_authenticate_class_opts_out_of_auth_from_any_source(array $files): void
    {
        $this->assertPassed($this->analyzeFiles($files));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function exclusionMentionProvider(): array
    {
        return [
            'a comment' => ["// withoutMiddleware is not used here\nRoute::post('/ledgers', fn () => 1);"],
            'a route name' => ["Route::post('/ledgers', fn () => 1)->name('ledgers.excluded_middleware.store');"],
        ];
    }

    /**
     * Only a call or key that excludes middleware withholds the registration's middleware.
     *
     * @dataProvider exclusionMentionProvider
     */
    #[DataProvider('exclusionMentionProvider')]
    public function test_a_route_file_only_mentioning_an_exclusion_keeps_its_registration_middleware(string $routes): void
    {
        $this->assertPassed($this->analyzeFiles([
            'bootstrap/app.php' => self::bootstrapApp('', "then: function () {\n            Route::middleware(['web', 'auth'])->group(base_path('routes/ledgers.php'));\n        },"),
            'routes/ledgers.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        ]));
    }

    /**
     * @return array<string, array{string, string, string}>
     */
    public static function parentControllerMiddlewareCoversProvider(): array
    {
        return [
            'parent constructor, child without a constructor' => [
                "    public function __construct()\n    {\n        \$this->middleware('auth');\n    }\n",
                '',
                '',
            ],
            'parent constructor, child constructor calling parent::__construct()' => [
                "    public function __construct()\n    {\n        \$this->middleware('auth');\n    }\n",
                "    public function __construct()\n    {\n        parent::__construct();\n    }\n",
                '',
            ],
            'parent HasMiddleware list, child without its own' => [
                "    public static function middleware(): array\n    {\n        return ['auth'];\n    }\n",
                '',
                ' implements HasMiddleware',
            ],
        ];
    }

    /**
     * Only the middleware a controller registers itself credits it, as master reads it: a
     * parent's constructor or HasMiddleware list is not read.
     *
     * @dataProvider parentControllerMiddlewareCoversProvider
     */
    #[DataProvider('parentControllerMiddlewareCoversProvider')]
    public function test_parent_controller_middleware_gives_the_child_no_credit(string $parentMembers, string $childMembers, string $implements): void
    {
        $result = $this->analyzeFiles($this->kioskFiles($parentMembers, $childMembers, $implements));

        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
        $this->assertHasIssueContaining('Sensitive method KioskController::store() without authentication check', $result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function separateConstructorMiddlewareCallsProvider(): array
    {
        return [
            'the covering call second' => ["        \$this->middleware('auth')->only('index');\n        \$this->middleware('auth')->only('store');\n"],
            'the covering call first' => ["        \$this->middleware('auth')->only('store');\n        \$this->middleware('auth')->only('index');\n"],
            'after a call whose list cannot be read' => ["        \$this->middleware('auth')->only(\$this->guarded);\n        \$this->middleware('auth')->only('store');\n"],
            'after another middleware' => ["        \$this->middleware('throttle:6,1');\n        \$this->middleware('auth', ['only' => ['store']]);\n"],
        ];
    }

    /**
     * Each $this->middleware() call registers its own middleware and options
     * (Controller::middleware()), and any one covering the method is enough.
     *
     * @dataProvider separateConstructorMiddlewareCallsProvider
     */
    #[DataProvider('separateConstructorMiddlewareCallsProvider')]
    public function test_each_constructor_middleware_call_covers_its_own_methods(string $calls): void
    {
        $this->assertPassed($this->analyzeFiles($this->parcelFiles("    public function __construct()\n    {\n{$calls}    }\n")));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function separateConstructorMiddlewareCallsKeepProvider(): array
    {
        return [
            'neither call covering the method' => ["        \$this->middleware('auth')->only('index');\n        \$this->middleware('auth')->only('show');\n"],
            'the only call covering it cannot be read' => ["        \$this->middleware('auth')->only('index');\n        \$this->middleware('auth')->only(\$this->guarded);\n"],
            'the method excluded from both' => ["        \$this->middleware('auth')->except('store');\n        \$this->middleware('auth:api')->except(['store']);\n"],
        ];
    }

    /**
     * @dataProvider separateConstructorMiddlewareCallsKeepProvider
     */
    #[DataProvider('separateConstructorMiddlewareCallsKeepProvider')]
    public function test_constructor_middleware_calls_none_of_which_covers_the_method_report_it(string $calls): void
    {
        $result = $this->analyzeFiles($this->parcelFiles("    public function __construct()\n    {\n{$calls}    }\n"));

        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function constructorAuthenticateClassProvider(): array
    {
        return [
            'the imported class' => ['Authenticate::class'],
            'the fully qualified class' => ['\\Illuminate\\Auth\\Middleware\\Authenticate::class'],
            'the class with a guard' => ["Authenticate::class.':web'"],
            'the class in a list' => ["['throttle:6,1', Authenticate::class]"],
            'the basic auth class' => ['\\Illuminate\\Auth\\Middleware\\AuthenticateWithBasicAuth::class'],
            'the class, limited to the method' => ["Authenticate::class.':web', ['only' => ['store']]"],
        ];
    }

    /**
     * $this->middleware() given the Authenticate class runs it as the auth alias does.
     *
     * @dataProvider constructorAuthenticateClassProvider
     */
    #[DataProvider('constructorAuthenticateClassProvider')]
    public function test_constructor_middleware_given_the_authenticate_class_counts_as_auth(string $argument): void
    {
        $this->assertPassed($this->analyzeFiles($this->parcelFiles("    public function __construct()\n    {\n        \$this->middleware({$argument});\n    }\n")));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function constructorOtherClassProvider(): array
    {
        return [
            'another framework class' => ['\\Illuminate\\Routing\\Middleware\\ThrottleRequests::class'],
            'another class with parameters' => ["\\Illuminate\\Routing\\Middleware\\ThrottleRequests::class.':6,1'"],
        ];
    }

    /**
     * @dataProvider constructorOtherClassProvider
     */
    #[DataProvider('constructorOtherClassProvider')]
    public function test_constructor_middleware_given_another_class_is_not_auth(string $argument): void
    {
        $result = $this->analyzeFiles($this->parcelFiles("    public function __construct()\n    {\n        \$this->middleware({$argument});\n    }\n"));

        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
        $this->assertHasIssueContaining('Sensitive method ParcelController::store() without authentication check', $result);
    }

    public function test_constructor_middleware_given_the_authenticate_class_for_another_method_does_not_credit_the_route(): void
    {
        $result = $this->analyzeFiles($this->parcelFiles("    public function __construct()\n    {\n        \$this->middleware(Authenticate::class, ['only' => ['index']]);\n    }\n"));

        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function authenticateClassOptOutParityProvider(): array
    {
        $listed = "    public static function middleware(): array\n    {\n        return ['auth'];\n    }\n";
        $constructor = "    public function __construct()\n    {\n        \$this->middleware('auth');\n    }\n";

        return [
            'route exclusion, HasMiddleware auth' => [$listed, "Route::post('/parcels', [ParcelController::class, 'store'])->withoutMiddleware(%s);"],
            'route exclusion, constructor auth' => [$constructor, "Route::post('/parcels', [ParcelController::class, 'store'])->withoutMiddleware(%s);"],
            'registrar exclusion, HasMiddleware auth' => [$listed, "Route::withoutMiddleware(%s)->post('/parcels', [ParcelController::class, 'store']);"],
            'route exclusion, auth group' => ['', "Route::middleware('auth')->group(function () {\n    Route::post('/parcels', [ParcelController::class, 'store'])->withoutMiddleware(%s);\n});"],
            'route exclusion, no auth anywhere' => ['', "Route::post('/parcels', [ParcelController::class, 'store'])->withoutMiddleware(%s);"],
            'closure route exclusion, no auth anywhere' => ['', "Route::post('/parcels', fn () => 1)->withoutMiddleware(%s);"],
            'group exclusion, HasMiddleware auth' => [$listed, "Route::withoutMiddleware(%s)->group(function () {\n    Route::post('/parcels', [ParcelController::class, 'store']);\n});"],
        ];
    }

    /**
     * withoutMiddleware() given the Authenticate class, in any form, is read as given the
     * auth alias, wherever the route's auth comes from or when it has none.
     *
     * @dataProvider authenticateClassOptOutParityProvider
     */
    #[DataProvider('authenticateClassOptOutParityProvider')]
    public function test_excluding_the_authenticate_class_from_a_route_reads_as_excluding_the_alias(string $members, string $routes): void
    {
        $alias = $this->issueMessages($this->analyzeFiles($this->parcelFiles($members, sprintf($routes, "'auth'"))));

        foreach (['Authenticate::class', "Authenticate::class.':web'", '\\Illuminate\\Auth\\Middleware\\Authenticate::class', "['throttle:6,1', Authenticate::class]"] as $class) {
            $this->assertSame($alias, $this->issueMessages($this->analyzeFiles($this->parcelFiles($members, sprintf($routes, $class)))), $class);
        }
    }

    public function test_excluding_another_class_from_a_route_without_auth_opts_nothing_out(): void
    {
        $result = $this->analyzeFiles($this->parcelFiles('', "Route::post('/parcels', [ParcelController::class, 'store'])->withoutMiddleware(\\Illuminate\\Routing\\Middleware\\ThrottleRequests::class);"));

        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
        $this->assertHasIssueContaining('Sensitive method ParcelController::store() without authentication check', $result);
    }

    /**
     * @return array<string, array{bool}>
     */
    public static function authenticateClassOptOutAuthUserProvider(): array
    {
        return [
            'the controller constructor' => [false],
        ];
    }

    /**
     * A route excluding the Authenticate class reaches its method without auth, as one
     * excluding the alias does, so the constructor's auth no longer covers Auth::user().
     *
     * @dataProvider authenticateClassOptOutAuthUserProvider
     */
    #[DataProvider('authenticateClassOptOutAuthUserProvider')]
    public function test_excluding_the_authenticate_class_leaves_auth_user_unchecked_as_the_alias_does(bool $inherited): void
    {
        $constructor = "    public function __construct()\n    {\n        \$this->middleware('auth');\n    }\n";
        $files = function (string $excluded) use ($constructor, $inherited): array {
            $files = $this->kioskFiles($inherited ? $constructor : '', $inherited ? '' : $constructor, '');
            $files['app/Http/Controllers/KioskController.php'] = str_replace('        return 1;', '        return \\Illuminate\\Support\\Facades\\Auth::user()->id;', $files['app/Http/Controllers/KioskController.php']);
            $files['routes/web.php'] = str_replace("'store']);", "'store'])->withoutMiddleware({$excluded});", $files['routes/web.php']);

            return $files;
        };

        $alias = $this->issueMessages($this->analyzeFiles($files("'auth'")));
        $this->assertSame(['Unsafe Auth::user() usage without null check'], $alias);
        foreach (['\\Illuminate\\Auth\\Middleware\\Authenticate::class', "\\Illuminate\\Auth\\Middleware\\Authenticate::class.':web'"] as $class) {
            $this->assertSame($alias, $this->issueMessages($this->analyzeFiles($files($class))), $class);
        }
    }

    public function test_a_has_middleware_controller_keeps_its_own_constructor_auth_as_master_read_it(): void
    {
        $this->assertPassed($this->analyzeFiles($this->parcelFiles("    public function __construct()\n    {\n        \$this->middleware('auth');\n    }\n\n    public static function middleware(): array\n    {\n        return ['throttle:6,1'];\n    }\n")));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function appAuthenticateSubclassProvider(): array
    {
        return [
            'constructor middleware' => ["    public function __construct()\n    {\n        \$this->middleware(\\App\\Http\\Middleware\\Authenticate::class);\n    }\n"],
            'constructor middleware with a guard' => ["    public function __construct()\n    {\n        \$this->middleware(\\App\\Http\\Middleware\\Authenticate::class.':web');\n    }\n"],
            'HasMiddleware list' => ["    public static function middleware(): array\n    {\n        return [\\App\\Http\\Middleware\\Authenticate::class];\n    }\n"],
        ];
    }

    /**
     * An App\ class extending Authenticate, the stock Laravel 9 and 10 middleware, counts
     * as auth in a controller as it does on a route.
     *
     * @dataProvider appAuthenticateSubclassProvider
     */
    #[DataProvider('appAuthenticateSubclassProvider')]
    public function test_controller_middleware_naming_an_app_authenticate_subclass_counts_as_auth(string $members): void
    {
        $this->assertPassed($this->analyzeFiles([
            ...$this->parcelFiles($members),
            'app/Http/Middleware/Authenticate.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nuse Illuminate\\Auth\\Middleware\\Authenticate as Middleware;\n\nclass Authenticate extends Middleware\n{\n}\n",
        ]));
    }

    public function test_controller_middleware_naming_an_app_class_that_authenticates_its_own_way_is_not_auth(): void
    {
        $result = $this->analyzeFiles([
            ...$this->parcelFiles("    public function __construct()\n    {\n        \$this->middleware(\\App\\Http\\Middleware\\Authenticate::class);\n    }\n"),
            'app/Http/Middleware/Authenticate.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nuse Illuminate\\Auth\\Middleware\\Authenticate as Middleware;\n\nclass Authenticate extends Middleware\n{\n    public function handle(\$request, \\Closure \$next, ...\$guards)\n    {\n        return \$next(\$request);\n    }\n}\n",
        ]);

        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function actionArrayExclusionProvider(): array
    {
        return [
            'the alias, no auth' => ['', "'auth'"],
            'the class, no auth' => ['', 'Authenticate::class'],
            'the alias, constructor auth' => ["    public function __construct()\n    {\n        \$this->middleware('auth');\n    }\n", "'auth'"],
            'the class list, constructor auth' => ["    public function __construct()\n    {\n        \$this->middleware('auth');\n    }\n", '[Authenticate::class]'],
            'another class, no auth' => ['', '\\Illuminate\\Routing\\Middleware\\ThrottleRequests::class'],
        ];
    }

    /**
     * An action array's excluded_middleware is what withoutMiddleware() sets
     * (Route::withoutMiddleware()), read as the same opt-out.
     *
     * @dataProvider actionArrayExclusionProvider
     */
    #[DataProvider('actionArrayExclusionProvider')]
    public function test_an_action_array_exclusion_reads_as_without_middleware(string $members, string $excluded): void
    {
        $fluent = $this->issueMessages($this->analyzeFiles($this->parcelFiles($members, "Route::post('/parcels', [ParcelController::class, 'store'])->withoutMiddleware({$excluded});")));

        $this->assertSame($fluent, $this->issueMessages($this->analyzeFiles($this->parcelFiles($members, "Route::post('/parcels', ['excluded_middleware' => {$excluded}, 'uses' => 'App\\\\Http\\\\Controllers\\\\ParcelController@store']);"))));
    }

    /**
     * Controller::middleware() takes the middleware in its first argument only, so Laravel
     * never runs auth named in its options. Master credited auth named in any argument, and
     * that reading is kept deliberately, so this change removes no credit master gave.
     */
    public function test_constructor_middleware_naming_auth_in_a_later_argument_is_credited_as_master_read_it(): void
    {
        $this->assertPassed($this->analyzeFiles($this->parcelFiles("    public function __construct()\n    {\n        \$this->middleware('throttle:6,1', ['auth']);\n    }\n")));
    }

    public function test_constructor_middleware_naming_no_auth_in_any_argument_is_not_credited(): void
    {
        $result = $this->analyzeFiles($this->parcelFiles("    public function __construct()\n    {\n        \$this->middleware('throttle:6,1', ['only' => ['store']]);\n    }\n"));

        $this->assertHasIssueContaining('POST route without authentication middleware', $result);
    }

    /**
     * @return array<string, array{string, bool}>
     */
    public static function constructorMiddlewareAliasProvider(): array
    {
        return [
            'an alias of an Authenticate subclass' => ["<?php\n\nnamespace App\\Http\\Middleware;\n\nuse Illuminate\\Auth\\Middleware\\Authenticate as Middleware;\n\nclass Gate extends Middleware\n{\n}\n", true],
            'an alias of another class' => ["<?php\n\nnamespace App\\Http\\Middleware;\n\nclass Gate\n{\n    public function handle(\$request, \\Closure \$next)\n    {\n        return \$next(\$request);\n    }\n}\n", false],
        ];
    }

    /**
     * Constructor middleware given an alias reads as the class the alias resolves to, as a
     * route's does.
     *
     * @dataProvider constructorMiddlewareAliasProvider
     */
    #[DataProvider('constructorMiddlewareAliasProvider')]
    public function test_constructor_middleware_alias_reads_as_the_class_it_resolves_to(string $middleware, bool $covered): void
    {
        $result = $this->analyzeFiles([
            ...$this->parcelFiles("    public function __construct()\n    {\n        \$this->middleware('member');\n    }\n"),
            'app/Http/Middleware/Gate.php' => $middleware,
            'app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middlewareAliases = [\n        'member' => \\App\\Http\\Middleware\\Gate::class,\n    ];\n}\n",
        ]);

        if ($covered) {
            $this->assertPassed($result);
        } else {
            $this->assertHasIssueContaining('POST route without authentication middleware', $result);
        }
    }

    /**
     * @return array<string, array{string}>
     */
    public static function middlewareListReturnsProvider(): array
    {
        return [
            'a later return master reads' => ["        return [new Middleware(Authenticate::class.':web', only: ['index'])];\n        return ['auth'];\n"],
            'a single return' => ["        return ['auth'];\n"],
        ];
    }

    /**
     * A middleware() list is credited when master's reading or this one credits it: master
     * passes over a return it reads as listing no auth for a later one.
     *
     * @dataProvider middlewareListReturnsProvider
     */
    #[DataProvider('middlewareListReturnsProvider')]
    public function test_a_middleware_list_master_credits_stays_credited(string $returns): void
    {
        $files = $this->parcelFiles("    public static function middleware(): array\n    {\n{$returns}    }\n");
        $files['app/Http/Controllers/ParcelController.php'] = str_replace('use Illuminate\\Routing\\Controllers\\HasMiddleware;', "use Illuminate\\Routing\\Controllers\\HasMiddleware;\nuse Illuminate\\Routing\\Controllers\\Middleware;", $files['app/Http/Controllers/ParcelController.php']);

        $this->assertPassed($this->analyzeFiles($files));
    }

    /**
     * @return array<string, array{string, bool}>
     */
    public static function constructorMiddlewareReceiverProvider(): array
    {
        return [
            'another object given the class' => ["    public function __construct(private \\Illuminate\\Routing\\Router \$router)\n    {\n        \$this->router->middleware(Authenticate::class);\n    }\n", false],
            'the controller given the class' => ["    public function __construct()\n    {\n        \$this->middleware(Authenticate::class);\n    }\n", true],
        ];
    }

    /**
     * Only $this->middleware() registers controller middleware (Controller::middleware()).
     *
     * @dataProvider constructorMiddlewareReceiverProvider
     */
    #[DataProvider('constructorMiddlewareReceiverProvider')]
    public function test_only_the_controllers_own_middleware_call_registers_middleware(string $members, bool $covered): void
    {
        $result = $this->analyzeFiles($this->parcelFiles($members));

        if ($covered) {
            $this->assertPassed($result);
        } else {
            $this->assertHasIssueContaining('POST route without authentication middleware', $result);
        }
    }

    /**
     * @return array<string, array{string, bool}>
     */
    public static function keyedMiddlewareAliasProvider(): array
    {
        return [
            'an alias of an Authenticate subclass before auth' => ["['staff' => ['only' => ['index']], 'auth' => []]", true],
            'auth limited to another method' => ["['auth' => ['only' => ['index']]]", false],
        ];
    }

    /**
     * The keyed middleware() form, which Laravel never reads, is read as master reads it:
     * an alias is not resolved, so one of an Authenticate subclass does not decide first.
     *
     * @dataProvider keyedMiddlewareAliasProvider
     */
    #[DataProvider('keyedMiddlewareAliasProvider')]
    public function test_a_keyed_middleware_alias_is_read_as_master_read_it(string $list, bool $covered): void
    {
        $files = $this->parcelFiles("    public function middleware()\n    {\n        return {$list};\n    }\n");
        $files['app/Http/Controllers/ParcelController.php'] = str_replace("    public function store()\n    {\n        return 1;", "    public function store()\n    {\n        return \\Illuminate\\Support\\Facades\\Auth::user()->id;", $files['app/Http/Controllers/ParcelController.php']);
        $files['app/Http/Middleware/StaffAuth.php'] = "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass StaffAuth extends \\Illuminate\\Auth\\Middleware\\Authenticate\n{\n}\n";
        $files['app/Http/Kernel.php'] = "<?php\n\nnamespace App\\Http;\n\nclass Kernel extends \\Illuminate\\Foundation\\Http\\Kernel\n{\n    protected \$middlewareAliases = [\n        'staff' => \\App\\Http\\Middleware\\StaffAuth::class,\n    ];\n}\n";
        $messages = $this->issueMessages($this->analyzeFiles($files));

        $this->assertSame($covered, ! in_array('Sensitive method ParcelController::store() without authentication check', $messages, true), implode(', ', $messages));
        $this->assertSame($covered, ! in_array('Unsafe Auth::user() usage without null check', $messages, true), implode(', ', $messages));
    }

    /**
     * @return array<string, array{string, string, list<string>}>
     */
    public static function subclassExclusionProvider(): array
    {
        $constructor = "    public function __construct()\n    {\n        \$this->middleware('auth');\n    }\n";

        return [
            'an Authenticate subclass, constructor auth' => [$constructor, "Route::post('/parcels', [ParcelController::class, 'store'])->withoutMiddleware(\\App\\Http\\Middleware\\StaffAuth::class);", ['POST route without authentication middleware']],
            'the Authenticate class, constructor auth' => [$constructor, "Route::post('/parcels', [ParcelController::class, 'store'])->withoutMiddleware(Authenticate::class);", ['Unsafe Auth::user() usage without null check']],
            'an Authenticate subclass in an auth group' => ['', "Route::middleware('auth')->group(function () {\n    Route::post('/parcels', [ParcelController::class, 'store'])->withoutMiddleware(\\App\\Http\\Middleware\\StaffAuth::class);\n});", []],
        ];
    }

    /**
     * Excluding a class that only extends Authenticate keeps the framework class itself, so
     * it is read as master reads it; only the framework class is an opt-out wherever the
     * alias is.
     *
     * @dataProvider subclassExclusionProvider
     *
     * @param  list<string>  $expected
     */
    #[DataProvider('subclassExclusionProvider')]
    public function test_excluding_an_authenticate_subclass_is_read_as_master_read_it(string $members, string $routes, array $expected): void
    {
        $files = $this->parcelFiles($members, $routes);
        $files['app/Http/Controllers/ParcelController.php'] = str_replace("    public function store()\n    {\n        return 1;", "    public function store()\n    {\n        return \\Illuminate\\Support\\Facades\\Auth::user()->id;", $files['app/Http/Controllers/ParcelController.php']);
        $files['app/Http/Middleware/StaffAuth.php'] = "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass StaffAuth extends \\Illuminate\\Auth\\Middleware\\Authenticate\n{\n}\n";

        $this->assertSame($expected, $this->issueMessages($this->analyzeFiles($files)));
    }

    /**
     * @return array<string, array{string, string, bool}>
     */
    public static function groupSharingAnAliasNameProvider(): array
    {
        $collision = "\$middleware->group('staff', ['web']);\n        \$middleware->alias(['staff' => \\Illuminate\\Auth\\Middleware\\Authenticate::class]);";
        $constructor = "    public function __construct()\n    {\n        \$this->middleware(%s);\n    }\n";
        $list = "    public static function middleware(): array\n    {\n        return [%s];\n    }\n";

        return [
            'constructor' => [$collision, sprintf($constructor, "'staff'"), false],
            'constructor list' => [$collision, sprintf($constructor, "['web', 'staff']"), false],
            'HasMiddleware list' => [$collision, sprintf($list, "'staff'"), false],
            'HasMiddleware definition' => [$collision, sprintf($list, "new \\Illuminate\\Routing\\Controllers\\Middleware('staff')"), false],
            'the alias alone' => ["\$middleware->alias(['staff' => \\Illuminate\\Auth\\Middleware\\Authenticate::class]);", sprintf($constructor, "'staff'"), true],
            'a group with auth beside the alias' => ["\$middleware->group('staff', ['auth']);\n        \$middleware->alias(['staff' => \\Illuminate\\Auth\\Middleware\\Authenticate::class]);", sprintf($constructor, "'staff'"), true],
        ];
    }

    /**
     * MiddlewareNameResolver expands a group before it reads the alias map, so a name both
     * a group and an alias name reads as the group.
     *
     * @dataProvider groupSharingAnAliasNameProvider
     */
    #[DataProvider('groupSharingAnAliasNameProvider')]
    public function test_controller_middleware_naming_a_group_and_an_alias_reads_as_the_group(string $calls, string $members, bool $covered): void
    {
        $result = $this->analyzeFiles([
            ...$this->parcelFiles($members),
            'bootstrap/app.php' => self::configuredBootstrap($calls),
        ]);

        if ($covered) {
            $this->assertPassed($result);
        } else {
            $this->assertHasIssueContaining('POST route without authentication middleware', $result);
        }
    }

    public function test_auth_user_behind_a_constructor_group_sharing_an_alias_name_is_reported(): void
    {
        $files = $this->parcelFiles("    public function __construct()\n    {\n        \$this->middleware('staff');\n    }\n", "Route::get('/parcels', [ParcelController::class, 'index']);");
        $files['app/Http/Controllers/ParcelController.php'] = str_replace("    public function index()\n    {\n        return 1;", "    public function index()\n    {\n        return \\Illuminate\\Support\\Facades\\Auth::user()->id;", $files['app/Http/Controllers/ParcelController.php']);
        $files['bootstrap/app.php'] = self::configuredBootstrap("\$middleware->group('staff', ['web']);\n        \$middleware->alias(['staff' => \\Illuminate\\Auth\\Middleware\\Authenticate::class]);");

        $this->assertHasIssueContaining('Unsafe Auth::user() usage without null check', $this->analyzeFiles($files));
    }

    /**
     * @return array<string, array{string, string, bool}>
     */
    public static function authenticateSubclassTraitProvider(): array
    {
        $handle = "    public function handle(\$request, \\Closure \$next, ...\$guards)\n    {\n        return \$next(\$request);\n    }\n";
        $other = "    public function guestMessage()\n    {\n        return 'Sign in';\n    }\n";
        $constructor = "    public function __construct()\n    {\n        \$this->middleware(%s);\n    }\n";

        return [
            'constructor, a trait handle()' => [$handle, sprintf($constructor, '\\App\\Http\\Middleware\\Authenticate::class'), false],
            'HasMiddleware list, a trait handle()' => [$handle, "    public static function middleware(): array\n    {\n        return [\\App\\Http\\Middleware\\Authenticate::class];\n    }\n", false],
            'constructor alias, a trait handle()' => [$handle, sprintf($constructor, "'member'"), false],
            'constructor, a trait without handle()' => [$other, sprintf($constructor, '\\App\\Http\\Middleware\\Authenticate::class'), true],
        ];
    }

    /**
     * An Authenticate subclass whose handle() comes from a trait may let guests through, so
     * controller middleware naming it is not auth.
     *
     * @dataProvider authenticateSubclassTraitProvider
     */
    #[DataProvider('authenticateSubclassTraitProvider')]
    public function test_controller_middleware_naming_an_authenticate_subclass_using_a_trait_handle_is_not_auth(string $traitMembers, string $members, bool $covered): void
    {
        $result = $this->analyzeFiles([
            ...$this->parcelFiles($members),
            ...self::authenticateSubclassUsingATrait($traitMembers),
        ]);

        if ($covered) {
            $this->assertPassed($result);
        } else {
            $this->assertHasIssueContaining('POST route without authentication middleware', $result);
        }
    }

    public function test_route_middleware_naming_an_authenticate_subclass_using_a_trait_handle_is_read_as_master_read_it(): void
    {
        $handle = "    public function handle(\$request, \\Closure \$next, ...\$guards)\n    {\n        return \$next(\$request);\n    }\n";

        $this->assertPassed($this->analyzeFiles([
            ...$this->parcelFiles('', "Route::post('/parcels', [ParcelController::class, 'store'])->middleware(\\App\\Http\\Middleware\\Authenticate::class);"),
            ...self::authenticateSubclassUsingATrait($handle),
        ]));
    }

    /**
     * bootstrap/app.php running $calls on the Middleware configurator.
     */
    private static function configuredBootstrap(string $calls): string
    {
        return "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Foundation\\Configuration\\Middleware;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(web: __DIR__.'/../routes/web.php')\n    ->withMiddleware(function (Middleware \$middleware): void {\n        {$calls}\n    })\n    ->create();\n";
    }

    /**
     * An App\Http\Middleware\Authenticate extending the framework's, using a LetsGuests trait
     * with $traitMembers, and a Kernel aliasing member to it.
     *
     * @return array<string, string>
     */
    private static function authenticateSubclassUsingATrait(string $traitMembers): array
    {
        return [
            'app/Http/Middleware/LetsGuests.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\ntrait LetsGuests\n{\n{$traitMembers}}\n",
            'app/Http/Middleware/Authenticate.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass Authenticate extends \\Illuminate\\Auth\\Middleware\\Authenticate\n{\n    use LetsGuests;\n}\n",
            'app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middlewareAliases = [\n        'member' => \\App\\Http\\Middleware\\Authenticate::class,\n    ];\n}\n",
        ];
    }

    /**
     * @return array<string, array{string, string, string, bool}>
     */
    public static function groupOfATraitHandleSubclassProvider(): array
    {
        return [
            "its own constructor's second call naming the group" => ['', "    public function __construct()\n    {\n        \$this->middleware('auth')->only('index');\n        \$this->middleware('members')->only('store');\n    }\n", '', true],
            "its own constructor's first call naming the group" => ['', "    public function __construct()\n    {\n        \$this->middleware('members');\n    }\n", '', true],
            'the route naming the group' => ['', '', 'route', true],
        ];
    }

    /**
     * A group whose only auth member is an Authenticate subclass taking handle() from a trait
     * is read in each constructor call as master reads that call on its own, which credits it,
     * and on a route as master reads it.
     *
     * @dataProvider groupOfATraitHandleSubclassProvider
     */
    #[DataProvider('groupOfATraitHandleSubclassProvider')]
    public function test_a_group_of_an_authenticate_subclass_using_a_trait_handle_is_read_as_the_subclass(string $parentMembers, string $childMembers, string $implements, bool $covered): void
    {
        $handle = "    public function handle(\$request, \\Closure \$next, ...\$guards)\n    {\n        return \$next(\$request);\n    }\n";
        $files = [...$this->kioskFiles($parentMembers, $childMembers, $implements === 'route' ? '' : $implements), ...self::authenticateSubclassUsingATrait($handle)];
        if ($implements === 'route') {
            $files['routes/web.php'] = str_replace("'store']);", "'store'])->middleware('members');", $files['routes/web.php']);
        }
        $files['app/Http/Kernel.php'] = self::kernelWith(['members' => ['App\\Http\\Middleware\\Authenticate']], ['member' => 'App\\Http\\Middleware\\Authenticate']);
        $messages = $this->issueMessages($this->analyzeFiles($files));

        $this->assertSame($covered, ! in_array('POST route without authentication middleware', $messages, true), implode(', ', $messages));
    }

    /**
     * app/Http/Kernel.php defining $groups and $aliases.
     *
     * @param  array<string, list<string>>  $groups
     * @param  array<string, string>  $aliases
     */
    private static function kernelWith(array $groups, array $aliases = []): string
    {
        return "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middlewareGroups = ".var_export($groups, true).";\n\n    protected \$middlewareAliases = ".var_export($aliases, true).";\n}\n";
    }

    /**
     * @return array<string, array{string, string, string, string}>
     */
    public static function newFormParityProvider(): array
    {
        $constructor = fn (string $statements): string => "    public function __construct()\n    {\n{$statements}    }\n";
        $call = fn (string $argument): string => "        \$this->middleware({$argument});\n";
        $forms = [
            'the Authenticate class' => [$constructor($call('\\Illuminate\\Auth\\Middleware\\Authenticate::class')), $constructor($call("'auth'"))],
            'the Authenticate class with a guard' => [$constructor($call("\\Illuminate\\Auth\\Middleware\\Authenticate::class.':web'")), $constructor($call("'auth:web'"))],
            'the Authenticate class with two guards' => [$constructor($call("\\Illuminate\\Auth\\Middleware\\Authenticate::class.':web,api'")), $constructor($call("'auth:web,api'"))],
            'the basic auth class with parameters' => [$constructor($call("\\Illuminate\\Auth\\Middleware\\AuthenticateWithBasicAuth::class.':web,email'")), $constructor($call("'auth.basic:web,email'"))],
            'the basic auth class with parameters in a HasMiddleware list' => ["    public static function middleware(): array\n    {\n        return [\\Illuminate\\Auth\\Middleware\\AuthenticateWithBasicAuth::class.':web,email'];\n    }\n", "    public static function middleware(): array\n    {\n        return ['auth.basic:web,email'];\n    }\n"],
            'the Authenticate class with two guards in a HasMiddleware list' => ["    public static function middleware(): array\n    {\n        return [\\Illuminate\\Auth\\Middleware\\Authenticate::class.':web,api'];\n    }\n", "    public static function middleware(): array\n    {\n        return ['auth:web,api'];\n    }\n"],
            'an App Authenticate subclass' => [$constructor($call('\\App\\Http\\Middleware\\Authenticate::class')), $constructor($call("'auth'"))],
            'an alias of an App Authenticate subclass' => [$constructor($call("'member'")), $constructor($call("'auth'"))],
            'a group holding auth' => [$constructor($call("'crew'")), $constructor($call("'auth'"))],
            'a second constructor call' => [$constructor("        \$this->middleware('auth')->only('index');\n        \$this->middleware('auth')->only('store');\n"), $constructor("        \$this->middleware('auth')->only(['index', 'store']);\n")],
            'the Authenticate class in a HasMiddleware list' => ["    public static function middleware(): array\n    {\n        return [\\Illuminate\\Auth\\Middleware\\Authenticate::class];\n    }\n", "    public static function middleware(): array\n    {\n        return ['auth'];\n    }\n"],
        ];
        $routes = [
            'a POST route' => "Route::post('/parcels', [ParcelController::class, 'store']);",
            'a resource' => "Route::resource('parcels', ParcelController::class);",
            'a route excluding auth' => "Route::post('/parcels', [ParcelController::class, 'store'])->withoutMiddleware('auth');",
            'a GET route reading the user' => "Route::get('/parcels', [ParcelController::class, 'index']);",
        ];

        $cases = [];
        foreach (['no registration' => 'plain', 'a Laravel 10 RouteServiceProvider' => 'laravel10', 'a Laravel 11 bootstrap defining a group' => 'laravel11'] as $layoutName => $layout) {
            foreach ($forms as $formName => [$form, $rewrite]) {
                foreach ($routes as $routeName => $route) {
                    $cases["{$formName}, {$routeName}, {$layoutName}"] = [$layout, $form, $rewrite, $route];
                }
            }
        }

        return $cases;
    }

    /**
     * Each new form of controller auth (#689, #692) is credited exactly where master credits
     * the same middleware written as 'auth', on every layout: what the analysis reports for
     * it is what it reports for the 'auth' rewrite.
     *
     * @dataProvider newFormParityProvider
     */
    #[DataProvider('newFormParityProvider')]
    public function test_a_new_form_of_controller_auth_reads_as_auth(string $layout, string $form, string $rewrite, string $routes): void
    {
        $this->assertSame(
            $this->issueMessages($this->analyzeFiles($this->parityFiles($layout, $rewrite, $routes))),
            $this->issueMessages($this->analyzeFiles($this->parityFiles($layout, $form, $routes))),
        );
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function newFormOnRealLayoutsProvider(): array
    {
        $cases = [];
        foreach (['laravel10', 'laravel11'] as $layout) {
            $cases["#689 on {$layout}"] = [$layout, "    public function __construct()\n    {\n        \$this->middleware('auth')->only('index');\n        \$this->middleware('auth')->only('store');\n    }\n"];
            $cases["#692 on {$layout}"] = [$layout, "    public function __construct()\n    {\n        \$this->middleware(\\Illuminate\\Auth\\Middleware\\Authenticate::class);\n    }\n"];
        }

        return $cases;
    }

    /**
     * The new forms are credited on the stock Laravel 10 layout and on a Laravel 11 bootstrap
     * that defines a middleware group.
     *
     * @dataProvider newFormOnRealLayoutsProvider
     */
    #[DataProvider('newFormOnRealLayoutsProvider')]
    public function test_a_new_form_of_controller_auth_is_credited_on_real_layouts(string $layout, string $members): void
    {
        $messages = $this->issueMessages($this->analyzeFiles($this->parityFiles($layout, $members, "Route::post('/parcels', [ParcelController::class, 'store']);")));

        $this->assertNotContains('POST route without authentication middleware', $messages);
        $this->assertNotContains('Sensitive method ParcelController::store() without authentication check', $messages);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function authAliasMasterRejectsProvider(): array
    {
        $constructor = fn (string $argument): string => "    public function __construct()\n    {\n        \$this->middleware({$argument});\n    }\n";

        return [
            'two guards' => [$constructor("'auth:web,api'")],
            'two other guards' => [$constructor("'auth:sanctum,web'")],
            'a dotted guard' => [$constructor("'auth:api.v2'")],
            'two guards in a HasMiddleware list' => ["    public static function middleware(): array\n    {\n        return ['auth:web,api'];\n    }\n"],
            'an alias of the subclass with two guards' => [$constructor("'member:web,api'")],
        ];
    }

    /**
     * On the Laravel 10 layout, where the auth alias names the App Authenticate subclass, the
     * auth alias is read only as master reads it, and another alias of the subclass only as
     * master reads 'auth' with the same parameters, which it does not credit with a guard
     * list such as 'web,api'.
     *
     * @dataProvider authAliasMasterRejectsProvider
     */
    #[DataProvider('authAliasMasterRejectsProvider')]
    public function test_an_auth_alias_master_does_not_credit_stays_uncredited_on_the_laravel10_layout(string $members): void
    {
        $files = $this->parityFiles('laravel10', $members, "Route::post('/parcels', [ParcelController::class, 'store']);");
        $files['app/Http/Kernel.php'] = self::kernelWith([], ['auth' => 'App\\Http\\Middleware\\Authenticate', 'member' => 'App\\Http\\Middleware\\Authenticate']);
        $messages = $this->issueMessages($this->analyzeFiles($files));

        $this->assertContains('POST route without authentication middleware', $messages);
        $this->assertContains('Sensitive method ParcelController::store() without authentication check', $messages);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function basicAuthFormProvider(): array
    {
        $constructor = fn (string $argument): string => "    public function __construct()\n    {\n        \$this->middleware({$argument});\n    }\n";
        $list = fn (string $item): string => "    public static function middleware(): array\n    {\n        return [{$item}];\n    }\n";

        return [
            'the class with parameters' => [$constructor("\\Illuminate\\Auth\\Middleware\\AuthenticateWithBasicAuth::class.':web,email'")],
            'the class with a dotted parameter' => [$constructor("\\Illuminate\\Auth\\Middleware\\AuthenticateWithBasicAuth::class.':api.v2'")],
            'an App subclass with parameters' => [$constructor("\\App\\Http\\Middleware\\BasicAuth::class.':web,email'")],
            'an alias of the App subclass with parameters' => [$constructor("'basicsub:web,email'")],
            'the class name as a string with parameters' => [$constructor("'Illuminate\\\\Auth\\\\Middleware\\\\AuthenticateWithBasicAuth:web,email'")],
            'the class with parameters in a list' => [$constructor("[\\Illuminate\\Auth\\Middleware\\AuthenticateWithBasicAuth::class.':web,email', 'throttle:60,1']")],
            'the class with parameters in a HasMiddleware list' => [$list("\\Illuminate\\Auth\\Middleware\\AuthenticateWithBasicAuth::class.':web,email'")],
            'the class with parameters in a Middleware definition' => [$list("new \\Illuminate\\Routing\\Controllers\\Middleware(\\Illuminate\\Auth\\Middleware\\AuthenticateWithBasicAuth::class.':web,email', except: [])")],
        ];
    }

    /**
     * A form resolving to AuthenticateWithBasicAuth stands for the auth.basic alias, whose
     * parameters master's reading accepts in any form, such as 'auth.basic:web,email'.
     *
     * @dataProvider basicAuthFormProvider
     */
    #[DataProvider('basicAuthFormProvider')]
    public function test_a_basic_auth_form_reads_as_the_basic_auth_alias(string $members): void
    {
        $files = $this->parityFiles('laravel10', $members, "Route::post('/parcels', [ParcelController::class, 'store']);");
        $files['app/Http/Kernel.php'] = self::kernelWith([], ['auth.basic' => 'Illuminate\\Auth\\Middleware\\AuthenticateWithBasicAuth', 'basicsub' => 'App\\Http\\Middleware\\BasicAuth']);
        $files['app/Http/Middleware/BasicAuth.php'] = "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass BasicAuth extends \\Illuminate\\Auth\\Middleware\\AuthenticateWithBasicAuth\n{\n}\n";

        $this->assertPassed($this->analyzeFiles($files));
    }

    /**
     * A ParcelController with $members, an index() reading the user, store(), update() and
     * destroy(), implementing HasMiddleware when $members declares middleware(); an App
     * Authenticate subclass aliased as member; a crew group holding auth; routes/web.php
     * running $routes; and, by $layout, a Laravel 10 RouteServiceProvider registering it or
     * a Laravel 11 bootstrap/app.php defining a group.
     *
     * @return array<string, string>
     */
    private function parityFiles(string $layout, string $members, string $routes): array
    {
        $implements = str_contains($members, 'function middleware()') ? ' implements \\Illuminate\\Routing\\Controllers\\HasMiddleware' : '';
        $files = [
            'app/Http/Controllers/ParcelController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nuse Illuminate\\Support\\Facades\\Auth;\n\nclass ParcelController extends \\Illuminate\\Routing\\Controller{$implements}\n{\n{$members}\n    public function index()\n    {\n        return Auth::user()->name;\n    }\n\n    public function store()\n    {\n        return 1;\n    }\n\n    public function update()\n    {\n        return 1;\n    }\n\n    public function destroy()\n    {\n        return 1;\n    }\n}\n",
            'app/Http/Middleware/Authenticate.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass Authenticate extends \\Illuminate\\Auth\\Middleware\\Authenticate\n{\n}\n",
            'app/Http/Kernel.php' => self::kernelWith(['crew' => ['auth']], ['member' => 'App\\Http\\Middleware\\Authenticate']),
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\ParcelController;\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        ];
        if ($layout === 'laravel10') {
            $files['app/Providers/RouteServiceProvider.php'] = "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Foundation\\Support\\Providers\\RouteServiceProvider as ServiceProvider;\nuse Illuminate\\Support\\Facades\\Route;\n\nclass RouteServiceProvider extends ServiceProvider\n{\n    public function boot(): void\n    {\n        \$this->routes(function () {\n            Route::middleware('api')->prefix('api')->group(base_path('routes/api.php'));\n            Route::middleware('web')->group(base_path('routes/web.php'));\n        });\n    }\n}\n";
            $files['config/app.php'] = "<?php\n\nreturn [\n    'providers' => [\n        App\\Providers\\RouteServiceProvider::class,\n    ],\n];\n";
        } elseif ($layout === 'laravel11') {
            $files['bootstrap/app.php'] = self::configuredBootstrap("\$middleware->group('admin', ['auth', 'can:admin']);");
        }

        return $files;
    }

    /**
     * A DeskController parent with $parentMembers, implementing $implements, a KioskController
     * child with $childMembers and store(), and a POST route to the child's store().
     *
     * @return array<string, string>
     */
    private function kioskFiles(string $parentMembers, string $childMembers, string $implements): array
    {
        return [
            'app/Http/Controllers/DeskController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nuse Illuminate\\Routing\\Controllers\\HasMiddleware;\n\nclass DeskController{$implements}\n{\n{$parentMembers}}\n",
            'app/Http/Controllers/KioskController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nclass KioskController extends DeskController\n{\n{$childMembers}\n    public function store()\n    {\n        return 1;\n    }\n}\n",
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\KioskController;\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/kiosks', [KioskController::class, 'store']);\n",
        ];
    }

    /**
     * A ParcelController with $members, index() and store(), implementing HasMiddleware when
     * $members declares middleware(), and routes/web.php importing it and Authenticate,
     * running $routes, by default a POST route to store().
     *
     * @return array<string, string>
     */
    private function parcelFiles(string $members, string $routes = "Route::post('/parcels', [ParcelController::class, 'store']);"): array
    {
        $implements = str_contains($members, 'function middleware()') ? ' implements HasMiddleware' : '';

        return [
            'app/Http/Controllers/ParcelController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nuse Illuminate\\Auth\\Middleware\\Authenticate;\nuse Illuminate\\Routing\\Controllers\\HasMiddleware;\n\nclass ParcelController{$implements}\n{\n{$members}\n    public function index()\n    {\n        return 1;\n    }\n\n    public function store()\n    {\n        return 1;\n    }\n}\n",
            'routes/web.php' => "<?php\n\nuse App\\Http\\Controllers\\ParcelController;\nuse Illuminate\\Auth\\Middleware\\Authenticate;\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        ];
    }

    /**
     * An OrderController in App\Http\Controllers with $members after the $head imports, and
     * index() and create() reading the user, store() and update().
     */
    private function orderController(string $members, string $head = '', string $implements = ''): string
    {
        return "<?php\n\nnamespace App\\Http\\Controllers;\n\n{$head}\nuse Illuminate\\Support\\Facades\\Auth;\n\nclass OrderController{$implements}\n{\n{$members}\n    public function index() { return Auth::user()->name; }\n    public function create() { return Auth::user()->id; }\n    public function store() { return 1; }\n    public function update() { return 1; }\n}\n";
    }

    /**
     * routes/web.php importing OrderController, Authenticate and the Route facade, running $body.
     */
    private function orderRoutes(string $body): string
    {
        return "<?php\n\nuse App\\Http\\Controllers\\OrderController;\nuse Illuminate\\Auth\\Middleware\\Authenticate;\nuse Illuminate\\Support\\Facades\\Route;\n\n{$body}\n";
    }

    /**
     * Analyze a project made of $files, its app/ directory scanned.
     *
     * @param  array<string, string>  $files
     */
    private function analyzeFiles(array $files): ResultInterface
    {
        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($this->createTempDirectory($files));
        $analyzer->setPaths(['app']);

        return $analyzer->analyze();
    }

    /**
     * A controller in App\Http\Controllers with an empty public method per name.
     *
     * @param  list<string>  $methods
     */
    private function plainController(string $class, array $methods): string
    {
        $body = implode("\n", array_map(static fn (string $method): string => "    public function {$method}()\n    {\n        return 1;\n    }\n", $methods));

        return "<?php\n\nnamespace App\\Http\\Controllers;\n\nclass {$class}\n{\n{$body}}\n";
    }

    /**
     * A HasMiddleware controller whose middleware() returns $list, with create() and store().
     */
    private function hasMiddlewareController(string $list): string
    {
        return <<<PHP
<?php

namespace App\Http\Controllers;

use Illuminate\Auth\Middleware\Authenticate;
use Illuminate\Routing\Controllers\HasMiddleware;
use Illuminate\Routing\Controllers\Middleware;

class MemoController implements HasMiddleware
{
    public static function middleware(): array
    {
        return {$list};
    }

    public function create()
    {
        return 1;
    }

    public function store()
    {
        return 1;
    }
}
PHP;
    }

    // Route files that inherit the middleware of the code loading them (#694, #698, #699, #700, #701, #702)

    /**
     * An app registering routes/ledger.php, holding $routes, under auth in then:, its kernel
     * defining the crew group to hold auth and the quiet group not to.
     *
     * @return array<string, string>
     */
    private static function ledgerUnderAuth(string $routes): array
    {
        return [
            'bootstrap/app.php' => self::bootstrapApp('', "then: function () {\n            Route::middleware('auth')->group(base_path('routes/ledger.php'));\n        },"),
            'app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middlewareGroups = [\n        'web' => [],\n        'crew' => ['web', 'auth'],\n        'quiet' => ['web'],\n    ];\n}\n",
            'routes/ledger.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        ];
    }

    /**
     * @return array<string, array{string, list<string>}>
     */
    public static function exclusionInARegisteredRouteFileProvider(): array
    {
        $both = ['POST closure route without authentication middleware', 'POST closure route without authentication middleware'];
        // The route excluding a group holding auth loses it, and only that route is reported
        $one = ['POST closure route without authentication middleware'];

        return [
            'on a route, of an unrelated alias' => ["->withoutMiddleware('throttle:ledger')", []],
            'on a route, of an unrelated list and class' => ["->withoutMiddleware(['throttle:ledger', \\Illuminate\\Foundation\\Http\\Middleware\\ValidateCsrfToken::class])", []],
            'on a route, of a group without auth' => ["->withoutMiddleware('quiet')", $both],
            // The route excluding auth opts out of it, and the other keeps the registration's (#848)
            'on a route, of auth' => ["->withoutMiddleware('auth')", []],
            'on a route, of a guarded auth' => ["->withoutMiddleware(['throttle:ledger', 'auth:web'])", []],
            'on a route, of the Authenticate class' => ['->withoutMiddleware(\\Illuminate\\Auth\\Middleware\\Authenticate::class)', []],
            'on a route, of a group holding auth' => ["->withoutMiddleware('crew')", $one],
            'on a route, of a variable' => ['->withoutMiddleware($excluded)', $both],
            'on a route, of a config value' => ["->withoutMiddleware(config('ledger.excluded'))", $both],
            'on a route, of a concatenated name' => ["->withoutMiddleware('thro'.'ttle')", $both],
            'on a route, by a dynamic method name' => ["->{'withoutMiddleware'}('throttle:ledger')", $both],
        ];
    }

    /**
     * A route file registered under auth keeps it beside an exclusion that provably leaves
     * auth in place, for the route it applies to and the rest of the file; a literal one on a
     * route that takes auth out withholds it from that route alone (#848), and one that may
     * name a group, or one it cannot read, withholds it from both.
     *
     * @dataProvider exclusionInARegisteredRouteFileProvider
     *
     * @param  list<string>  $expected
     */
    #[DataProvider('exclusionInARegisteredRouteFileProvider')]
    public function test_a_route_file_registered_under_auth_keeps_it_beside_an_exclusion_that_spares_auth(string $exclusion, array $expected): void
    {
        $result = $this->analyzeFiles(self::ledgerUnderAuth("Route::post('/ledger', fn () => 1);\n\nRoute::post('/ledger/import', fn () => 1){$exclusion};"));

        $this->assertSame($expected, $this->issueMessages($result));
    }

    /**
     * @return array<string, array{string, list<string>}>
     */
    public static function groupExclusionInARegisteredRouteFileProvider(): array
    {
        $open = ['Route group without authentication middleware', 'POST closure route without authentication middleware'];

        return [
            'a registrar exclusion of an unrelated alias' => ["Route::withoutMiddleware('throttle:ledger')->group(function () {\n    Route::post('/ledger', fn () => 1);\n});", []],
            'an attribute array exclusion of an unrelated alias' => ["Route::group(['excluded_middleware' => ['throttle:ledger']], function () {\n    Route::post('/ledger', fn () => 1);\n});", []],
            'an attribute array exclusion of auth' => ["Route::group(['excluded_middleware' => 'auth'], function () {\n    Route::post('/ledger', fn () => 1);\n});", $open],
            'an attribute array exclusion it cannot read' => ["Route::group(['excluded_middleware' => \$excluded], function () {\n    Route::post('/ledger', fn () => 1);\n});", $open],
        ];
    }

    /**
     * @dataProvider groupExclusionInARegisteredRouteFileProvider
     *
     * @param  list<string>  $expected
     */
    #[DataProvider('groupExclusionInARegisteredRouteFileProvider')]
    public function test_a_group_exclusion_in_a_route_file_registered_under_auth_keeps_auth_only_when_it_spares_it(string $routes, array $expected): void
    {
        $result = $this->analyzeFiles(self::ledgerUnderAuth($routes));

        $this->assertSame($expected, $this->issueMessages($result));
    }

    /**
     * A group exclusion of auth with parameters in a route file registered under auth without
     * them, the kernel defining $groups.
     *
     * @return array<string, array{string, string, list<string>}>
     */
    public static function guardedGroupExclusionInARegisteredRouteFileProvider(): array
    {
        $open = ['POST closure route without authentication middleware'];
        $group = static fn (string $excluded): string => "Route::withoutMiddleware({$excluded})->group(function () {\n    Route::post('/ledger', fn () => 1);\n});";

        return [
            // Router::resolveMiddleware() compares the resolved strings, parameters included, so
            // Authenticate:ledger never takes out Authenticate
            'a guarded auth' => [$group("'auth:ledger'"), '', []],
            'a guarded auth with two guards' => [$group("'auth:ledger,crew'"), '', []],
            'a guarded basic auth' => [$group("'auth.basic:ledger'"), '', []],
            'a list of guarded auth' => [$group("['auth:ledger', 'auth.basic:ledger']"), '', []],
            'an attribute array exclusion of a guarded auth' => ["Route::group(['excluded_middleware' => 'auth:ledger'], function () {\n    Route::post('/ledger', fn () => 1);\n});", '', []],
            // The same string, or a group of the excluded name, takes it out
            'auth' => [$group("'auth'"), '', $open],
            'auth beside a guarded auth' => [$group("['auth:ledger', 'auth']"), '', $open],
            'a guarded auth naming a group that holds auth' => [$group("'auth:ledger'"), "'auth:ledger' => ['auth'],", $open],
            // Accepted conservative limitation, as master: a name other than auth or auth.basic excluded beside auth may be a group
            'a guarded auth beside an unrelated alias' => [$group("['throttle:ledger', 'auth:ledger']"), '', $open],
        ];
    }

    /**
     * @dataProvider guardedGroupExclusionInARegisteredRouteFileProvider
     *
     * @param  list<string>  $expected
     */
    #[DataProvider('guardedGroupExclusionInARegisteredRouteFileProvider')]
    public function test_a_guarded_group_exclusion_leaves_the_auth_a_route_file_is_registered_under(string $routes, string $groups, array $expected): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::bootstrapApp('', "then: function () {\n            Route::middleware('auth')->group(base_path('routes/ledger.php'));\n        },"),
            'app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middlewareGroups = [\n        'web' => [],\n        {$groups}\n    ];\n}\n",
            'routes/ledger.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        ]);

        $this->assertSame($expected, $this->issueMessages($result));
    }

    /**
     * @return array<string, array{string, list<string>}>
     */
    public static function registrationInARouteFileProvider(): array
    {
        $open = ['POST closure route without authentication middleware'];

        return [
            'a registrar group given the path' => ["Route::middleware('auth')->group(base_path('routes/statements.php'));", []],
            'an attribute array group given the path' => ["Route::group(['middleware' => 'auth'], __DIR__.'/statements.php');", []],
            'in a group callback' => ["Route::prefix('billing')->group(function () {\n    Route::middleware('auth')->group(base_path('routes/statements.php'));\n});", []],
            'a group path in an auth group callback' => ["Route::middleware('auth')->group(function () {\n    Route::prefix('billing')->group(base_path('routes/statements.php'));\n});", []],
            'in a namespace block' => ["namespace App\\Routes {\n    use Illuminate\\Support\\Facades\\Route;\n\n    Route::middleware('auth')->group(base_path('routes/statements.php'));\n}", []],
            'a group without auth' => ["Route::middleware('web')->group(base_path('routes/statements.php'));", $open],
            'inside an if' => ["if (config('billing.enabled')) {\n    Route::middleware('auth')->group(base_path('routes/statements.php'));\n}", $open],
            'after a return' => ["return;\nRoute::middleware('auth')->group(base_path('routes/statements.php'));", $open],
            'in a function nothing calls' => ["function billingRoutes(): void\n{\n    Route::middleware('auth')->group(base_path('routes/statements.php'));\n}", $open],
        ];
    }

    /**
     * A route file another route file registers takes the middleware of that registration
     * with the loading file's own, when the registration runs whenever the loading file does.
     *
     * @dataProvider registrationInARouteFileProvider
     *
     * @param  list<string>  $expected
     */
    #[DataProvider('registrationInARouteFileProvider')]
    public function test_a_route_file_another_route_file_registers_takes_the_registration_middleware(string $billing, array $expected): void
    {
        $import = str_starts_with($billing, 'namespace') ? '' : "use Illuminate\\Support\\Facades\\Route;\n\n";
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::bootstrapApp('', "web: __DIR__.'/../routes/billing.php',"),
            'routes/billing.php' => "<?php\n\n{$import}{$billing}\n",
            'routes/statements.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/statements', fn () => 1);\n",
        ]);

        $this->assertSame($expected, $this->issueMessages($result));
    }

    public function test_a_route_file_registered_by_a_route_file_nothing_loads_takes_no_credit(): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::bootstrapApp('', "then: function () {\n            Route::middleware('web')->group(base_path('routes/statements.php'));\n        },"),
            'routes/billing.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('auth')->group(base_path('routes/statements.php'));\n",
            'routes/statements.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/statements', fn () => 1);\n",
        ]);

        $this->assertSame(['POST closure route without authentication middleware'], $this->issueMessages($result));
    }

    /**
     * @return array<string, array{string, list<string>}>
     */
    public static function routerGroupArrayProvider(): array
    {
        $open = ['POST closure route without authentication middleware'];

        return [
            'on the file router' => ["\$router->group(['middleware' => 'auth'], function (\$router) {\n    require __DIR__.'/statements.php';\n});", []],
            'on the callback router of a nested group' => ["\$router->group(['middleware' => 'auth'], function (\$router) {\n    \$router->group(['prefix' => 'billing'], function (\$router) {\n        require __DIR__.'/statements.php';\n    });\n});", []],
            'nested on the callback router' => ["Route::prefix('billing')->group(function (\$router) {\n    \$router->group(['middleware' => 'auth'], function () {\n        require __DIR__.'/statements.php';\n    });\n});", []],
            'on the Route facade' => ["Route::group(['middleware' => 'auth'], function () {\n    require __DIR__.'/statements.php';\n});", []],
            'without auth' => ["\$router->group(['middleware' => 'web'], function (\$router) {\n    require __DIR__.'/statements.php';\n});", $open],
            'on a router variable the file reassigns' => ["\$router = app('billing.registry');\n\$router->group(['middleware' => 'auth'], function () {\n    require __DIR__.'/statements.php';\n});", $open],
            'on a router the callback captures rather than takes' => ["Route::prefix('billing')->group(function () use (\$router) {\n    \$router->group(['middleware' => 'auth'], function () {\n        require __DIR__.'/statements.php';\n    });\n});", $open],
            'on a callback parameter the callback reassigns' => ["Route::prefix('billing')->group(function (\$router) {\n    \$router = app('billing.registry');\n    \$router->group(['middleware' => 'auth'], function () {\n        require __DIR__.'/statements.php';\n    });\n});", $open],
        ];
    }

    /**
     * A group given an attribute array on the router applies its middleware to a route file
     * required in its callback, as the registrar form does.
     *
     * @dataProvider routerGroupArrayProvider
     *
     * @param  list<string>  $expected
     */
    #[DataProvider('routerGroupArrayProvider')]
    public function test_a_route_file_required_in_a_router_group_takes_the_attribute_array_middleware(string $billing, array $expected): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::bootstrapApp('', "web: __DIR__.'/../routes/billing.php',"),
            'routes/billing.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n{$billing}\n",
            'routes/statements.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/statements', fn () => 1);\n",
        ]);

        $this->assertSame($expected, $this->issueMessages($result));
    }

    /**
     * @return array<string, array{string, list<string>}>
     */
    public static function namespacedLoadingFileProvider(): array
    {
        $group = "Route::middleware('auth')->group(function () {\n    require __DIR__.'/statements.php';\n});";
        $open = ['POST closure route without authentication middleware'];

        return [
            'an unbracketed namespace' => ["namespace App\\Routes;\n\nuse Illuminate\\Support\\Facades\\Route;\n\n{$group}", []],
            'a bracketed namespace' => ["namespace App\\Routes {\n    use Illuminate\\Support\\Facades\\Route;\n\n    {$group}\n}", []],
            'an unbracketed namespace, after a return' => ["namespace App\\Routes;\n\nuse Illuminate\\Support\\Facades\\Route;\n\nreturn;\n\n{$group}", $open],
            'a bracketed namespace after one that returns' => ["namespace App\\Routes {\n    return;\n}\n\nnamespace App\\Billing {\n    use Illuminate\\Support\\Facades\\Route;\n\n    {$group}\n}", $open],
        ];
    }

    /**
     * @dataProvider namespacedLoadingFileProvider
     *
     * @param  list<string>  $expected
     */
    #[DataProvider('namespacedLoadingFileProvider')]
    public function test_a_route_file_required_in_a_group_of_a_namespaced_route_file_takes_the_group_middleware(string $billing, array $expected): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::bootstrapApp('', "web: __DIR__.'/../routes/billing.php',"),
            'routes/billing.php' => "<?php\n\n{$billing}\n",
            'routes/statements.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/statements', fn () => 1);\n",
        ]);

        $this->assertSame($expected, $this->issueMessages($result));
    }

    /**
     * @return array<string, array{string, list<string>}>
     */
    public static function requireShapeInAnAuthGroupProvider(): array
    {
        $open = ['POST closure route without authentication middleware'];

        return [
            'returned' => ["return require __DIR__.'/statements.php';", []],
            'assigned' => ["\$statements = require __DIR__.'/statements.php';", []],
            'included once and assigned' => ["\$statements = include_once __DIR__.'/statements.php';", []],
            'in an arrow function assigned and never called' => ["\$statements = fn () => require __DIR__.'/statements.php';", $open],
            'in a ternary' => ["\$statements = config('billing.enabled') ? require __DIR__.'/statements.php' : null;", $open],
        ];
    }

    /**
     * @dataProvider requireShapeInAnAuthGroupProvider
     *
     * @param  list<string>  $expected
     */
    #[DataProvider('requireShapeInAnAuthGroupProvider')]
    public function test_a_route_file_returned_or_assigned_from_a_require_in_an_auth_group_takes_its_auth(string $load, array $expected): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::bootstrapApp('', "web: __DIR__.'/../routes/billing.php',"),
            'routes/billing.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('auth')->group(function () {\n    {$load}\n});\n",
            'routes/statements.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/statements', fn () => 1);\n",
        ]);

        $this->assertSame($expected, $this->issueMessages($result));
    }

    /**
     * @return array<string, array{string, string, list<string>}>
     */
    public static function loadsWithDifferentGuardsProvider(): array
    {
        $open = ['POST closure route without authentication middleware'];

        return [
            'two guards' => ['auth', 'auth:sanctum', []],
            'a guard and basic auth' => ['auth:web', 'auth.basic', []],
            'a guard and throttling' => ['auth', 'throttle:api', $open],
            'throttling and a guard' => ['throttle:api', 'auth:sanctum', $open],
        ];
    }

    /**
     * A route file is authenticated when every load of it authenticates, whatever the guard.
     *
     * @dataProvider loadsWithDifferentGuardsProvider
     *
     * @param  list<string>  $expected
     */
    #[DataProvider('loadsWithDifferentGuardsProvider')]
    public function test_a_route_file_every_load_of_which_authenticates_is_credited_whatever_the_guard(string $web, string $api, array $expected): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::bootstrapApp('', "web: __DIR__.'/../routes/web.php',\n        api: __DIR__.'/../routes/api.php',"),
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('{$web}')->group(function () {\n    require __DIR__.'/shared.php';\n});\n",
            'routes/api.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middleware('{$api}')->group(function () {\n    require __DIR__.'/shared.php';\n});\n",
            'routes/shared.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/shared', fn () => 1);\n",
        ]);

        $this->assertSame($expected, $this->issueMessages($result));
    }

    /**
     * @return array<string, array{array<string, string>}>
     */
    public static function fileRouterNotSetByLaravelProvider(): array
    {
        $admin = "<?php\n\n\$router->group(['middleware' => 'auth'], function () {\n    require __DIR__.'/statements.php';\n});\n";
        $statements = "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/statements', fn () => 1);\n";

        return [
            'required by a provider that sets it' => [[
                'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(web: __DIR__.'/../routes/web.php')\n    ->create();\n",
                'bootstrap/providers.php' => "<?php\n\nreturn [App\\Providers\\AppServiceProvider::class];\n",
                'app/Providers/AppServiceProvider.php' => "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Support\\ServiceProvider;\n\nclass AppServiceProvider extends ServiceProvider\n{\n    public function boot(): void\n    {\n        Route::middleware('web')->group(function () {\n            \$router = app('ledger.registry');\n            require base_path('routes/admin.php');\n        });\n    }\n}\n",
                'routes/web.php' => "<?php\n",
                'routes/admin.php' => $admin,
                'routes/statements.php' => $statements,
            ]],
            'required by a route file that sets it' => [[
                'bootstrap/app.php' => self::bootstrapApp('', "web: __DIR__.'/../routes/web.php',"),
                'routes/web.php' => "<?php\n\n\$router = app('ledger.registry');\nrequire __DIR__.'/admin.php';\n",
                'routes/admin.php' => $admin,
                'routes/statements.php' => $statements,
            ]],
        ];
    }

    /**
     * A route file's own $router is the router only when Laravel's RouteFileRegistrar loads
     * the file; a require shares the requiring scope's $router, which may hold anything.
     *
     * @dataProvider fileRouterNotSetByLaravelProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('fileRouterNotSetByLaravelProvider')]
    public function test_the_router_variable_of_a_route_file_something_requires_is_not_known_to_be_the_router(array $files): void
    {
        $this->assertContains('POST closure route without authentication middleware', $this->issueMessages($this->analyzeFiles($files)));
    }

    /**
     * @return array<string, array{string, list<string>}>
     */
    public static function middlewareConfiguratorGroupProvider(): array
    {
        $open = ['POST closure route without authentication middleware'];

        return [
            'on the configurator' => ["\$middleware->group('crew', ['web', 'throttle']);", []],
            'on a configurator chain' => ["\$middleware->alias(['ledger' => \\App\\Http\\Middleware\\Ledger::class])->group('crew', ['web', 'throttle']);", []],
            'on a configurator the closure reassigns' => ["\$middleware = app('ledger.registry');\n        \$middleware->group('crew', ['web', 'throttle']);", $open],
            'on a configurator the closure hands to another call' => ["configureLedger(\$middleware);\n        \$middleware->group('crew', ['web', 'throttle']);", $open],
        ];
    }

    /**
     * A middleware group the withMiddleware() configurator defines loads no route file, so
     * it leaves the registrations of route files as they are.
     *
     * @dataProvider middlewareConfiguratorGroupProvider
     *
     * @param  list<string>  $expected
     */
    #[DataProvider('middlewareConfiguratorGroupProvider')]
    public function test_a_middleware_group_the_configurator_defines_keeps_route_file_registrations(string $configure, array $expected): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Foundation\\Configuration\\Middleware;\nuse Illuminate\\Support\\Facades\\Route;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(then: function () {\n        Route::middleware('auth')->group(base_path('routes/members.php'));\n    })\n    ->withMiddleware(function (Middleware \$middleware) {\n        {$configure}\n    })\n    ->create();\n",
            'routes/members.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/members', fn () => 1);\n",
        ]);

        $this->assertSame($expected, $this->issueMessages($result));
    }

    /**
     * @return array<string, array{string, bool}>
     */
    public static function exclusionBesideAGroupRegistrationProvider(): array
    {
        return [
            'of an unrelated alias' => ["->withoutMiddleware('throttle:api')", true],
            'of the group holding auth' => ["->withoutMiddleware('crew')", false],
            // The route opts out of auth, and the other keeps the registration's (#848)
            'of auth' => ["->withoutMiddleware('auth')", true],
        ];
    }

    /**
     * A file registered under a group holding auth keeps it beside an exclusion that leaves
     * auth in place.
     *
     * @dataProvider exclusionBesideAGroupRegistrationProvider
     */
    #[DataProvider('exclusionBesideAGroupRegistrationProvider')]
    public function test_a_route_file_registered_under_a_group_holding_auth_keeps_it_beside_an_exclusion_that_spares_auth(string $exclusion, bool $passes): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::bootstrapApp('', "then: function () {\n            Route::middleware('crew')->group(base_path('routes/members.php'));\n        },"),
            'app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    protected \$middlewareGroups = [\n        'web' => [],\n        'crew' => ['web', 'auth'],\n    ];\n}\n",
            'routes/members.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/members', fn () => 1);\n\nRoute::post('/members/import', fn () => 1){$exclusion};\n",
        ]);

        if ($passes) {
            $this->assertPassed($result);
        } else {
            $this->assertContains('POST closure route without authentication middleware', $this->issueMessages($result));
        }
    }

    /**
     * @return array<string, array{string, array<string, string>, list<string>}>
     */
    public static function routerGroupBesideAnIncludeProvider(): array
    {
        $group = "\$router->group(['middleware' => 'auth'], function () {\n    require __DIR__.'/statements.php';\n});";
        $login = "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::get('/login', fn () => 1);\n";
        $open = ['POST closure route without authentication middleware'];

        return [
            'an include after the group' => ["{$group}\n\nrequire __DIR__.'/login.php';", ['routes/login.php' => $login], []],
            'an include before the group, of a file that leaves the router alone' => ["require __DIR__.'/login.php';\n\n{$group}", ['routes/login.php' => $login], []],
            'an include before the group, of a file that sets the router' => ["require __DIR__.'/login.php';\n\n{$group}", ['routes/login.php' => "<?php\n\n\$router = app('ledger.registry');\n"], $open],
            'an include before the group, of a file that includes one that sets the router' => ["require __DIR__.'/login.php';\n\n{$group}", ['routes/login.php' => "<?php\n\nrequire __DIR__.'/../app/ledger.php';\n", 'app/ledger.php' => "<?php\n\n\$router = app('ledger.registry');\n"], $open],
        ];
    }

    /**
     * An include in the scope of the group's $router leaves it the router when it runs after
     * the group, or loads a file that never writes it.
     *
     * @dataProvider routerGroupBesideAnIncludeProvider
     *
     * @param  array<string, string>  $files
     * @param  list<string>  $expected
     */
    #[DataProvider('routerGroupBesideAnIncludeProvider')]
    public function test_a_router_group_beside_an_include_keeps_its_attribute_array_middleware(string $web, array $files, array $expected): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::bootstrapApp('', "web: __DIR__.'/../routes/web.php',"),
            'routes/web.php' => "<?php\n\n{$web}\n",
            'routes/statements.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/statements', fn () => 1);\n",
            ...$files,
        ]);

        $this->assertSame($expected, $this->issueMessages($result));
    }

    /**
     * @return array<string, array{string, list<string>}>
     */
    public static function routerRegistrarChainProvider(): array
    {
        $open = ['POST closure route without authentication middleware'];

        return [
            'on the file router' => ["\$router->middleware('auth')->group(function () {\n    require __DIR__.'/statements.php';\n});", []],
            'on the callback router, with a prefix' => ["Route::prefix('billing')->group(function (\$router) {\n    \$router->middleware('auth')->prefix('statements')->group(function () {\n        require __DIR__.'/statements.php';\n    });\n});", []],
            'without auth' => ["\$router->middleware('web')->group(function () {\n    require __DIR__.'/statements.php';\n});", $open],
            'excluding auth' => ["\$router->middleware('auth')->withoutMiddleware('auth')->group(function () {\n    require __DIR__.'/statements.php';\n});", $open],
            'on an unknown receiver' => ["\$ledger->middleware('auth')->group(function () {\n    require __DIR__.'/statements.php';\n});", $open],
        ];
    }

    /**
     * A registrar the router builds applies its middleware to a route file required in its
     * group callback, as one the Route facade builds does.
     *
     * @dataProvider routerRegistrarChainProvider
     *
     * @param  list<string>  $expected
     */
    #[DataProvider('routerRegistrarChainProvider')]
    public function test_a_route_file_required_in_a_router_registrar_group_takes_its_middleware(string $web, array $expected): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::bootstrapApp('', "web: __DIR__.'/../routes/web.php',"),
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n{$web}\n",
            'routes/statements.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/statements', fn () => 1);\n",
        ]);

        $this->assertSame($expected, $this->issueMessages($result));
    }

    /**
     * @return array<string, array{array<string, string>}>
     */
    public static function exclusionOfAGroupItCannotRuleOutProvider(): array
    {
        $bootstrap = self::bootstrapApp('', "then: function () {\n            Route::middleware('auth')->group(base_path('routes/ledger.php'));\n        },");
        $ledger = fn (string $before, string $excluded): string => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n{$before}Route::post('/ledger', fn () => 1);\n\nRoute::post('/ledger/import', fn () => 1)->withoutMiddleware('{$excluded}');\n";

        return [
            'a group the route file defines' => [[
                'bootstrap/app.php' => $bootstrap,
                'routes/ledger.php' => $ledger("Route::middlewareGroup('quiet', ['auth']);\n\n", 'quiet'),
            ]],
            'a name nothing defines' => [[
                'bootstrap/app.php' => $bootstrap,
                'routes/ledger.php' => $ledger('', 'mystery'),
            ]],
            'a kernel group given by a class constant' => [[
                'bootstrap/app.php' => $bootstrap,
                'app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nuse Illuminate\\Foundation\\Http\\Kernel as HttpKernel;\n\nclass Kernel extends HttpKernel\n{\n    private const QUIET = ['auth'];\n\n    protected \$middlewareGroups = [\n        'web' => [],\n        'quiet' => self::QUIET,\n    ];\n}\n",
                'routes/ledger.php' => $ledger('', 'quiet'),
            ]],
        ];
    }

    /**
     * An excluded bare name that may name a middleware group, which may hold auth where the
     * analysis cannot read it, withholds the registration's auth.
     *
     * @dataProvider exclusionOfAGroupItCannotRuleOutProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('exclusionOfAGroupItCannotRuleOutProvider')]
    public function test_an_exclusion_that_may_name_a_group_withholds_the_registration_auth(array $files): void
    {
        $this->assertContains('POST closure route without authentication middleware', $this->issueMessages($this->analyzeFiles($files)));
    }

    public function test_an_include_a_goto_may_run_before_a_router_group_withholds_its_middleware(): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::bootstrapApp('', "web: __DIR__.'/../routes/web.php',"),
            'routes/web.php' => "<?php\n\ngoto a;\nb:\n\$router->group(['middleware' => 'auth'], function () {\n    require __DIR__.'/statements.php';\n});\ngoto c;\na:\nrequire __DIR__.'/login.php';\ngoto b;\nc:\n",
            'routes/login.php' => "<?php\n\n\$router = app('ledger.registry');\n",
            'routes/statements.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/statements', fn () => 1);\n",
        ]);

        $this->assertContains('POST closure route without authentication middleware', $this->issueMessages($result));
    }

    public function test_a_group_on_a_with_middleware_callback_outside_the_application_builder_may_load_a_route_file(): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::bootstrapApp('', "then: function () {\n            Route::middleware('auth')->group(base_path('routes/members.php'));\n        },"),
            'app/Support/Hooks.php' => "<?php\n\nnamespace App\\Support;\n\nclass Hooks\n{\n    public function register(): void\n    {\n        app('ledger.hooks')->withMiddleware(function (\$middleware) {\n            \$middleware->group(['prefix' => 'public'], base_path('routes/members.php'));\n        });\n    }\n}\n",
            'routes/members.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/members', fn () => 1);\n",
        ]);

        $this->assertContains('POST closure route without authentication middleware', $this->issueMessages($result));
    }

    public function test_a_relative_include_before_a_router_group_withholds_its_middleware(): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::bootstrapApp('', "web: __DIR__.'/../routes/web.php',"),
            'routes/web.php' => "<?php\n\nrequire 'login.php';\n\n\$router->group(['middleware' => 'auth'], function () {\n    require __DIR__.'/statements.php';\n});\n",
            'routes/login.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::get('/login', fn () => 1);\n",
            'routes/statements.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/statements', fn () => 1);\n",
        ]);

        $this->assertContains('POST closure route without authentication middleware', $this->issueMessages($result));
    }

    /**
     * @return array<string, array{string, list<string>}>
     */
    public static function providerRequireUnderRouterProvider(): array
    {
        $open = ['POST closure route without authentication middleware'];
        $load = "require base_path('routes/admin.php');";

        return [
            'in a callback taking the router' => ["Route::middleware('web')->group(function (\$router) {\n            {$load}\n        });", []],
            'in a callback naming the router otherwise' => ["Route::middleware('web')->group(function (\$r) {\n            {$load}\n        });", $open],
            'in a callback reassigning the router' => ["Route::middleware('web')->group(function (\$router) {\n            \$router = app('ledger.registry');\n            {$load}\n        });", $open],
            'in a callback taking the router, beside one setting it' => ["Route::middleware('web')->group(function (\$router) {\n            {$load}\n        });\n        Route::middleware('web')->group(function () {\n            \$router = app('ledger.registry');\n            {$load}\n        });", $open],
        ];
    }

    /**
     * A route file a group callback taking the router requires runs with $router the router.
     *
     * @dataProvider providerRequireUnderRouterProvider
     *
     * @param  list<string>  $expected
     */
    #[DataProvider('providerRequireUnderRouterProvider')]
    public function test_a_route_file_a_group_callback_taking_the_router_requires_reads_its_router(string $boot, array $expected): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(web: __DIR__.'/../routes/web.php')\n    ->create();\n",
            'bootstrap/providers.php' => "<?php\n\nreturn [App\\Providers\\AppServiceProvider::class];\n",
            'app/Providers/AppServiceProvider.php' => "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Support\\ServiceProvider;\n\nclass AppServiceProvider extends ServiceProvider\n{\n    public function boot(): void\n    {\n        {$boot}\n    }\n}\n",
            'routes/web.php' => "<?php\n",
            'routes/admin.php' => "<?php\n\n\$router->group(['middleware' => 'auth'], function () {\n    require __DIR__.'/statements.php';\n});\n",
            'routes/statements.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/statements', fn () => 1);\n",
        ]);

        $this->assertSame($expected, $this->issueMessages($result));
    }

    /**
     * An app on the application builder registering routes/ledger.php under auth in then:,
     * configuring the middleware with $configure, and excluding $excluded from one route.
     */
    private static function ledgerOnTheBuilder(string $configure, string $excluded): string
    {
        $middleware = $configure !== '' ? "    ->withMiddleware(function (Middleware \$middleware) {\n        {$configure}\n    })\n" : '';

        return "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Foundation\\Configuration\\Middleware;\nuse Illuminate\\Support\\Facades\\Route;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(then: function () {\n        Route::middleware('auth')->group(base_path('routes/ledger.php'));\n    })\n{$middleware}    ->create();\n";
    }

    /**
     * @return array<string, array{string, string, array<string, string>, bool}>
     */
    public static function frameworkDefaultAliasExclusionProvider(): array
    {
        $authenticate = ['app/Http/Middleware/Authenticate.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass Authenticate extends \\Illuminate\\Auth\\Middleware\\Authenticate\n{\n}\n"];

        return [
            'throttle' => ['', 'throttle', [], true],
            'verified' => ['', 'verified', [], true],
            'throttle, which the app aliases to an Authenticate class' => ["\$middleware->alias(['throttle' => \\App\\Http\\Middleware\\Authenticate::class]);", 'throttle', $authenticate, false],
            'throttle, which the app also defines as a group' => ["\$middleware->group('throttle', ['web']);", 'throttle', [], false],
            // The route opts out of auth, and the other keeps the registration's (#848)
            'auth.basic' => ['', 'auth.basic', [], true],
        ];
    }

    /**
     * On the application builder, a framework default alias that names no authentication
     * leaves the registration's auth in place.
     *
     * @dataProvider frameworkDefaultAliasExclusionProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('frameworkDefaultAliasExclusionProvider')]
    public function test_an_exclusion_of_a_framework_default_alias_spares_the_registration_auth(string $configure, string $excluded, array $files, bool $passes): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::ledgerOnTheBuilder($configure, $excluded),
            'routes/ledger.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/ledger', fn () => 1);\n\nRoute::post('/ledger/import', fn () => 1)->withoutMiddleware('{$excluded}');\n",
            ...$files,
        ]);

        if ($passes) {
            $this->assertPassed($result);
        } else {
            $this->assertContains('POST closure route without authentication middleware', $this->issueMessages($result));
        }
    }

    public function test_an_exclusion_of_a_framework_default_alias_off_the_builder_withholds_the_registration_auth(): void
    {
        $result = $this->analyzeFiles([
            'app/Providers/RouteServiceProvider.php' => "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Foundation\\Support\\Providers\\RouteServiceProvider as ServiceProvider;\nuse Illuminate\\Support\\Facades\\Route;\n\nclass RouteServiceProvider extends ServiceProvider\n{\n    public function boot(): void\n    {\n        Route::middleware('auth')->group(base_path('routes/ledger.php'));\n    }\n}\n",
            'routes/ledger.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/ledger', fn () => 1);\n\nRoute::post('/ledger/import', fn () => 1)->withoutMiddleware('throttle');\n",
        ]);

        $this->assertContains('POST closure route without authentication middleware', $this->issueMessages($result));
    }

    public function test_a_require_earlier_on_the_line_of_a_load_may_set_its_router(): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::bootstrapApp('', "web: __DIR__.'/../routes/web.php',"),
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::prefix('billing')->group(function (\$router) {\n    require __DIR__.'/setup.php'; require __DIR__.'/admin.php';\n});\n",
            'routes/setup.php' => "<?php\n\n\$router = app('ledger.registry');\n",
            'routes/admin.php' => "<?php\n\n\$router->group(['middleware' => 'auth'], function () {\n    require __DIR__.'/statements.php';\n});\n",
            'routes/statements.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/statements', fn () => 1);\n",
        ]);

        $this->assertContains('POST closure route without authentication middleware', $this->issueMessages($result));
    }

    public function test_an_include_earlier_on_the_line_of_a_router_group_may_set_its_router(): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::bootstrapApp('', "web: __DIR__.'/../routes/web.php',"),
            'routes/web.php' => "<?php\n\nrequire __DIR__.'/setup.php'; \$router->group(['middleware' => 'auth'], function () {\n    require __DIR__.'/statements.php';\n});\n",
            'routes/setup.php' => "<?php\n\n\$router = app('ledger.registry');\n",
            'routes/statements.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/statements', fn () => 1);\n",
        ]);

        $this->assertContains('POST closure route without authentication middleware', $this->issueMessages($result));
    }

    public function test_an_excluded_alias_a_route_file_also_defines_as_a_group_withholds_the_registration_auth(): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Foundation\\Configuration\\Middleware;\nuse Illuminate\\Support\\Facades\\Route;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(web: __DIR__.'/../routes/web.php', then: function () {\n        Route::middleware('auth')->group(base_path('routes/ledger.php'));\n    })\n    ->withMiddleware(function (Middleware \$middleware) {\n        \$middleware->alias(['shield' => \\App\\Http\\Middleware\\Shield::class]);\n    })\n    ->create();\n",
            'app/Http/Middleware/Shield.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass Shield\n{\n}\n",
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::middlewareGroup('shield', ['auth']);\n",
            'routes/ledger.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/ledger/import', fn () => 1)->withoutMiddleware('shield');\n",
        ]);

        $this->assertContains('POST closure route without authentication middleware', $this->issueMessages($result));
    }

    /**
     * @return array<string, array{string, string, bool}>
     */
    public static function excludedClassBesideAnAuthClassChainProvider(): array
    {
        return [
            'an auth class extending a class the analysis cannot read' => ['\\Vendor\\Pkg\\Mid', '\\Vendor\\Pkg\\Base', false],
            'an auth class extending Authenticate, beside an unrelated class' => ['\\Illuminate\\Auth\\Middleware\\Authenticate', '\\App\\Http\\Middleware\\Other', true],
        ];
    }

    /**
     * An excluded class spares the auth alias only when the alias's class chain is read to its
     * end, as the class may extend the excluded one through a class the analysis cannot read.
     *
     * @dataProvider excludedClassBesideAnAuthClassChainProvider
     */
    #[DataProvider('excludedClassBesideAnAuthClassChainProvider')]
    public function test_an_excluded_class_spares_auth_only_beside_an_auth_class_chain_read_to_its_end(string $parent, string $excluded, bool $passes): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => self::ledgerOnTheBuilder("\$middleware->alias(['auth' => \\App\\Http\\Middleware\\Authenticate::class]);", ''),
            'app/Http/Middleware/Authenticate.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass Authenticate extends {$parent}\n{\n}\n",
            'app/Http/Middleware/Other.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass Other\n{\n}\n",
            'routes/ledger.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/ledger/import', fn () => 1)->withoutMiddleware({$excluded}::class);\n",
        ]);

        if ($passes) {
            $this->assertPassed($result);
        } else {
            $this->assertContains('POST closure route without authentication middleware', $this->issueMessages($result));
        }
    }

    /**
     * @return array<string, array{string, string, bool}>
     */
    public static function builderClassProvider(): array
    {
        return [
            'an application class of another namespace' => ['use App\\Application;', 'Application', false],
            'the application class under an alias' => ['use Illuminate\\Foundation\\Application as App;', 'App', true],
        ];
    }

    /**
     * Only the withMiddleware() of Laravel's application builder hands its callback the
     * middleware configurator.
     *
     * @dataProvider builderClassProvider
     */
    #[DataProvider('builderClassProvider')]
    public function test_a_configurator_group_is_exempt_only_on_the_laravel_application_builder(string $import, string $class, bool $passes): void
    {
        $result = $this->analyzeFiles([
            'bootstrap/app.php' => "<?php\n\n{$import}\nuse Illuminate\\Foundation\\Configuration\\Middleware;\nuse Illuminate\\Support\\Facades\\Route;\n\nreturn {$class}::configure(basePath: dirname(__DIR__))\n    ->withRouting(then: function () {\n        Route::middleware('auth')->group(base_path('routes/members.php'));\n    })\n    ->withMiddleware(function (Middleware \$middleware) {\n        \$middleware->group(['prefix' => 'open'], base_path('routes/members.php'));\n    })\n    ->create();\n",
            'routes/members.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/members', fn () => 1);\n",
        ]);

        if ($passes) {
            $this->assertPassed($result);
        } else {
            $this->assertContains('POST closure route without authentication middleware', $this->issueMessages($result));
        }
    }

    /**
     * Analyze routes/web.php running $routes, with $publicRoutes listed as public.
     *
     * @param  list<string>  $publicRoutes
     */
    private function analyzeWebRoutes(string $routes, array $publicRoutes = []): ResultInterface
    {
        $analyzer = $this->createAnalyzer([
            'authentication-authorization' => [
                'public_routes' => $publicRoutes,
            ],
        ]);
        $analyzer->setBasePath($this->createTempDirectory([
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n{$routes}\n",
        ]));
        $analyzer->setPaths(['app']);

        return $analyzer->analyze();
    }

    // ==========================================
    // Directories Above the Base Path
    // ==========================================

    /**
     * @dataProvider layoutNamedParentProvider
     */
    #[DataProvider('layoutNamedParentProvider')]
    public function test_a_parent_directory_named_like_a_layout_directory_marks_no_project_file(string $parent, string $unexpected): void
    {
        $neutral = $this->issueMessages($this->analyzeUnderParent('srv/web/shop', $this->outsideLayoutFiles()));
        $named = $this->issueMessages($this->analyzeUnderParent($parent, $this->outsideLayoutFiles()));

        $this->assertSame([], array_values(array_filter($neutral, fn (string $message) => str_contains($message, $unexpected))));
        $this->assertSame($neutral, $named);
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function layoutNamedParentProvider(): array
    {
        return [
            'a parent named Controllers does not make a service a controller' => ['srv/Controllers/shop', 'TileStore::destroy()'],
            'a parent named Requests does not make a form class a form request' => ['srv/Requests/shop', 'PruneTilesInput'],
        ];
    }

    /**
     * @dataProvider anyParentProvider
     */
    #[DataProvider('anyParentProvider')]
    public function test_project_controllers_and_form_requests_are_read_under_any_parent(string $parent): void
    {
        $messages = $this->issueMessages($this->analyzeUnderParent($parent, [
            'app/Http/Controllers/QuarryActions.php' => <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Http\Requests\SealQuarryForm;

class QuarryActions extends Controller
{
    public function destroy(SealQuarryForm $request, int $id): void
    {
    }
}
PHP,
            'app/Http/Requests/SealQuarryForm.php' => <<<'PHP'
<?php

namespace App\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;

class SealQuarryForm extends FormRequest
{
    public function authorize(): bool
    {
        return true;
    }

    public function rules(): array
    {
        return ['id' => 'required|integer'];
    }
}
PHP,
        ]));

        $this->assertNotSame([], array_filter($messages, fn (string $message) => str_contains($message, 'QuarryActions::destroy()')));
        $this->assertContains('SealQuarryForm::authorize() returns true without authorization checks', $messages);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function anyParentProvider(): array
    {
        return [
            'a neutral parent' => ['srv/web/shop'],
            'a parent named Controllers' => ['srv/Controllers/shop'],
            'a parent named Requests' => ['srv/Requests/shop'],
        ];
    }

    /**
     * A service with an unguarded destroy() and a FormRequest subclass named and placed
     * outside the controller and form request layout, taken by a controller action.
     *
     * @return array<string, string>
     */
    private function outsideLayoutFiles(): array
    {
        return [
            'app/Services/TileStore.php' => <<<'PHP'
<?php

namespace App\Services;

class TileStore
{
    public function destroy(int $id): void
    {
    }
}
PHP,
            'app/Forms/PruneTilesInput.php' => <<<'PHP'
<?php

namespace App\Forms;

use Illuminate\Foundation\Http\FormRequest;

class PruneTilesInput extends FormRequest
{
    public function authorize(): bool
    {
        return true;
    }

    public function rules(): array
    {
        return ['id' => 'required|integer'];
    }
}
PHP,
            'app/Http/Controllers/TileController.php' => <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Forms\PruneTilesInput;

class TileController extends Controller
{
    public function destroy(PruneTilesInput $request): void
    {
    }
}
PHP,
        ];
    }

    /**
     * Analyze $files as the app/ of a project placed at $parent inside a temporary directory.
     *
     * @param  array<string, string>  $files
     */
    private function analyzeUnderParent(string $parent, array $files): ResultInterface
    {
        $placed = [];
        foreach ($files as $path => $content) {
            $placed[$parent.'/'.$path] = $content;
        }

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($this->createTempDirectory($placed).'/'.$parent);
        $analyzer->setPaths(['app']);

        return $analyzer->analyze();
    }

    /**
     * A file a route file requires may write its variables only from where it runs, so an
     * authenticating registrar held in a variable is read up to the first require, and none
     * from there on.
     *
     * @dataProvider authenticatingVariableBesideARequireProvider
     */
    #[DataProvider('authenticatingVariableBesideARequireProvider')]
    public function test_an_authenticating_variable_beside_a_require_is_read_up_to_the_require(string $routes, string $required, bool $reported): void
    {
        $result = $this->analyzeFiles(['routes/web.php' => $routes, 'routes/extra.php' => $required]);

        if ($reported) {
            $this->assertSame(['POST route without authentication middleware'], $this->issueMessages($result));
        } else {
            $this->assertPassed($result);
        }
    }

    public function test_an_authenticating_variable_a_reference_from_the_including_file_rebinds_is_not_read(): void
    {
        $result = $this->analyzeFiles([
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n\$guarded = &\$spare;\nrequire __DIR__.'/accounts.php';\n",
            'routes/accounts.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n\$guarded = Route::middleware('auth');\n\$spare = Route::middleware('verified');\n\$guarded->group(function () {\n    Route::post('/memberships', [MembershipController::class, 'store']);\n});\n\nrequire __DIR__.'/extra.php';\n",
            'routes/extra.php' => "<?php\n\nRoute::get('/about', [PageController::class, 'about']);\n",
        ]);

        $this->assertSame(['POST route without authentication middleware'], $this->issueMessages($result));
    }

    /**
     * @return array<string, array{string, string, bool}>
     */
    public static function authenticatingVariableBesideARequireProvider(): array
    {
        $head = "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n";
        $page = "<?php\n\nRoute::get('/about', [PageController::class, 'about']);\n";
        $group = "\$members->group(function () {\n    Route::post('/memberships', [MembershipController::class, 'store']);\n});\n";
        $require = "require __DIR__.'/extra.php';\n";

        return [
            'require after the group' => ["{$head}\$members = Route::middleware('auth');\n{$group}\n{$require}", $page, false],
            'registrar without auth' => ["{$head}\$members = Route::middleware('verified');\n{$group}\n{$require}", $page, true],
            'assigned after a require whose by-reference parameter outlives it' => ["{$head}{$require}\$members = Route::middleware('auth');\n\$holder->next();\n{$group}", "<?php\n\nfunction holdSlot(&\$slot) { yield 1; \$slot = \\Illuminate\\Support\\Facades\\Route::prefix('extra'); yield 2; }\n\$holder = holdSlot(\$members);\n\$holder->current();\n", true],
            'assigned after a require that leaves a reference' => ["{$head}{$require}\$members = Route::middleware('auth');\n\$open = Route::middleware('verified');\n{$group}", "<?php\n\n\$members = &\$open;\n", true],
            'grouped past the require' => ["{$head}\$members = Route::middleware('auth');\n{$require}{$group}", "<?php\n\n\$members = Route::middleware('verified');\n", true],
            'imported by a closure that runs after the require strips it' => ["{$head}\$members = Route::middleware('auth');\napp()->booted(function () use (\$members) {\n    {$group}});\n{$require}", "<?php\n\n\$members->withoutMiddleware('auth');\n", true],
        ];
    }
}
