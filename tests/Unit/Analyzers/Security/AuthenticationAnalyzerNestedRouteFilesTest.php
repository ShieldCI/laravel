<?php

declare(strict_types=1);

namespace ShieldCI\Tests\Unit\Analyzers\Security;

use Illuminate\Config\Repository;
use PHPUnit\Framework\Attributes\DataProvider;
use ShieldCI\Analyzers\Security\AuthenticationAnalyzer;
use ShieldCI\AnalyzersCore\Contracts\AnalyzerInterface;
use ShieldCI\AnalyzersCore\Enums\Status;
use ShieldCI\Tests\AnalyzerTestCase;

/**
 * Route files in a subdirectory of routes/ (#573): one is graded only when a load the
 * analysis reads, and that provably runs, reaches it, under the prefix and middleware of
 * that load. A file nothing readable loads stays unscanned.
 */
class AuthenticationAnalyzerNestedRouteFilesTest extends AnalyzerTestCase
{
    private const ROUTES = "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n";

    private const AUTHENTICATE = '\\Illuminate\\Auth\\Middleware\\Authenticate::class';

    private const MIDDLEWARE_CONSTANTS = "<?php\n\nnamespace App\\Support;\n\nclass Mw\n{\n    public const LIST = ['web', 'auth'];\n\n    public const AUTH = 'auth';\n}\n";

    private const ROUTE_MACRO = "Route::macro('desk', fn () => Route::middleware(['web', 'auth'])->prefix('desk'));";

    private const OPEN_DESK = 'POST closure route without authentication middleware @routes/desk/tickets.php';

    /** @var list<string> */
    private array $publicRoutes = [];

    protected function createAnalyzer(): AnalyzerInterface
    {
        $config = new Repository(['shieldci' => ['analyzers' => ['security' => [
            'enabled' => true,
            'authentication-authorization' => ['public_routes' => ['/login', '/up', ...$this->publicRoutes]],
        ]]]]);

        return new AuthenticationAnalyzer($this->parser, $config);
    }

    /**
     * The issues a project made of $files raises, as "message @file relative to the project".
     *
     * @param  array<string, string>  $files
     * @param  list<string>  $public
     * @param  array<string, string>  $links  Symbolic links to create, by path, each to its target
     * @return list<string>
     */
    private function issuesOf(array $files, array $public = [], array $links = []): array
    {
        $this->publicRoutes = $public;
        $dir = $this->createTempDirectory($files);
        foreach ($links as $link => $target) {
            @mkdir(dirname($dir.'/'.$link), 0777, true);
            if (! @symlink($target, $dir.'/'.$link)) {
                $this->markTestSkipped('Symbolic links are not supported here');
            }
        }
        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($dir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();
        // An analysis that errors reports no issues, which would read as a pass
        $this->assertNotSame(Status::Error, $result->getStatus(), $result->getMessage());

        $issues = [];
        foreach ($result->getIssues() as $issue) {
            $file = (string) $issue->location?->file;
            $real = realpath($dir);
            $issues[] = $issue->message.' @'.str_replace([$dir.'/', ($real !== false ? $real : $dir).'/'], '', $file);
        }
        sort($issues);

        return $issues;
    }

    /**
     * A Laravel 11 application: routes/web.php under web, then: running $then, its listed
     * AppServiceProvider's boot() running $boot.
     *
     * @param  array<string, string>  $extra
     * @return array<string, string>
     */
    private static function app(string $then = '', string $boot = '', string $web = '', array $extra = [], string $register = ''): array
    {
        return array_merge([
            'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Support\\Facades\\Route;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(\n        web: __DIR__.'/../routes/web.php',\n        health: '/up',\n        then: function () {\n            {$then}\n        },\n    )\n    ->create();\n",
            'bootstrap/providers.php' => "<?php\n\nreturn [\n    App\\Providers\\AppServiceProvider::class,\n];\n",
            'routes/web.php' => self::ROUTES."Route::get('/', fn () => 1);\n".$web,
            'app/Providers/AppServiceProvider.php' => self::provider("        {$boot}", '', 'AppServiceProvider', $register),
        ], $extra);
    }

    private static function provider(string $boot, string $members = '', string $class = 'AppServiceProvider', string $register = '', string $extends = 'ServiceProvider'): string
    {
        $register = $register !== '' ? "    public function register(): void\n    {\n        {$register}\n    }\n\n" : '';

        return "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Support\\ServiceProvider;\n\nclass {$class} extends {$extends}\n{\n{$register}    public function boot(): void\n    {\n{$boot}\n    }\n{$members}\n}\n";
    }

    /** @return array<string, string> */
    private static function desk(string $routes = "Route::post('/tickets', fn () => 1);\n"): array
    {
        return ['routes/desk/tickets.php' => self::ROUTES.$routes];
    }

    // =====================================================================
    // A nested file a readable load reaches is graded (each fails on master)
    // =====================================================================

    /** @return array<string, array{string, string, string}> */
    public static function reachedOpenProvider(): array
    {
        return [
            'a then: group given its path' => ["Route::middleware('web')->group(base_path('routes/desk/tickets.php'));", '', ''],
            'a then: group given a __DIR__ path' => ["Route::middleware('web')->group(__DIR__.'/../routes/desk/tickets.php');", '', ''],
            'a then: prefixed group' => ["Route::prefix('desk')->middleware('web')->group(base_path('routes/desk/tickets.php'));", '', ''],
            'an include in a then: group callback' => ["Route::middleware('web')->group(function () {\n                include base_path('routes/desk/tickets.php');\n            });", '', ''],
            'a listed provider boot() group' => ['', "Route::middleware('web')->group(base_path('routes/desk/tickets.php'));", ''],
            'a require among web.php statements' => ['', '', "require __DIR__.'/desk/tickets.php';\n"],
            'a require in a web.php group without auth' => ['', '', "Route::prefix('desk')->group(function () {\n    require __DIR__.'/desk/tickets.php';\n});\n"],
        ];
    }

    /**
     * @dataProvider reachedOpenProvider
     */
    #[DataProvider('reachedOpenProvider')]
    public function test_a_nested_route_file_a_readable_load_reaches_without_auth_is_reported(string $then, string $boot, string $web): void
    {
        $this->assertSame([self::OPEN_DESK], $this->issuesOf(self::app($then, $boot, $web, self::desk())));
    }

    public function test_a_group_without_auth_inside_a_reached_nested_route_file_is_reported(): void
    {
        $files = self::app("Route::middleware('web')->group(base_path('routes/desk/tickets.php'));", '', '', self::desk("Route::middleware('throttle:60,1')->group(function () {\n    Route::post('/tickets', fn () => 1);\n});\n"));

        $this->assertSame([self::OPEN_DESK], $this->issuesOf($files));
    }

    public function test_a_nested_route_file_loaded_by_a_reached_nested_file_is_reported(): void
    {
        $files = self::app("Route::middleware('web')->group(base_path('routes/desk/index.php'));", '', '', [
            ...self::desk(),
            'routes/desk/index.php' => self::ROUTES."Route::get('/desk', fn () => 1);\nrequire __DIR__.'/tickets.php';\n",
        ]);

        $this->assertSame([self::OPEN_DESK], $this->issuesOf($files));
    }

    public function test_a_nested_route_file_a_laravel_10_route_service_provider_registers_is_reported(): void
    {
        $files = [
            'config/app.php' => "<?php\n\nreturn [\n    'providers' => [\n        App\\Providers\\RouteServiceProvider::class,\n    ],\n];\n",
            'app/Providers/RouteServiceProvider.php' => "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Foundation\\Support\\Providers\\RouteServiceProvider as ServiceProvider;\nuse Illuminate\\Support\\Facades\\Route;\n\nclass RouteServiceProvider extends ServiceProvider\n{\n    public function boot(): void\n    {\n        \$this->routes(function () {\n            Route::middleware('web')->group(base_path('routes/web.php'));\n            Route::middleware('web')->group(base_path('routes/desk/tickets.php'));\n        });\n    }\n}\n",
            'routes/web.php' => self::ROUTES."Route::get('/', fn () => 1);\n",
            ...self::desk(),
        ];

        $this->assertSame([self::OPEN_DESK], $this->issuesOf($files));
    }

    public function test_a_registration_excluding_the_authenticate_class_strips_the_auth_a_nested_load_is_given(): void
    {
        $files = self::app(
            'Route::withoutMiddleware('.self::AUTHENTICATE.")->group(base_path('routes/web.php'));",
            '',
            "Route::middleware('auth')->group(function () {\n    require __DIR__.'/desk/tickets.php';\n});\n",
            self::desk(),
        );

        $this->assertSame([self::OPEN_DESK], $this->issuesOf($files));
    }

    public function test_a_nested_route_file_takes_the_prefix_of_the_load_reaching_it(): void
    {
        $files = self::app("Route::prefix('desk')->middleware('web')->group(base_path('routes/desk/tickets.php'));", '', '', self::desk());

        $this->assertSame([], $this->issuesOf($files, ['/desk/tickets']));
        $this->assertSame([self::OPEN_DESK], $this->issuesOf($files));
    }

    public function test_a_nested_route_file_takes_the_prefix_of_the_route_file_group_loading_it(): void
    {
        $files = self::app('', '', "Route::prefix('desk')->group(function () {\n    require __DIR__.'/desk/tickets.php';\n});\n", self::desk());

        $this->assertSame([], $this->issuesOf($files, ['/desk/tickets']));
    }

    public function test_a_nested_route_file_keeps_its_own_prefix_apart_from_a_top_level_file_of_the_same_name(): void
    {
        $files = [
            'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Support\\Facades\\Route;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(\n        health: '/up',\n        then: function () {\n            Route::prefix('desk')->middleware('web')->group(base_path('routes/desk/web.php'));\n        },\n    )\n    ->create();\n",
            'routes/web.php' => self::ROUTES."Route::post('/reports', fn () => 1);\n",
            'routes/desk/web.php' => self::ROUTES."Route::post('/reports', fn () => 1);\n",
        ];

        // /desk/reports is public; /reports, in routes/web.php, is not
        $this->assertSame(['POST closure route without authentication middleware @routes/web.php'], $this->issuesOf($files, ['/desk/reports']));
    }

    public function test_a_nested_route_file_withrouting_names_directly_is_registered_under_web(): void
    {
        $bootstrap = "<?php\n\nuse Illuminate\\Foundation\\Application;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(\n        web: [__DIR__.'/../routes/web.php', __DIR__.'/../routes/desk/tickets.php'],\n        health: '/up',\n    )\n    ->create();\n";
        $files = ['bootstrap/app.php' => $bootstrap, 'routes/web.php' => self::ROUTES."Route::get('/', fn () => 1);\n", ...self::desk()];

        $this->assertSame([self::OPEN_DESK], $this->issuesOf($files));
    }

    public function test_a_nested_route_file_withrouting_names_as_its_api_file_takes_the_api_prefix(): void
    {
        $bootstrap = "<?php\n\nuse Illuminate\\Foundation\\Application;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(\n        api: __DIR__.'/../routes/desk/tickets.php',\n        health: '/up',\n    )\n    ->create();\n";
        $files = ['bootstrap/app.php' => $bootstrap, 'routes/web.php' => self::ROUTES, ...self::desk()];

        $this->assertSame([self::OPEN_DESK], $this->issuesOf($files));
        $this->assertSame([], $this->issuesOf($files, ['/api/tickets']));
    }

    /**
     * Exclusions in a nested file whose loads give it auth: it is graded as a top-level file
     * the same loads register would be.
     *
     * @return array<string, array{string, bool}>
     */
    public static function exclusionUnderAuthProvider(): array
    {
        return [
            'a group excluding auth' => ["Route::withoutMiddleware('auth')->group(function () {\n    Route::post('/tickets', fn () => 1);\n});\n", true],
            'a group array excluding auth' => ["Route::group(['excluded_middleware' => 'auth'], function () {\n    Route::post('/tickets', fn () => 1);\n});\n", true],
            'a group excluding middleware it cannot read' => ["Route::withoutMiddleware(config('desk.excluded'))->group(function () {\n    Route::post('/tickets', fn () => 1);\n});\n", true],
            'a route excluding throttle' => ["Route::post('/tickets', fn () => 1)->withoutMiddleware('throttle');\n", false],
        ];
    }

    /**
     * @dataProvider exclusionUnderAuthProvider
     */
    #[DataProvider('exclusionUnderAuthProvider')]
    public function test_a_nested_route_file_excluding_middleware_is_graded_as_the_same_top_level_file(string $routes, bool $reported): void
    {
        $topLevel = $this->issuesOf(self::app("Route::middleware(['web', 'auth'])->group(base_path('routes/tickets.php'));", '', '', ['routes/tickets.php' => self::ROUTES.$routes]));
        $nested = $this->issuesOf(self::app("Route::middleware(['web', 'auth'])->group(base_path('routes/desk/tickets.php'));", '', '', self::desk($routes)));

        $this->assertSame($reported, $topLevel !== [], 'the top-level file');
        $this->assertSame(str_replace('@routes/tickets.php', '@routes/desk/tickets.php', $topLevel), $nested);
    }

    // =====================================================================
    // Controls
    // =====================================================================

    public function test_a_top_level_route_file_is_still_reported(): void
    {
        $files = self::app("Route::middleware('web')->group(base_path('routes/tickets.php'));", '', '', [
            'routes/tickets.php' => self::ROUTES."Route::post('/tickets', fn () => 1);\n",
        ]);

        $this->assertSame(['POST closure route without authentication middleware @routes/tickets.php'], $this->issuesOf($files));
    }

    /** @return array<string, array{string, string, string}> */
    public static function reachedAuthenticatedProvider(): array
    {
        return [
            'a then: group with auth' => ["Route::middleware(['web', 'auth'])->group(base_path('routes/desk/tickets.php'));", '', ''],
            'a provider boot() group with auth' => ['', "Route::middleware(['web', 'auth'])->group(base_path('routes/desk/tickets.php'));", ''],
            'a require in a web.php auth group' => ['', '', "Route::middleware('auth')->group(function () {\n    require __DIR__.'/desk/tickets.php';\n});\n"],
            'a group array with auth in web.php' => ['', '', "Route::group(['middleware' => 'auth'], function () {\n    require __DIR__.'/desk/tickets.php';\n});\n"],
        ];
    }

    /**
     * @dataProvider reachedAuthenticatedProvider
     */
    #[DataProvider('reachedAuthenticatedProvider')]
    public function test_a_nested_route_file_reached_under_auth_passes(string $then, string $boot, string $web): void
    {
        $this->assertSame([], $this->issuesOf(self::app($then, $boot, $web, self::desk())));
    }

    public function test_a_nested_route_file_nothing_loads_stays_unscanned(): void
    {
        $this->assertSame([], $this->issuesOf(self::app('', '', '', self::desk())));
    }

    /**
     * Loads that may never run, run inside groups the analysis does not see, or whose
     * middleware cannot be read: the nested file they load stays unscanned.
     *
     * @return array<string, array{array<string, string>}>
     */
    public static function unprovenLoadProvider(): array
    {
        $authWeb = "Route::middleware('auth')->group(function () {\n    require __DIR__.'/desk/tickets.php';\n});\n";
        $rsp = "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Foundation\\Support\\Providers\\RouteServiceProvider as ServiceProvider;\nuse Illuminate\\Support\\Facades\\Route;\n\nclass RouteServiceProvider extends ServiceProvider\n{\n    public function boot(): void\n    {\n        \$this->routes(function () {\n            Route::middleware('web')->group(base_path('routes/web.php'));\n        });\n    }\n\n    protected function mapLegacy(): void\n    {\n        Route::middleware('web')->group(base_path('routes/desk/tickets.php'));\n    }\n}\n";

        return [
            'a route service provider method nothing calls' => [['config/app.php' => "<?php\n\nreturn ['providers' => [App\\Providers\\RouteServiceProvider::class]];\n", 'app/Providers/RouteServiceProvider.php' => $rsp, 'routes/web.php' => self::ROUTES.$authWeb] + self::desk()],
            'a provider no provider list names' => [self::app('', '', $authWeb, self::desk() + ['app/Providers/DeskServiceProvider.php' => self::provider("        Route::middleware('web')->group(base_path('routes/desk/tickets.php'));", '', 'DeskServiceProvider')])],
            'a private provider method nothing calls' => [self::app('', '', $authWeb, self::desk() + ['app/Providers/AppServiceProvider.php' => self::provider('', "    private function legacy(): void\n    {\n        Route::middleware('web')->group(base_path('routes/desk/tickets.php'));\n    }\n")])],
            'a provider load after a return' => [self::app('', "return;\n        Route::middleware('web')->group(base_path('routes/desk/tickets.php'));", $authWeb, self::desk())],
            'a provider method called inside an auth group' => [self::app('', '', '', self::desk() + ['app/Providers/AppServiceProvider.php' => self::provider("        Route::middleware(['web', 'auth'])->group(function () {\n            \$this->desk();\n        });", "    private function desk(): void\n    {\n        require base_path('routes/desk/tickets.php');\n    }\n")])],
            'a provider macro called inside an auth group' => [self::app('', "Route::macro('desk', function () {\n            Route::middleware('web')->group(base_path('routes/desk/tickets.php'));\n        });", "Route::middleware('auth')->group(function () {\n    Route::desk();\n});\n", self::desk())],
            'a then: closure nothing calls' => [self::app("Route::middleware(['web', 'auth'])->group(base_path('routes/desk/tickets.php'));\n            \$legacy = function () {\n                require base_path('routes/desk/tickets.php');\n            };", '', '', self::desk())],
            'a then: load after a return' => [self::app("Route::middleware(['web', 'auth'])->group(base_path('routes/desk/tickets.php'));\n            return;\n            require base_path('routes/desk/tickets.php');", '', '', self::desk())],
            'a macro defined in an auth group, called outside it' => [self::app('', '', "Route::middleware('auth')->group(function () {\n    Route::macro('desk', function () {\n        require __DIR__.'/desk/tickets.php';\n    });\n});\nRoute::desk();\n", self::desk())],
            'a load in a dead branch' => [self::app('', '', "if (false) {\n    require __DIR__.'/desk/tickets.php';\n}\n", self::desk())],
            'the only load, a require_once' => [self::app('', '', "require_once __DIR__.'/desk/tickets.php';\n", self::desk())],
            'a require_once after one in an auth group' => [self::app('', '', "Route::middleware('auth')->group(function () {\n    require_once __DIR__.'/desk/tickets.php';\n});\nrequire_once __DIR__.'/desk/tickets.php';\n", self::desk())],
            'a group given middleware it cannot read' => [self::app("Route::middleware(config('desk.middleware'))->group(base_path('routes/desk/tickets.php'));", '', '', self::desk())],
            'a group given middleware in a constant list' => [self::app("Route::middleware(\\App\\Support\\Mw::LIST)->group(base_path('routes/desk/tickets.php'));", '', '', self::desk() + ['app/Support/Mw.php' => self::MIDDLEWARE_CONSTANTS])],
            'a group given a constant among its middleware' => [self::app("Route::middleware(['web', \\App\\Support\\Mw::AUTH])->group(base_path('routes/desk/tickets.php'));", '', '', self::desk() + ['app/Support/Mw.php' => self::MIDDLEWARE_CONSTANTS])],
            'a group array given middleware in a constant list' => [self::app("Route::group(['middleware' => \\App\\Support\\Mw::LIST], base_path('routes/desk/tickets.php'));", '', '', self::desk() + ['app/Support/Mw.php' => self::MIDDLEWARE_CONSTANTS])],
            'a group array unpacking attributes it cannot read' => [self::app("\$extra = config('desk.routes');\n            Route::group(['prefix' => 'desk', ...\$extra], base_path('routes/desk/tickets.php'));", '', '', self::desk())],
            'a then: group on a Route macro' => [self::app("Route::desk()->group(base_path('routes/desk/tickets.php'));", self::ROUTE_MACRO, '', self::desk())],
            'a web.php group on a Route macro' => [self::app('', self::ROUTE_MACRO, "Route::desk()->group(function () {\n    require __DIR__.'/desk/tickets.php';\n});\n", self::desk())],
            'a route service provider group on a Route macro' => [['config/app.php' => "<?php\n\nreturn ['providers' => [App\\Providers\\RouteServiceProvider::class]];\n", 'app/Providers/RouteServiceProvider.php' => "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Foundation\\Support\\Providers\\RouteServiceProvider as ServiceProvider;\nuse Illuminate\\Support\\Facades\\Route;\n\nclass RouteServiceProvider extends ServiceProvider\n{\n    public function boot(): void\n    {\n        ".self::ROUTE_MACRO."\n\n        \$this->routes(function () {\n            Route::middleware('web')->group(base_path('routes/web.php'));\n            Route::desk()->group(base_path('routes/desk/tickets.php'));\n        });\n    }\n}\n", 'routes/web.php' => self::ROUTES] + self::desk()],
            'a then: group on a RouteRegistrar macro' => [self::app("Route::middleware('web')->authed()->group(base_path('routes/desk/tickets.php'));", "\\Illuminate\\Routing\\RouteRegistrar::macro('authed', function () {\n            return \$this->middleware(['web', 'auth']);\n        });", '', self::desk())],
            'a withRouting web: file of a module with the same relative path' => [['bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(\n        web: [__DIR__.'/../routes/web.php', __DIR__.'/../modules/Billing/routes/desk/tickets.php'],\n        health: '/up',\n    )\n    ->create();\n", 'routes/web.php' => self::ROUTES, 'modules/Billing/routes/desk/tickets.php' => self::ROUTES."Route::middleware('auth')->post('/billing', fn () => 1);\n"] + self::desk()],
            'a group given a prefix it cannot read' => [self::app("Route::prefix(config('desk.prefix'))->middleware('web')->group(base_path('routes/desk/tickets.php'));", '', '', self::desk())],
            'a glob loop in a then: auth group' => [self::app("Route::middleware(['web', 'auth'])->group(function () {\n                foreach (glob(base_path('routes/desk/*.php')) as \$file) {\n                    require \$file;\n                }\n            });", '', '', self::desk())],
            'a deferred provider' => [self::app('', '', '', self::desk() + ['app/Providers/AppServiceProvider.php' => str_replace('extends ServiceProvider', 'extends ServiceProvider implements \\Illuminate\\Contracts\\Support\\DeferrableProvider', self::provider("        Route::middleware('web')->group(base_path('routes/desk/tickets.php'));"))])],
            'a nested file loaded only by an unregistered top-level file' => [self::app('', '', '', self::desk() + ['routes/legacy.php' => self::ROUTES."require __DIR__.'/desk/tickets.php';\n"])],
        ];
    }

    /**
     * @dataProvider unprovenLoadProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('unprovenLoadProvider')]
    public function test_a_nested_route_file_no_proven_readable_load_reaches_stays_unscanned(array $files): void
    {
        $this->assertSame([], $this->issuesOf($files));
    }

    /**
     * A nested file whose routes may register where something else calls them: a function
     * or class it declares, or a closure it hands another call.
     *
     * @return array<string, array{array<string, string>, string}>
     */
    public static function declaredRegistrarProvider(): array
    {
        return [
            'a function' => [['routes/desk/partials.php' => self::ROUTES."function deskRoutes(): void\n{\n    Route::post('/tickets', fn () => 1);\n}\n"], "require_once __DIR__.'/desk/partials.php';\nRoute::middleware('auth')->group(function () {\n    deskRoutes();\n});\n"],
            'a static method' => [['routes/desk/Partials.php' => self::ROUTES."class DeskRoutes\n{\n    public static function map(): void\n    {\n        Route::post('/tickets', fn () => 1);\n    }\n}\n"], "require_once __DIR__.'/desk/Partials.php';\nRoute::middleware('auth')->group(function () {\n    DeskRoutes::map();\n});\n"],
            'a closure held in a variable' => [['routes/desk/partials.php' => self::ROUTES."\$deskRoutes = function () {\n    Route::post('/tickets', fn () => 1);\n};\n"], "require __DIR__.'/desk/partials.php';\n"],
            'a macro' => [['routes/desk/partials.php' => self::ROUTES."Route::macro('desk', function () {\n    Route::post('/tickets', fn () => 1);\n});\n"], "require __DIR__.'/desk/partials.php';\nRoute::middleware('auth')->group(function () {\n    Route::desk();\n});\n"],
        ];
    }

    /**
     * @dataProvider declaredRegistrarProvider
     *
     * @param  array<string, string>  $partial
     */
    #[DataProvider('declaredRegistrarProvider')]
    public function test_a_nested_route_file_declaring_its_routes_for_a_caller_is_not_graded_where_declared(array $partial, string $web): void
    {
        $this->assertSame([], $this->issuesOf(self::app('', '', $web, $partial)));
    }

    public function test_an_exclusion_a_nested_file_names_keeps_the_auth_its_load_gives(): void
    {
        $files = self::app("Route::middleware(['web', 'auth'])->group(base_path('routes/desk/tickets.php'));", '', '', self::desk("Route::post('/tickets', fn () => 1)->withoutMiddleware('throttle');\nRoute::post('/notes', fn () => 1);\n"));

        $this->assertSame([], $this->issuesOf($files));
    }

    public function test_a_nested_route_opting_out_of_the_auth_its_load_gives_is_not_reported(): void
    {
        $files = self::app("Route::middleware(['web', 'auth'])->group(base_path('routes/desk/tickets.php'));", '', '', self::desk("Route::post('/tickets', fn () => 1)->withoutMiddleware('auth');\n"));

        $this->assertSame([], $this->issuesOf($files));
    }

    public function test_a_controller_method_routed_from_an_authenticated_nested_file_and_an_unscanned_one_gains_no_sensitive_method_finding(): void
    {
        $route = "use App\\Http\\Controllers\\TicketController;\n\nRoute::delete('/tickets/{ticket}', [TicketController::class, 'destroy']);\n";
        $files = self::app("Route::middleware(['web', 'auth'])->group(base_path('routes/desk/tickets.php'));", '', '', [
            'routes/desk/tickets.php' => self::ROUTES.$route,
            'routes/legacy/tickets.php' => self::ROUTES.$route,
            'app/Http/Controllers/TicketController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nclass TicketController\n{\n    public function destroy(\$ticket)\n    {\n        return 1;\n    }\n}\n",
        ]);

        $this->assertSame([], array_values(array_filter($this->issuesOf($files), fn (string $issue): bool => str_starts_with($issue, 'Sensitive method'))));
    }

    /**
     * A require_once in a loader registered more than once runs only under the registration
     * that loads it first, which the analysis cannot order.
     *
     * @return array<string, array{array<string, string>}>
     */
    public static function onceInALoaderRegisteredTwiceProvider(): array
    {
        $once = "require_once __DIR__.'/desk/tickets.php';\n";

        return [
            'a top-level loader' => [self::app("Route::middleware('web')->group(base_path('routes/admin.php'));", "Route::middleware(['web', 'auth'])->group(base_path('routes/admin.php'));", '', self::desk() + ['routes/admin.php' => self::ROUTES.$once])],
            'routes/web.php, also loaded under auth' => [self::app('', "Route::middleware(['web', 'auth'])->group(base_path('routes/web.php'));", $once, self::desk())],
            'a nested loader' => [self::app("Route::middleware('web')->group(base_path('routes/desk/index.php'));", "Route::middleware(['web', 'auth'])->group(base_path('routes/desk/index.php'));", '', self::desk() + ['routes/desk/index.php' => self::ROUTES."require_once __DIR__.'/tickets.php';\n"])],
        ];
    }

    /**
     * @dataProvider onceInALoaderRegisteredTwiceProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('onceInALoaderRegisteredTwiceProvider')]
    public function test_a_require_once_in_a_loader_registered_twice_does_not_grade_the_file_it_loads(array $files): void
    {
        $this->assertSame([], $this->issuesOf($files));
    }

    public function test_a_symlinked_nested_file_keeps_its_entries_apart_from_a_top_level_file_of_the_same_name(): void
    {
        $files = self::app("Route::prefix('pub')->middleware('web')->group(base_path('routes/pub.php'));\n            Route::middleware(['web', 'auth'])->group(base_path('routes/desk/pub.php'));", '', '', [
            'routes/pub.php' => self::ROUTES."Route::post('/x', fn () => 1);\n",
            'modules/pub.php' => self::ROUTES."Route::post('/x', fn () => 1);\n",
        ]);

        $this->assertSame(['POST closure route without authentication middleware @routes/pub.php'], $this->issuesOf($files, [], ['routes/desk/pub.php' => '../../modules/pub.php']));
    }

    public function test_a_top_level_route_file_linked_outside_routes_is_graded_once(): void
    {
        $files = self::app("Route::middleware('web')->group(base_path('routes/admin.php'));", '', '', [
            'modules/admin/routes.php' => self::ROUTES."Route::post('/admin', fn () => 1);\n",
        ]);

        $this->assertSame(['POST closure route without authentication middleware @routes/admin.php'], $this->issuesOf($files, [], ['routes/admin.php' => '../modules/admin/routes.php']));
    }

    public function test_a_top_level_route_file_linked_into_a_subdirectory_of_routes_is_graded_once_as_top_level(): void
    {
        $files = self::app('', '', '', ['routes/shared/web.php' => self::ROUTES."Route::post('/x', fn () => 1);\n"]);
        unset($files['routes/web.php']);

        $this->assertSame(['POST closure route without authentication middleware @routes/web.php'], $this->issuesOf($files, [], ['routes/web.php' => 'shared/web.php']));
    }

    public function test_a_provider_implementing_deferrable_provider_under_an_alias_is_not_read(): void
    {
        $provider = str_replace(
            ['use Illuminate\\Support\\ServiceProvider;', 'extends ServiceProvider'],
            ["use Illuminate\\Support\\ServiceProvider;\nuse Illuminate\\Contracts\\Support\\DeferrableProvider as Lazy;", 'extends ServiceProvider implements Lazy'],
            self::provider("        Route::middleware('web')->group(base_path('routes/desk/tickets.php'));"),
        );

        $this->assertSame([], $this->issuesOf(self::app('', '', '', self::desk() + ['app/Providers/AppServiceProvider.php' => $provider])));
    }

    /**
     * A require_once runs only where the file is first loaded, and a loader may be loaded
     * first in ways the analysis does not read, so a file reached only through one is not read.
     *
     * @return array<string, array{array<string, string>}>
     */
    public static function onceLoaderWithAnUnreadRegistrationProvider(): array
    {
        $admin = ['routes/admin.php' => self::ROUTES."require_once __DIR__.'/desk/tickets.php';\n"];
        $webThen = "Route::middleware('web')->group(base_path('routes/admin.php'));";
        $authLoad = "Route::middleware(['web', 'auth'])->group(base_path('routes/admin.php'));";

        return [
            'a provider another registers' => [self::app($webThen, '', '', self::desk() + $admin + ['app/Providers/DeskServiceProvider.php' => self::provider("        {$authLoad}", '', 'DeskServiceProvider')], '$this->app->register(DeskServiceProvider::class);')],
            'loadRoutesFrom() in an auth group' => [self::app($webThen, "Route::middleware(['web', 'auth'])->group(function () {\n            \$this->loadRoutesFrom(base_path('routes/admin.php'));\n        });", '', self::desk() + $admin)],
            'a listed provider outside App\\' => [self::app($webThen, '', '', self::desk() + $admin + [
                'bootstrap/providers.php' => "<?php\n\nreturn [\n    App\\Providers\\AppServiceProvider::class,\n    Modules\\Desk\\DeskServiceProvider::class,\n];\n",
                'composer.json' => '{"autoload":{"psr-4":{"App\\\\":"app/","Modules\\\\":"modules/"}}}',
                'modules/Desk/DeskServiceProvider.php' => str_replace('namespace App\\Providers;', 'namespace Modules\\Desk;', self::provider("        {$authLoad}", '', 'DeskServiceProvider')),
            ])],
            'an App class boot() calls' => [self::app($webThen, '\\App\\Routing\\Desk::map();', '', self::desk() + $admin + ['app/Routing/Desk.php' => "<?php\n\nnamespace App\\Routing;\n\nuse Illuminate\\Support\\Facades\\Route;\n\nclass Desk\n{\n    public static function map(): void\n    {\n        {$authLoad}\n    }\n}\n"])],
            'a nested loader' => [self::app("Route::middleware('web')->group(base_path('routes/desk/index.php'));", '', '', self::desk() + [
                'routes/desk/index.php' => self::ROUTES."require_once __DIR__.'/tickets.php';\n",
                'app/Providers/DeskServiceProvider.php' => self::provider("        Route::middleware(['web', 'auth'])->group(base_path('routes/desk/index.php'));", '', 'DeskServiceProvider'),
            ], '$this->app->register(DeskServiceProvider::class);')],
        ];
    }

    /**
     * @dataProvider onceLoaderWithAnUnreadRegistrationProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('onceLoaderWithAnUnreadRegistrationProvider')]
    public function test_a_nested_route_file_reached_only_through_a_require_once_stays_unscanned(array $files): void
    {
        $this->assertSame([], $this->issuesOf($files));
    }

    /**
     * A load after a statement that may leave the body, such as a conditional return or an
     * abort, may never run.
     *
     * @return array<string, array{array<string, string>}>
     */
    public static function loadAfterAnExitProvider(): array
    {
        $guard = "if (! app()->isLocal()) {\n            return;\n        }\n        ";
        $load = "Route::middleware('web')->group(base_path('routes/desk/tickets.php'));";

        return [
            'in a provider boot() after a conditional return' => [self::app('', $guard.$load, '', self::desk())],
            'in a then: callback after a conditional return' => [self::app($guard.$load, '', '', self::desk())],
            'in routes/web.php after a conditional return' => [self::app('', '', "if (! app()->isLocal()) {\n    return;\n}\nrequire __DIR__.'/desk/tickets.php';\n", self::desk())],
            'in a then: callback after abort_unless()' => [self::app("abort_unless(app()->isLocal(), 404);\n            {$load}", '', '', self::desk())],
            'in a then: callback after a conditional throw' => [self::app("app()->isLocal() || throw new \\RuntimeException('local only');\n            {$load}", '', '', self::desk())],
        ];
    }

    /**
     * @dataProvider loadAfterAnExitProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('loadAfterAnExitProvider')]
    public function test_a_load_after_a_statement_that_may_leave_the_body_is_not_read(array $files): void
    {
        $this->assertSame([], $this->issuesOf($files));
    }

    /**
     * ServiceProvider::isDeferred() is true for any DeferrableProvider, however it gets there.
     *
     * @return array<string, array{array<string, string>}>
     */
    public static function deferredByInheritanceProvider(): array
    {
        $load = "        Route::middleware('web')->group(base_path('routes/desk/tickets.php'));";

        return [
            'through an App parent class' => [self::app('', '', '', self::desk() + [
                'app/Providers/AppServiceProvider.php' => self::provider($load, '', 'AppServiceProvider', '', 'LazyProvider'),
                'app/Providers/LazyProvider.php' => "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Contracts\\Support\\DeferrableProvider;\nuse Illuminate\\Support\\ServiceProvider;\n\nabstract class LazyProvider extends ServiceProvider implements DeferrableProvider\n{\n}\n",
            ])],
            'through an interface extending DeferrableProvider' => [self::app('', '', '', self::desk() + [
                'app/Providers/AppServiceProvider.php' => str_replace('extends ServiceProvider', 'extends ServiceProvider implements \\App\\Contracts\\Lazy', self::provider($load)),
                'app/Contracts/Lazy.php' => "<?php\n\nnamespace App\\Contracts;\n\ninterface Lazy extends \\Illuminate\\Contracts\\Support\\DeferrableProvider\n{\n}\n",
            ])],
            'through an isDeferred() override' => [self::app('', '', '', self::desk() + [
                'app/Providers/AppServiceProvider.php' => self::provider($load, "\n    public function isDeferred()\n    {\n        return true;\n    }\n"),
            ])],
        ];
    }

    /**
     * @dataProvider deferredByInheritanceProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('deferredByInheritanceProvider')]
    public function test_a_provider_deferred_by_inheritance_is_not_read(array $files): void
    {
        $this->assertSame([], $this->issuesOf($files));
    }

    /** @return array<string, string> */
    private static function routeServiceProvider(string $boot, string $members = ''): array
    {
        return [
            'config/app.php' => "<?php\n\nreturn ['providers' => [App\\Providers\\RouteServiceProvider::class]];\n",
            'app/Providers/RouteServiceProvider.php' => "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Foundation\\Support\\Providers\\RouteServiceProvider as ServiceProvider;\nuse Illuminate\\Support\\Facades\\Route;\n\nclass RouteServiceProvider extends ServiceProvider\n{\n    public function boot(): void\n    {\n        {$boot}\n    }\n{$members}\n}\n",
            'routes/web.php' => self::ROUTES."Route::get('/', fn () => 1);\n",
        ] + self::desk();
    }

    /**
     * Loads that may not run, or run under a provider or builder the analysis cannot show is
     * used: the nested file stays unscanned.
     *
     * @return array<string, array{array<string, string>}>
     */
    public static function unprovenRunProvider(): array
    {
        $load = "Route::middleware('web')->group(base_path('routes/desk/tickets.php'));";
        $routes = "\$this->routes(function () {\n            {$load}\n        });";
        $bootstrapBody = fn (string $body): array => ['bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\n\n{$body}", 'routes/web.php' => self::ROUTES."Route::get('/', fn () => 1);\n"] + self::desk();
        $traitProvider = str_replace("{\n    public function boot", "{\n    use Concerns\\Lazy;\n\n    public function boot", self::provider("        {$load}"));
        $disabled = self::app('', $load, '', self::desk());
        $disabled['bootstrap/app.php'] = str_replace('->create();', "->withProviders([], withBootstrapProviders: false)\n    ->create();", $disabled['bootstrap/app.php']);

        return [
            'after throw_if()' => [self::app("throw_if(! app()->isLocal(), \\RuntimeException::class);\n            {$load}", '', '', self::desk())],
            'after throw_unless()' => [self::app("throw_unless(app()->isLocal(), \\RuntimeException::class);\n            {$load}", '', '', self::desk())],
            'after app()->abort()' => [self::app("app()->isLocal() || app()->abort(404);\n            {$load}", '', '', self::desk())],
            'after App::abort()' => [self::app("\\Illuminate\\Support\\Facades\\App::isLocal() || \\Illuminate\\Support\\Facades\\App::abort(404);\n            {$load}", '', '', self::desk())],
            'after $this->app->abort() in boot()' => [self::app('', "\$this->app->isLocal() || \$this->app->abort(404);\n        {$load}", '', self::desk())],
            'skipped by a goto' => [self::app('', "if (! \$this->app->isLocal()) {\n            goto done;\n        }\n        {$load}\n        done:\n        \$done = 1;", '', self::desk())],
            'after abort_unless() in a group callback' => [self::app("Route::middleware('web')->group(function () {\n                abort_unless(app()->isLocal(), 404);\n            });\n            {$load}", '', '', self::desk())],
            'after a throw in a web.php group callback' => [self::app('', '', "Route::prefix('x')->group(function () {\n    app()->isLocal() || throw new \\RuntimeException('local only');\n});\nrequire __DIR__.'/desk/tickets.php';\n", self::desk())],
            'after an exit in a web.php group callback' => [self::app('', '', "Route::middleware('web')->group(function () {\n    if (! app()->isLocal()) {\n        exit;\n    }\n});\nrequire __DIR__.'/desk/tickets.php';\n", self::desk())],
            'after an immediately invoked closure throwing' => [self::app("(function () {\n                if (! app()->isLocal()) {\n                    throw new \\RuntimeException('local only');\n                }\n            })();\n            {$load}", '', '', self::desk())],
            'a provider using a trait' => [self::app('', '', '', self::desk() + [
                'app/Providers/AppServiceProvider.php' => $traitProvider,
                'app/Providers/Concerns/Lazy.php' => "<?php\n\nnamespace App\\Providers\\Concerns;\n\ntrait Lazy\n{\n    public function isDeferred()\n    {\n        return true;\n    }\n}\n",
            ])],
            'a route service provider calling routes() twice' => [self::routeServiceProvider("{$routes}\n        \$this->routes(function () {\n            Route::middleware('web')->group(base_path('routes/web.php'));\n        });")],
            'a route service provider overriding register()' => [self::routeServiceProvider($routes, "\n    public function register(): void\n    {\n    }\n")],
            'a route service provider overriding loadRoutes()' => [self::routeServiceProvider($routes, "\n    protected function loadRoutes()\n    {\n        Route::middleware(['web', 'auth'])->group(base_path('routes/web.php'));\n    }\n")],
            'withRouting() on a builder in an if' => [$bootstrapBody("\$builder = Application::configure(basePath: dirname(__DIR__));\nif (env('DESK_ENABLED')) {\n    \$builder->withRouting(web: [__DIR__.'/../routes/web.php', __DIR__.'/../routes/desk/tickets.php']);\n}\n\nreturn \$builder->create();\n")],
            'withRouting() on a builder in either branch' => [$bootstrapBody("\$builder = Application::configure(basePath: dirname(__DIR__));\nif (env('DESK_ENABLED')) {\n    \$builder->withRouting(web: __DIR__.'/../routes/desk/tickets.php');\n} else {\n    \$builder->withRouting(web: __DIR__.'/../routes/web.php');\n}\n\nreturn \$builder->create();\n")],
            'withRouting() in a function nothing calls' => [$bootstrapBody("function legacyRouting(\$builder) {\n    return \$builder->withRouting(web: [__DIR__.'/../routes/web.php', __DIR__.'/../routes/desk/tickets.php']);\n}\n\nreturn Application::configure(basePath: dirname(__DIR__))->create();\n")],
            'bootstrap providers turned off' => [$disabled],
        ];
    }

    /**
     * @dataProvider unprovenRunProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('unprovenRunProvider')]
    public function test_a_load_that_may_not_run_does_not_grade_a_nested_file(array $files): void
    {
        $this->assertSame([], $this->issuesOf($files));
    }

    /**
     * Loads whose context the nested reader cannot fully see, or that may not run.
     *
     * @return array<string, array{array<string, string>}>
     */
    public static function unseenContextProvider(): array
    {
        $load = "Route::middleware('web')->group(base_path('routes/desk/tickets.php'));";
        $bootstrap = fn (string $chain): array => ['bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Support\\Facades\\Route;\n\n{$chain}", 'routes/web.php' => self::ROUTES] + self::desk();

        return [
            'middleware in a variable the requiring file assigns' => [self::app('', '', "Route::middleware('web')->group(function () {\n    \$staff = ['auth', 'can:staff'];\n    require __DIR__.'/desk/tickets.php';\n});\n", self::desk("Route::middleware(\$staff)->prefix('desk')->group(function () {\n    Route::post('/tickets', fn () => 1);\n});\n"))],
            'group attributes in a variable the requiring file assigns' => [self::app('', '', "\$attributes = ['middleware' => ['auth'], 'prefix' => 'desk'];\nrequire __DIR__.'/desk/tickets.php';\n", self::desk("Route::group(\$attributes, function () {\n    Route::post('/tickets', fn () => 1);\n});\n"))],
            'a withRouting() a later one replaces' => [$bootstrap("return Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(web: [__DIR__.'/../routes/web.php', __DIR__.'/../routes/desk/tickets.php'])\n    ->withRouting(web: __DIR__.'/../routes/web.php')\n    ->create();\n")],
            'after call_user_func() of a closure that throws' => [self::app("call_user_func(function () {\n                if (! app()->isLocal()) {\n                    throw new \\RuntimeException('local only');\n                }\n            });\n            {$load}", '', '', self::desk())],
            'after value() of an arrow function that aborts' => [self::app("value(fn () => app()->isLocal() ?: abort(404));\n            {$load}", '', '', self::desk())],
            'web: beside using: and a then: that may be null' => [$bootstrap("\$then = env('DESK_ROUTES') ? function () {} : null;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(\n        using: function () {\n            Route::middleware(['web', 'auth'])->group(base_path('routes/web.php'));\n        },\n        web: __DIR__.'/../routes/desk/tickets.php',\n        then: \$then,\n    )\n    ->create();\n")],
        ];
    }

    /**
     * @dataProvider unseenContextProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('unseenContextProvider')]
    public function test_a_load_whose_context_is_not_seen_does_not_grade_a_nested_file(array $files): void
    {
        $this->assertSame([], $this->issuesOf($files));
    }

    /**
     * A required file reading the requiring file's variable, though it also binds that name
     * somewhere: the variable holds the requiring file's value where it is read.
     *
     * @return array<string, array{string}>
     */
    public static function rebindsTheRequiringVariableProvider(): array
    {
        return [
            'imported into a group callback by use' => ["Route::middleware(\$staff)->group(function () use (\$staff) {\n    Route::post('/tickets', fn () => 1);\n});\n"],
            'given a default by ??=' => ["\$staff ??= ['web'];\nRoute::middleware(\$staff)->group(function () {\n    Route::post('/tickets', fn () => 1);\n});\n"],
            'extended from its own value' => ["\$staff = array_merge(\$staff, ['verified']);\nRoute::middleware(\$staff)->group(function () {\n    Route::post('/tickets', fn () => 1);\n});\n"],
            'assigned after it is read' => ["Route::middleware(\$staff)->group(function () {\n    Route::post('/tickets', fn () => 1);\n});\n\$staff = null;\n"],
            'named by a handler parameter' => ["Route::middleware(\$staff)->post('/tickets', fn (\$staff) => 1);\n"],
        ];
    }

    /**
     * @dataProvider rebindsTheRequiringVariableProvider
     */
    #[DataProvider('rebindsTheRequiringVariableProvider')]
    public function test_a_required_nested_file_reading_the_requiring_files_variable_is_not_graded(string $routes): void
    {
        $files = self::app('', '', "\$staff = ['auth', 'can:staff'];\nrequire __DIR__.'/desk/tickets.php';\n", self::desk($routes));

        $this->assertSame([], $this->issuesOf($files));
    }

    /**
     * A required nested file whose middleware is not written out as literals: it may take
     * the requiring scope's auth in a form the variable check does not see.
     *
     * @return array<string, array{array<string, string>}>
     */
    public static function middlewareNotWrittenOutProvider(): array
    {
        $group = "function () {\n    Route::post('/tickets', fn () => 1);\n}";
        $web = "\$staff = ['auth'];\n\$middleware = ['auth'];\nrequire __DIR__.'/desk/tickets.php';\n";
        $required = fn (string $routes, array $extra = []): array => self::app('', '', $web, self::desk($routes) + $extra);
        $providerRequiring = function (string $routes, string $members): array {
            $files = self::app('', '', '', self::desk($routes));
            $files['app/Providers/AppServiceProvider.php'] = self::provider("        require base_path('routes/desk/tickets.php');", $members);

            return $files;
        };

        return [
            'group attributes from compact()' => [$required("Route::group(compact('middleware'), {$group});\n")],
            'group attributes merged with compact()' => [$required("Route::group(array_merge(['prefix' => 'desk'], compact('middleware')), {$group});\n")],
            'group attributes in a variable holding compact()' => [$required("\$attributes = compact('middleware');\nRoute::group(\$attributes, {$group});\n")],
            'middleware from get_defined_vars()' => [$required("Route::middleware(get_defined_vars()['staff'])->group({$group});\n")],
            'middleware from eval()' => [$required("Route::middleware(eval('return \$staff;'))->group({$group});\n")],
            'middleware from a class constant' => [$required("Route::middleware(self::MW)->group({$group});\n")],
            'middleware from \$GLOBALS in a group callback' => [$required("Route::middleware('web')->group(function () {\n    Route::middleware(\$GLOBALS['staff'])->post('/tickets', fn () => 1);\n});\n")],
            'middleware from a global in a group callback' => [$required("Route::middleware('web')->group(function () {\n    global \$staff;\n    Route::middleware(\$staff)->post('/tickets', fn () => 1);\n});\n")],
            'middleware in a variable a required file returns' => [$required("\$mw = require __DIR__.'/mw.php';\nRoute::middleware(\$mw)->group({$group});\n", ['routes/desk/mw.php' => "<?php\n\nreturn \$staff;\n"])],
            'middleware in a variable a file outside routes/ returns' => [$required("\$mw = require base_path('config/mw.php');\nRoute::middleware(\$mw)->group({$group});\n", ['config/mw.php' => "<?php\n\nreturn \$staff;\n"])],
            'a goto over the binding' => [$required("goto a;\n\$staff = ['web'];\na:\nRoute::middleware(\$staff)->group({$group});\n")],
            'middleware from the requiring provider\'s property' => [$providerRequiring("Route::middleware(\$this->mw)->group({$group});\n", "\n    protected array \$mw = ['web', 'auth'];\n")],
            'middleware from the requiring provider\'s constant' => [$providerRequiring("Route::middleware(static::MW)->group({$group});\n", "\n    public const MW = ['web', 'auth'];\n")],
        ];
    }

    /**
     * @dataProvider middlewareNotWrittenOutProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('middlewareNotWrittenOutProvider')]
    public function test_a_required_nested_file_whose_middleware_is_not_written_out_is_not_graded(array $files): void
    {
        $this->assertSame([], $this->issuesOf($files));
    }

    /**
     * Required nested files whose middleware is written out: they are graded.
     *
     * @return array<string, array{string}>
     */
    public static function middlewareWrittenOutProvider(): array
    {
        return [
            'a guest group beside an open route, as an auth.php partial' => ["Route::middleware('guest')->group(function () {\n    Route::get('register', fn () => 1);\n});\nRoute::post('/tickets', fn () => 1);\n"],
            'middleware in its own variable' => ["\$mw = ['web'];\nRoute::middleware(\$mw)->group(function () {\n    Route::post('/tickets', fn () => 1);\n});\n"],
            'a group array of literals' => ["Route::group(['middleware' => ['web', \\App\\Http\\Middleware\\Track::class], 'prefix' => 'desk'], function () {\n    Route::post('/tickets', fn () => 1);\n});\n"],
        ];
    }

    /**
     * @dataProvider middlewareWrittenOutProvider
     */
    #[DataProvider('middlewareWrittenOutProvider')]
    public function test_a_required_nested_file_whose_middleware_is_written_out_is_graded(string $routes): void
    {
        // A static Route::group() without auth adds its own group finding
        $this->assertContains(self::OPEN_DESK, $this->issuesOf(self::app('', '', "require __DIR__.'/desk/tickets.php';\n", self::desk($routes))));
    }

    /**
     * A nested file a provider's boot() requires inside a group, sharing the provider's scope.
     *
     * @param  array<string, string>  $extra
     * @return array<string, string>
     */
    private static function requiredByAProvider(string $routes, string $members, array $extra = []): array
    {
        $files = self::app('', '', '', self::desk($routes) + $extra);
        $files['app/Providers/AppServiceProvider.php'] = self::provider("        Route::middleware('web')->group(function () {\n            require base_path('routes/desk/tickets.php');\n        });", $members);

        return $files;
    }

    /**
     * A required nested file taking middleware from the requiring provider through a form
     * the written-out check must read: middlewareFor(), a route action, a can attribute, a
     * dynamic method name, or RouteRegistrar::attribute().
     *
     * @return array<string, array{array<string, string>}>
     */
    public static function providerScopeMiddlewareProvider(): array
    {
        $group = "function () {\n    Route::post('/tickets', fn () => 1);\n}";
        $controller = ['app/Http/Controllers/TicketController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nclass TicketController\n{\n    public function store()\n    {\n        return 1;\n    }\n}\n"];
        $mw = "\n    protected array \$mw = ['auth'];\n";
        $controllerProperty = "    protected string \$controller = \\App\\Http\\Controllers\\TicketController::class;\n";

        return [
            'middlewareFor() given a property' => [self::requiredByAProvider("Route::resource('tickets', \\App\\Http\\Controllers\\TicketController::class)->only(['store'])->middlewareFor('store', \$this->writeMiddleware);\n", "\n    protected array \$writeMiddleware = ['auth'];\n", $controller)],
            'a route action a method returns' => [self::requiredByAProvider("Route::post('/tickets', \$this->ticketAction());\n", "\n    protected function ticketAction(): array\n    {\n        return ['middleware' => 'auth', 'uses' => fn () => 1];\n    }\n")],
            'a can attribute given a property' => [self::requiredByAProvider("Route::group(['can' => \$this->abilities], {$group});\n", "\n    protected array \$abilities = [['manage-desk']];\n")],
            'a dynamic method name' => [self::requiredByAProvider("Route::prefix('desk')->{'middleware'}(\$this->mw)->group({$group});\n", $mw)],
            'RouteRegistrar::attribute()' => [self::requiredByAProvider("Route::prefix('desk')->attribute('middleware', \$this->mw)->group({$group});\n", $mw)],
            'middlewareFor() with its arguments named out of order' => [self::requiredByAProvider("Route::resource('tickets', \\App\\Http\\Controllers\\TicketController::class)->only(['store'])->middlewareFor(middleware: \$this->mw, methods: 'store');\n", $mw, $controller)],
            'a middleware_for option given a property per method' => [self::requiredByAProvider("Route::resource('tickets', \\App\\Http\\Controllers\\TicketController::class, ['middleware_for' => ['store' => \$this->mw]])->only(['store']);\n", $mw, $controller)],
            'a middleware_for option given a property' => [self::requiredByAProvider("Route::resource('tickets', \\App\\Http\\Controllers\\TicketController::class, ['middleware_for' => \$this->mw])->only(['store']);\n", $mw, $controller)],
            'a controller group given a property' => [self::requiredByAProvider("Route::controller(\$this->controller)->group(function () {\n    Route::post('/tickets', 'store');\n});\n", $mw.$controllerProperty, $controller)],
            'an action tuple of a property class' => [self::requiredByAProvider("Route::post('/tickets', [\$this->controller, 'store']);\n", $mw.$controllerProperty, $controller)],
            'a uses action built from a property' => [self::requiredByAProvider("Route::post('/tickets', ['uses' => \$this->controller.'@store']);\n", $mw.$controllerProperty, $controller)],
            'a route action a method returns, on the router a group callback is given' => [self::requiredByAProvider("Route::prefix('desk')->group(function (\$router) {\n    \$router->post('/tickets', \$this->ticketAction());\n});\n", "\n    protected function ticketAction(): array\n    {\n        return ['middleware' => 'auth', 'uses' => fn () => 1];\n    }\n")],
            'an action tuple of a class constant' => [self::requiredByAProvider("Route::post('/tickets', [self::TICKETS, 'store']);\n", $mw."    const TICKETS = \\App\\Http\\Controllers\\TicketController::class;\n", $controller)],
        ];
    }

    /**
     * @dataProvider providerScopeMiddlewareProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('providerScopeMiddlewareProvider')]
    public function test_a_required_nested_file_taking_middleware_from_the_requiring_scope_is_not_graded(array $files): void
    {
        // A controller method no graded route reaches keeps master's finding on the controller
        $nested = array_filter($this->issuesOf($files), fn (string $issue): bool => str_contains($issue, '@routes/desk/'));

        $this->assertSame([], array_values($nested));
    }

    /**
     * Registrations made on a router or registrar the file reaches any way, not only on the
     * Route facade or its own variables, that take middleware from the requiring provider.
     *
     * @return array<string, array{array<string, string>}>
     */
    public static function anyRootRegistrationProvider(): array
    {
        $mw = "\n    protected array \$mw = ['auth'];\n    protected array \$abilities = [['manage-desk']];\n    protected string \$controller = \\App\\Http\\Controllers\\TicketController::class;\n    protected function ticketAction(): array\n    {\n        return ['middleware' => 'auth', 'uses' => fn () => 1];\n    }\n";
        $controller = ['app/Http/Controllers/TicketController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nclass TicketController\n{\n    public function store()\n    {\n        return 1;\n    }\n}\n"];
        $inner = "function () {\n        Route::post('/tickets', fn () => 1);\n    }";
        $wrap = fn (string $body): string => "Route::prefix('desk')->group(function () {\n{$body}});\n";

        return [
            'a group array on the router a group callback assigns' => [self::requiredByAProvider($wrap("    \$router = app('router');\n    \$router->group(['middleware' => \$this->mw], {$inner});\n"), $mw)],
            'a route action on a registrar a group callback assigns' => [self::requiredByAProvider($wrap("    \$r = Route::prefix('x');\n    \$r->post('/tickets', \$this->ticketAction());\n"), $mw)],
            'an action array on a registrar a group callback assigns' => [self::requiredByAProvider($wrap("    \$r = Route::prefix('x');\n    \$r->post('/tickets', ['middleware' => \$this->mw, 'uses' => fn () => 1]);\n"), $mw)],
            'attribute() on a registrar a group callback assigns' => [self::requiredByAProvider($wrap("    \$r = Route::prefix('x');\n    \$r->attribute('middleware', \$this->mw)->group({$inner});\n"), $mw)],
            'a dynamic method on a registrar a group callback assigns' => [self::requiredByAProvider($wrap("    \$r = Route::prefix('x');\n    \$r->{'middleware'}(\$this->mw)->group({$inner});\n"), $mw)],
            'a can attribute on the router a group callback assigns' => [self::requiredByAProvider($wrap("    \$router = app('router');\n    \$router->group(['can' => \$this->abilities], {$inner});\n"), $mw)],
            'controller() on a registrar a group callback assigns' => [self::requiredByAProvider($wrap("    \$r = Route::prefix('x');\n    \$r->controller(\$this->controller)->group(function () {\n        Route::post('/tickets', 'store');\n    });\n"), $mw, $controller)],
            'a middleware_for option on a registrar a group callback assigns' => [self::requiredByAProvider($wrap("    \$r = Route::prefix('x');\n    \$r->resource('tickets', \\App\\Http\\Controllers\\TicketController::class, ['middleware_for' => \$this->mw])->only(['store']);\n"), $mw, $controller)],
            'a group array on a reassigned group callback router' => [self::requiredByAProvider("Route::prefix('desk')->group(function (\$router) {\n    \$router = \$this->app['router'];\n    \$router->group(['middleware' => \$this->mw], {$inner});\n});\n", $mw)],
            'a group array on app(router)' => [self::requiredByAProvider("app('router')->group(['middleware' => \$this->mw], {$inner});\n", $mw)],
            'a group array on app(router) in a group callback' => [self::requiredByAProvider($wrap("    app('router')->group(['middleware' => \$this->mw], {$inner});\n"), $mw)],
            'a group array on a new RouteRegistrar' => [self::requiredByAProvider("(new \\Illuminate\\Routing\\RouteRegistrar(app('router')))->group(['middleware' => \$this->mw], {$inner});\n", $mw)],
            'a group array on the provider app router' => [self::requiredByAProvider("\$this->app['router']->group(['middleware' => \$this->mw], {$inner});\n", $mw)],
            'an action array on a group callback registrar given middleware' => [self::requiredByAProvider("Route::prefix('desk')->group(function () {\n    \$r = Route::middleware('web');\n    \$r->post('/tickets', ['middleware' => \$this->mw, 'uses' => fn () => 1]);\n});\n", $mw)],
            'a group array with a static closure on the router a group callback assigns' => [self::requiredByAProvider("Route::prefix('desk')->group(function () {\n    \$router = app('router');\n    \$router->group(['middleware' => \$this->mw], static function () {\n        Route::post('/tickets', fn () => 1);\n    });\n});\n", $mw)],
        ];
    }

    /**
     * @dataProvider anyRootRegistrationProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('anyRootRegistrationProvider')]
    public function test_a_required_nested_file_registering_on_any_router_with_the_requiring_scope_middleware_is_not_graded(array $files): void
    {
        $nested = array_filter($this->issuesOf($files), fn (string $issue): bool => str_contains($issue, '@routes/desk/'));

        $this->assertSame([], array_values($nested));
    }

    /**
     * Registrations inside a closure that is not a route handler, or inside a handler that
     * names the router: they are read, and take middleware from the requiring provider.
     *
     * @return array<string, array{string}>
     */
    public static function registrationInAClosureProvider(): array
    {
        return [
            'registrar var in handler, method action' => ["Route::get('/x', function () {\n    \$r = Route::prefix('x');\n    \$r->post('/tickets', \$this->ticketAction());\n});\n"],
            'registrar var in Cache get default, method action' => ["\\Illuminate\\Support\\Facades\\Cache::get('k', function () {\n    \$r = Route::prefix('x');\n    \$r->post('/tickets', \$this->ticketAction());\n});\n"],
            'registrar var in Cache get default, action array' => ["\\Illuminate\\Support\\Facades\\Cache::get('k', function () {\n    \$r = Route::middleware('web');\n    \$r->post('/tickets', ['middleware' => \$this->mw, 'uses' => fn () => 1]);\n});\n"],
            'uses closure registrar' => ["Route::get('/x', ['uses' => function () {\n    \$r = Route::middleware('web');\n    \$r->group(['middleware' => \$this->mw], function () use (\$r) {\n        \$r->post('/tickets', fn () => 1);\n    });\n}]);\n"],
            'app router group in GET handler' => ["Route::get('/x', function () {\n    app('router')->group(['middleware' => \$this->mw], function () {\n        app('router')->post('/tickets', fn () => 1);\n    });\n});\n"],
            'app router action array in GET handler' => ["Route::get('/x', function () {\n    app('router')->post('/tickets', ['middleware' => \$this->mw, 'uses' => fn () => 1]);\n});\n"],
            'uses closure' => ["Route::get('/x', ['uses' => function () {\n    app('router')->post('/tickets', ['middleware' => \$this->mw, 'uses' => fn () => 1]);\n}]);\n"],
            'arrow fn action returning router group' => ["Route::get('/x', fn () => app('router')->group(['middleware' => \$this->mw], fn () => app('router')->post('/tickets', fn () => 1)));\n"],
            'Cache get default closure (runs now)' => ["\\Illuminate\\Support\\Facades\\Cache::get('k', function () {\n    app('router')->group(['middleware' => \$this->mw], function () {\n        app('router')->post('/tickets', fn () => 1);\n    });\n});\n"],
            'this app router in handler' => ["Route::get('/x', function () {\n    \$this->app['router']->group(['middleware' => \$this->mw], function () {\n        \$this->app['router']->post('/tickets', fn () => 1);\n    });\n});\n"],
            'new registrar in handler' => ["Route::any(action: function () {\n    (new \\Illuminate\\Routing\\RouteRegistrar(app('router')))->group(['middleware' => \$this->mw], function () {\n        app('router')->post('/tickets', fn () => 1);\n    });\n}, uri: '/x');\n"],
            'config get default (runs now), this app router' => ["config()->get('k', function () {\n    \$this->app['router']->post('/tickets', ['middleware' => \$this->mw, 'uses' => fn () => 1]);\n});\n"],
            'collect get default' => ["collect()->get('k', fn () => \$this->app['router']->post('/tickets', ['middleware' => \$this->mw, 'uses' => fn () => 1]));\n"],
        ];
    }

    /**
     * @dataProvider registrationInAClosureProvider
     */
    #[DataProvider('registrationInAClosureProvider')]
    public function test_a_registration_inside_a_closure_keeps_the_written_out_check(string $routes): void
    {
        $members = "\n    protected array \$mw = ['auth'];\n    protected function ticketAction(): array\n    {\n        return ['middleware' => 'auth', 'uses' => fn () => 1];\n    }\n";
        $files = self::requiredByAProvider("Route::post('/sentinel', fn () => 1);\n".$routes, $members);
        $nested = array_filter($this->issuesOf($files), fn (string $issue): bool => str_contains($issue, '@routes/desk/'));

        $this->assertSame([], array_values($nested));
    }

    /**
     * Route handlers in the other positions Laravel takes them, and legacy action arrays: the
     * file is graded.
     *
     * @return array<string, array{string, string}>
     */
    public static function otherHandlerPositionProvider(): array
    {
        $sentinel = "Route::put('/sentinel', fn () => 1);\n";
        $put = 'PUT closure route without authentication middleware @routes/desk/tickets.php';

        return [
            'a fallback reading the request with a default' => [$sentinel."Route::fallback(fn (\\Illuminate\\Http\\Request \$r) => \$r->get('page', 1));\n", $put],
            'a fallback rendering can props' => [$sentinel."Route::fallback(fn () => \\Inertia\\Inertia::render('NotFound', ['can' => ['x' => auth()->check()]]));\n", $put],
            'a fallback keyed by a variable' => [$sentinel."Route::fallback(function (\\Illuminate\\Http\\Request \$r) {\n    \$k = 'a';\n\n    return response()->json([\$k => 1], 404);\n});\n", $put],
            'an addRoute() handler reading the request with a default' => [$sentinel."Route::addRoute('POST', '/tickets', function (\\Illuminate\\Http\\Request \$r) {\n    return \$r->get('page', 1);\n});\n", $put],
            'an action array with a name and an unkeyed closure' => ["Route::post('/tickets', ['as' => 'tickets.store', function () {\n    return 1;\n}]);\n", 'POST route without authentication middleware @routes/desk/tickets.php'],
            'an action array with middleware and an unkeyed closure' => ["Route::post('/tickets', ['middleware' => 'web', function () {\n    return 1;\n}]);\n", 'POST route without authentication middleware @routes/desk/tickets.php'],
        ];
    }

    /**
     * @dataProvider otherHandlerPositionProvider
     */
    #[DataProvider('otherHandlerPositionProvider')]
    public function test_a_required_nested_file_with_handlers_in_other_positions_is_graded(string $routes, string $finding): void
    {
        $this->assertContains($finding, $this->issuesOf(self::app('', '', "require __DIR__.'/desk/tickets.php';\n", self::desk($routes))));
    }

    /**
     * Registrations a nested file a provider requires makes, with the provider's middleware,
     * where the reading of route handlers must not exempt them: the router reached through
     * its contract or class name, a variable that holds a router only at one point, a facade
     * call that is not a registration, and middleware a call changes in place.
     *
     * @return array<string, array{string}>
     */
    public static function unexemptRegistrationProvider(): array
    {
        $contract = "app(\\Illuminate\\Contracts\\Routing\\Registrar::class)->group(['middleware' => \$this->mw], function (\$r) {\n        \$r->post('/tickets', fn () => 1);\n    });\n    return 1;\n";
        $unseen = "app(implode('', ['rou', 'ter']))->group(['middleware' => \$this->mw], function (\$r) {\n        \$r->post('/tickets', fn () => 1);\n    });\n    return 1;\n";
        $register = fn (string $call): string => "Route::get('/x', function () {\n    {$call}->group(['middleware' => \$this->mw], function (\$r) {\n        \$r->post('/tickets', fn () => 1);\n    });\n});\n";
        $reassigned = fn (string $body): string => "\$store = Route::prefix('unused');\n\$store = cache();\n\$store->get('k', function () {\n    {$body}});\n";
        $parameter = fn (string $body): string => "Route::prefix('a')->group(function (\$router) {\n    \$router = cache();\n    \$router->get('k', function () {\n        {$body}    });\n});\n";
        $shadowed = fn (string $body): string => "Route::prefix('a')->group(function (\$store) {\n    \$store->get('/a', fn () => 1);\n});\n\$store = cache();\n\$store->get('k', function () {\n    {$body}});\n";

        return [
            'the Registrar contract made from the container' => [$register('$this->app->make(\\Illuminate\\Contracts\\Routing\\Registrar::class)')],
            'the Registrar contract from app()' => [$register('app(\\Illuminate\\Contracts\\Routing\\Registrar::class)')],
            'the Router class name resolved' => [$register("resolve('Illuminate\\\\Routing\\\\Router')")],
            'a variable reassigned from a registrar' => [$reassigned($contract)],
            'a group callback router reassigned' => [$parameter($contract)],
            'a group callback parameter name reused at file scope' => [$shadowed($contract)],
            'a facade application call' => ["Route::getFacadeApplication()->make('cache')->get('k', function () {\n    {$contract}});\n"],
            'a variable reassigned from a registrar, the router unnamed' => [$reassigned($unseen)],
            'a group callback router reassigned, the router unnamed' => [$parameter($unseen)],
            'a group callback parameter name reused at file scope, the router unnamed' => [$shadowed($unseen)],
            'middleware pushed onto' => ["\$mw = ['web'];\narray_push(\$mw, ...\$this->mw);\nRoute::middleware(\$mw)->post('/tickets', fn () => 1);\n"],
            'middleware spliced into' => ["\$mw = ['web'];\narray_splice(\$mw, 0, 0, \$this->mw);\nRoute::middleware(\$mw)->post('/tickets', fn () => 1);\n"],
            'middleware appended to' => ["\$mw = ['web'];\n\$mw[] = \$this->mw[0];\nRoute::middleware(\$mw)->post('/tickets', fn () => 1);\n"],
        ];
    }

    /**
     * @dataProvider unexemptRegistrationProvider
     */
    #[DataProvider('unexemptRegistrationProvider')]
    public function test_a_registration_the_handler_reading_must_not_exempt_keeps_the_written_out_check(string $routes): void
    {
        $nested = array_filter($this->issuesOf(self::requiredByAProvider($routes, "\n    protected array \$mw = ['auth'];\n")), fn (string $issue): bool => str_contains($issue, '@routes/desk/'));

        $this->assertSame([], array_values($nested));
    }

    /**
     * Registrations whose middleware the provider's scope gives through an aliased class, a
     * dynamic rebinding, a reference or a method that is not the router's: the file is not
     * graded, beside a route left open.
     *
     * @return array<string, array{string, string}>
     */
    public static function hiddenRebindingProvider(): array
    {
        $sentinel = "Route::put('/sentinel', fn () => 1);\n";
        $mw = "\n    protected array \$mw = ['auth'];\n";
        $handler = fn (string $class): string => "Route::get('/x', function () {\n    app({$class}::class)->group(['middleware' => \$this->mw], function (\$r) {\n        \$r->post('/tickets', fn () => 1);\n    });\n\n    return 1;\n});\n";

        return [
            'the Router imported under an alias' => ["use Illuminate\\Routing\\Router as Rt;\n\n".$sentinel.$handler('Rt'), $mw],
            'the Registrar contract imported under an alias' => ["use Illuminate\\Contracts\\Routing\\Registrar as RegistrarContract;\n\n".$sentinel.$handler('RegistrarContract'), $mw],
            'middleware rebound by extract()' => [$sentinel."\$mw = ['web'];\nextract(['mw' => ['web', 'auth']]);\nRoute::middleware(\$mw)->post('/tickets', fn () => 1);\n", $mw],
            'middleware rebound by extract() of the provider' => [$sentinel."\$mw = ['web'];\nextract(get_object_vars(\$this));\nRoute::middleware(\$mw)->post('/tickets', fn () => 1);\n", $mw],
            'middleware changed through a reference in an array' => [$sentinel."\$mw = ['web'];\n\$holder = [&\$mw];\n\$holder[0] = \$this->mw;\nRoute::middleware(\$mw)->post('/tickets', fn () => 1);\n", $mw],
            'middleware changed through a reference in a spread' => [$sentinel."\$mw = ['web'];\narray_push(...[&\$mw, 'auth']);\nRoute::middleware(\$mw)->post('/tickets', fn () => 1);\n", $mw],
            'middleware changed by a provider method named group' => [$sentinel."\$mw = ['web'];\n\$this->group(\$mw);\nRoute::middleware(\$mw)->post('/tickets', fn () => 1);\n", $mw."\n    protected function group(array &\$m): void\n    {\n        \$m = \$this->mw;\n    }\n"],
        ];
    }

    /**
     * @dataProvider hiddenRebindingProvider
     */
    #[DataProvider('hiddenRebindingProvider')]
    public function test_a_required_nested_file_whose_middleware_is_rebound_out_of_sight_is_not_graded(string $routes, string $members): void
    {
        $nested = array_filter(
            $this->issuesOf(self::requiredByAProvider($routes, $members)),
            fn (string $issue): bool => str_contains($issue, '@routes/desk/') && ! str_starts_with($issue, 'PUT closure route'),
        );

        $this->assertSame([], array_values($nested));
    }

    /**
     * Middleware the provider's scope rebinds by a run-time name, an increment, a namespaced
     * function, a logger chain or a callback parameter: the file is not graded beside a route
     * left open.
     *
     * @return array<string, array{string, array<string, string>}>
     */
    public static function runtimeRebindingProvider(): array
    {
        $sentinel = "Route::put('/sentinel', fn () => 1);\n";
        $post = "Route::middleware(\$mw)->post('/tickets', fn () => 1);\n";

        return [
            'extract() called by name' => [$sentinel."\$mw = ['web'];\ncall_user_func('extract', ['mw' => \$this->mw]);\n".$post, []],
            'extract() called by name with an argument list' => [$sentinel."\$mw = ['web'];\ncall_user_func_array('extract', [get_object_vars(\$this)]);\n".$post, []],
            'an eval()' => [$sentinel."\$mw = ['web'];\neval('\$mw = \$this->mw;');\n".$post, []],
            'a required file' => [$sentinel."\$mw = ['web'];\nrequire base_path('bootstrap/desk-mw.php');\n".$post, ['bootstrap/desk-mw.php' => "<?php\n\n\$mw = \$this->mw;\n"]],
            'an increment' => [$sentinel."\$mw = 'autg';\n\$mw++;\n".$post, []],
            'a namespaced function named count' => [$sentinel."\$mw = ['web'];\n\\App\\Support\\count(\$mw);\n".$post, []],
            'a call chained on the Log facade' => [$sentinel."\$mw = ['web'];\n\\Illuminate\\Support\\Facades\\Log::getFacadeApplication()->make(\\App\\Support\\Filler::class)->fill(\$mw);\n".$post, []],
            'a call chained on logger()' => [$sentinel."\$mw = ['web'];\nlogger()->getContainer()->make(\\App\\Support\\Filler::class)->fill(\$mw);\n".$post, []],
            'a group callback parameter name reused by another closure' => [$sentinel."Route::prefix('a')->group(function (\$r) {\n    \$r->get('/a', fn () => 1);\n});\n\$mw = ['web'];\n(function (\\App\\Support\\Filler \$r) use (&\$mw) {\n    \$r->group(\$mw);\n})(new \\App\\Support\\Filler);\n".$post, []],
        ];
    }

    /**
     * @dataProvider runtimeRebindingProvider
     *
     * @param  array<string, string>  $extra
     */
    #[DataProvider('runtimeRebindingProvider')]
    public function test_a_required_nested_file_whose_middleware_is_rebound_at_run_time_is_not_graded(string $routes, array $extra): void
    {
        $nested = array_filter(
            $this->issuesOf(self::requiredByAProvider($routes, "\n    protected array \$mw = ['auth'];\n", $extra)),
            fn (string $issue): bool => str_contains($issue, '@routes/desk/') && ! str_starts_with($issue, 'PUT closure route'),
        );

        $this->assertSame([], array_values($nested));
    }

    /**
     * Middleware variables only read, by functions taking them by value, and handlers only
     * reading the current route: the file is graded.
     *
     * @return array<string, array{string, string}>
     */
    public static function readOnlyUseProvider(): array
    {
        $sentinel = "Route::put('/sentinel', fn () => 1);\n";
        $put = 'PUT closure route without authentication middleware @routes/desk/tickets.php';

        return [
            'middleware checked by in_array()' => ["\$mw = ['web'];\nif (in_array('auth', \$mw, true)) {\n}\nRoute::middleware(\$mw)->post('/tickets', fn () => 1);\n", self::OPEN_DESK],
            'middleware counted' => ["\$mw = ['web'];\nif (count(\$mw) > 1) {\n}\nRoute::middleware(\$mw)->post('/tickets', fn () => 1);\n", self::OPEN_DESK],
            'a handler reading the current route' => [$sentinel."Route::post('/tickets', function (\\Illuminate\\Http\\Request \$request) {\n    \$route = Route::current();\n\n    return \$request->get('page', 1);\n});\n", $put],
            'middleware logged through the global Log alias' => ["\$mw = ['web'];\n\\Log::debug('desk', \$mw);\nRoute::middleware(\$mw)->post('/tickets', fn () => 1);\n", self::OPEN_DESK],
            'middleware mapped by value' => ["\$mw = ['web'];\n\$names = array_map('strtoupper', \$mw);\nRoute::middleware(\$mw)->post('/tickets', fn () => 1);\n", self::OPEN_DESK],
            'a handler reading a route action' => [$sentinel."Route::post('/tickets', function (\\Illuminate\\Http\\Request \$request) {\n    \$uses = Route::uses('TicketController@store');\n\n    return \$request->get('page', 1);\n});\n", $put],
            'a handler reading the current route name' => [$sentinel."Route::post('/tickets', function (\\Illuminate\\Http\\Request \$request) {\n    \$name = Route::currentRouteName();\n\n    return \$request->get('page', 1);\n});\n", $put],
        ];
    }

    /**
     * @dataProvider readOnlyUseProvider
     */
    #[DataProvider('readOnlyUseProvider')]
    public function test_a_required_nested_file_only_reading_its_middleware_or_route_is_graded(string $routes, string $finding): void
    {
        $this->assertContains($finding, $this->issuesOf(self::app('', '', "require __DIR__.'/desk/tickets.php';\n", self::desk($routes))));
    }

    /**
     * Handlers calling the route() URL helper: the file is graded.
     *
     * @return array<string, array{string}>
     */
    public static function routeHelperHandlerProvider(): array
    {
        $sentinel = "Route::put('/sentinel', fn () => 1);\n";

        return [
            'a redirect to a named route' => [$sentinel."Route::post('/tickets', function (\\Illuminate\\Http\\Request \$request) {\n    return redirect(route('tickets.index', ['page' => \$request->get('page', 1)]));\n});\n"],
            'a client post and a redirect to a named route' => [$sentinel."Route::post('/tickets', function (\\Illuminate\\Http\\Request \$request) {\n    \\Illuminate\\Support\\Facades\\Http::post('https://example.test', \$request->all());\n\n    return redirect(route('tickets.index'));\n});\n"],
        ];
    }

    /**
     * @dataProvider routeHelperHandlerProvider
     */
    #[DataProvider('routeHelperHandlerProvider')]
    public function test_a_required_nested_file_whose_handlers_call_the_route_helper_is_graded(string $routes): void
    {
        $this->assertContains('PUT closure route without authentication middleware @routes/desk/tickets.php', $this->issuesOf(self::app('', '', "require __DIR__.'/desk/tickets.php';\n", self::desk($routes))));
    }

    /**
     * Middleware in a variable bound once to a literal and only read: the file is graded.
     */
    public function test_a_required_nested_file_reading_a_literal_middleware_variable_is_graded(): void
    {
        $routes = "\$mw = ['web', 'throttle:60,1'];\nRoute::middleware(\$mw)->post('/tickets', fn () => 1);\n";

        $this->assertContains(self::OPEN_DESK, $this->issuesOf(self::app('', '', "require __DIR__.'/desk/tickets.php';\n", self::desk($routes))));
    }

    /**
     * Required nested files whose actions and middlewareFor() are written out: they are graded.
     *
     * @return array<string, array{string}>
     */
    public static function writtenOutActionsProvider(): array
    {
        return [
            'a controller tuple' => ["Route::post('/tickets', [\\App\\Http\\Controllers\\TicketController::class, 'store']);\n", 'POST route without authentication middleware @routes/desk/tickets.php'],
            'a literal action array' => ["Route::post('/tickets', ['middleware' => 'web', 'uses' => fn () => 1]);\n", 'POST route without authentication middleware @routes/desk/tickets.php'],
            'a literal middlewareFor()' => ["Route::resource('tickets', \\App\\Http\\Controllers\\TicketController::class)->only(['store'])->middlewareFor('store', ['web']);\n", 'RESOURCE route without authentication middleware @routes/desk/tickets.php'],
        ];
    }

    /**
     * @dataProvider writtenOutActionsProvider
     */
    #[DataProvider('writtenOutActionsProvider')]
    public function test_a_required_nested_file_whose_actions_are_written_out_is_graded(string $routes, string $finding): void
    {
        $files = self::app('', '', "require __DIR__.'/desk/tickets.php';\n", self::desk($routes) + ['app/Http/Controllers/TicketController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nclass TicketController\n{\n    public function store()\n    {\n        return 1;\n    }\n}\n"]);

        $this->assertContains($finding, $this->issuesOf($files));
    }

    /**
     * Calls inside a route handler register nothing, so what they are given does not keep a
     * required nested file from being graded.
     *
     * @return array<string, array{string}>
     */
    public static function handlerBodyCallProvider(): array
    {
        $handler = fn (string $parameters, string $body): string => "Route::post('/tickets', function ({$parameters}) {\n{$body}});\n";
        $request = '\\Illuminate\\Http\\Request $request';

        return [
            'a request read with an integer default' => [$handler($request, "    return \$request->get('page', 1);\n")],
            'a request read with a variable default' => [$handler($request, "    \$sort = 'name';\n\n    return \$request->get('sort', \$sort);\n")],
            'a cache read with a default' => [$handler('\\Illuminate\\Contracts\\Cache\\Repository $cache', "    return \$cache->get('key', 0);\n")],
            'an injected client posting the request' => [$handler('\\Illuminate\\Http\\Client\\Factory $http, '.$request, "    return \$http->post('https://example.test', \$request->all())->json();\n")],
            'a request merged with a prefix key' => [$handler($request, "    return \$request->merge(['prefix' => \$request->input('p')]);\n")],
            'a response with a can key' => [$handler($request, "    return response()->json(['can' => \$request->user() !== null]);\n")],
            'view props with a can list' => [$handler($request, "    return \\Inertia\\Inertia::render('Tickets', ['can' => ['create' => \$request->user()->can('create-ticket')]]);\n")],
            'a dynamic method on the request' => [$handler($request, "    \$method = 'all';\n\n    return \$request->{\$method}();\n")],
            'a relation call with an options argument' => [$handler($request, "    \$request->user()->tickets()->delete();\n\n    return \$request->user()->options('x', 2);\n")],
            'a pivot attach given a middleware key' => [$handler($request, "    \$request->user()->roles()->attach(1, ['middleware' => \$request->x]);\n\n    return 1;\n")],
        ];
    }

    /**
     * @dataProvider handlerBodyCallProvider
     */
    #[DataProvider('handlerBodyCallProvider')]
    public function test_a_required_nested_file_whose_handlers_call_anything_is_graded(string $routes): void
    {
        $this->assertContains(self::OPEN_DESK, $this->issuesOf(self::app('', '', "require __DIR__.'/desk/tickets.php';\n", self::desk($routes))));
    }

    public function test_a_required_nested_file_whose_handlers_take_parameters_is_graded(): void
    {
        $routes = "Route::post('/tickets', function (\\Illuminate\\Http\\Request \$request) {\n    \$ticket = \$request->all();\n\n    return \$ticket;\n});\n";

        $this->assertSame([self::OPEN_DESK], $this->issuesOf(self::app('', '', "require __DIR__.'/desk/tickets.php';\n", self::desk($routes))));
    }

    public function test_a_route_handler_returning_before_a_load_does_not_stop_the_reading(): void
    {
        $web = "Route::get('/home', function () {\n    return view('home');\n});\nrequire __DIR__.'/desk/tickets.php';\n";

        $this->assertSame([self::OPEN_DESK], $this->issuesOf(self::app('', '', $web, self::desk())));
    }

    public function test_a_nested_file_reading_its_own_variables_is_graded(): void
    {
        $web = "require __DIR__.'/desk/tickets.php';\n";

        $this->assertSame([self::OPEN_DESK], $this->issuesOf(self::app('', '', $web, self::desk("\$open = ['web'];\nRoute::middleware(\$open)->group(function () {\n    Route::post('/tickets', fn () => 1);\n});\n"))));
    }

    public function test_a_nested_file_loaded_as_a_group_path_reading_an_unassigned_variable_is_graded(): void
    {
        $files = self::app("Route::middleware('web')->group(base_path('routes/desk/tickets.php'));", '', '', self::desk("Route::prefix('desk')->group(function () use (\$unused) {\n    Route::post('/tickets', fn () => 1);\n});\n"));

        $this->assertSame([self::OPEN_DESK], $this->issuesOf($files));
    }

    public function test_nested_files_requiring_each_other_in_a_cycle_resolve(): void
    {
        $count = 10;
        $web = "Route::middleware('auth')->group(function () {\n";
        for ($i = 0; $i < $count; $i++) {
            $web .= "    require __DIR__.'/ring/f{$i}.php';\n";
        }
        $files = self::app('', '', $web."});\n");
        for ($i = 0; $i < $count; $i++) {
            $body = self::ROUTES."Route::post('/f{$i}', fn () => 1);\nRoute::prefix('p')->group(function () {\n";
            for ($j = 0; $j < $count; $j++) {
                $body .= $j !== $i ? "    require __DIR__.'/f{$j}.php';\n" : '';
            }
            $files["routes/ring/f{$i}.php"] = $body."});\n";
        }

        $this->assertSame([], $this->issuesOf($files));
    }

    public function test_diamond_loads_of_nested_files_resolve(): void
    {
        $files = self::app('', '', "Route::middleware('auth')->group(function () {\n    require __DIR__.'/l0/a.php';\n    require __DIR__.'/l0/b.php';\n});\n");
        $depth = 14;
        for ($level = 0; $level < $depth; $level++) {
            foreach (['a', 'b'] as $name) {
                $body = self::ROUTES."Route::post('/l{$level}{$name}', fn () => 1);\n";
                if ($level + 1 < $depth) {
                    $body .= "Route::prefix('p')->group(function () {\n    require __DIR__.'/../l".($level + 1)."/a.php';\n    require __DIR__.'/../l".($level + 1)."/b.php';\n});\n";
                }
                $files["routes/l{$level}/{$name}.php"] = $body;
            }
        }

        $this->assertSame([], $this->issuesOf($files));
    }
}
