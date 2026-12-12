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
 * Route files another route file loads: a static group loading a file whose every route
 * authenticates (#886), an exclusion on one route of a file a registration authenticates
 * (#848), and the prefix a route file wrapper gives the file it loads (#889).
 */
class AuthenticationAnalyzerRouteFileLoadsTest extends AnalyzerTestCase
{
    private const ROUTES = "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n";

    private const OPEN_GROUP = 'Route group without authentication middleware @routes/web.php';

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
     * The issues a project made of $files raises, as "message @file:line" with the file
     * relative to the project, or "message @file" without lines.
     *
     * @param  array<string, string>  $files
     * @param  list<string>  $public
     * @return list<string>
     */
    private function issuesOf(array $files, array $public = [], bool $lines = false): array
    {
        $this->publicRoutes = $public;
        $dir = $this->createTempDirectory($files);
        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($dir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();
        // An analysis that errors reports no issues, which would read as a pass
        $this->assertNotSame(Status::Error, $result->getStatus(), $result->getMessage());

        $issues = [];
        $real = realpath($dir);
        foreach ($result->getIssues() as $issue) {
            $file = str_replace([$dir.'/', ($real !== false ? $real : $dir).'/'], '', (string) $issue->location?->file);
            $issues[] = $issue->message.' @'.$file.($lines ? ':'.$issue->location?->line : '');
        }
        sort($issues);

        return $issues;
    }

    /**
     * A Laravel 11 application: routes/web.php under web, then: running $then.
     *
     * @param  array<string, string>  $extra
     * @return array<string, string>
     */
    private static function app(string $web, array $extra = [], string $then = ''): array
    {
        return array_merge([
            'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Support\\Facades\\Route;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(\n        web: __DIR__.'/../routes/web.php',\n        health: '/up',\n        then: function () {\n            {$then}\n        },\n    )\n    ->create();\n",
            'routes/web.php' => self::ROUTES."Route::get('/', fn () => 1);\n".$web,
        ], $extra);
    }

    // =====================================================================
    // #886: a static group loading a route file
    // =====================================================================

    /** @return array<string, array{string}> */
    public static function staticGroupLoadProvider(): array
    {
        return [
            'a group given the path' => ["Route::group(['prefix' => 'boards'], base_path('routes/boards.php'));\n"],
            'a group callback requiring the file' => ["Route::group(['prefix' => 'boards'], function () {\n    require __DIR__.'/boards.php';\n});\n"],
        ];
    }

    /**
     * @dataProvider staticGroupLoadProvider
     */
    #[DataProvider('staticGroupLoadProvider')]
    public function test_a_static_group_loading_a_file_whose_every_route_authenticates_is_not_reported(string $web): void
    {
        $files = self::app($web, [
            'routes/boards.php' => self::ROUTES."Route::post('/cards', fn () => 1)->middleware('auth');\nRoute::get('/cards', fn () => 1)->middleware('auth');\n",
        ]);

        $this->assertSame([], $this->issuesOf($files));
    }

    /**
     * @dataProvider staticGroupLoadProvider
     */
    #[DataProvider('staticGroupLoadProvider')]
    public function test_a_static_group_loading_a_file_with_a_route_left_open_is_reported(string $web): void
    {
        $files = self::app($web, [
            'routes/boards.php' => self::ROUTES."Route::post('/cards', fn () => 1)->middleware('auth');\nRoute::post('/lanes', fn () => 1);\n",
        ]);

        $this->assertContains(self::OPEN_GROUP, $this->issuesOf($files));
    }

    public function test_a_static_group_loading_a_file_without_routes_is_reported(): void
    {
        $files = self::app("Route::group(['prefix' => 'boards'], base_path('routes/boards.php'));\n", [
            'routes/boards.php' => self::ROUTES,
        ]);

        $this->assertSame([self::OPEN_GROUP], $this->issuesOf($files));
    }

    public function test_a_static_group_loading_a_file_that_loads_another_is_reported(): void
    {
        $files = self::app("Route::group(['prefix' => 'boards'], base_path('routes/boards.php'));\n", [
            'routes/boards.php' => self::ROUTES."Route::post('/cards', fn () => 1)->middleware('auth');\nrequire __DIR__.'/lanes.php';\n",
            'routes/lanes.php' => self::ROUTES."Route::post('/lanes', fn () => 1)->middleware('auth');\n",
        ]);

        $this->assertSame([self::OPEN_GROUP], $this->issuesOf($files));
    }

    public function test_a_static_group_excluding_auth_around_a_loaded_file_is_reported(): void
    {
        $files = self::app("Route::group(['prefix' => 'boards', 'excluded_middleware' => ['auth']], base_path('routes/boards.php'));\n", [
            'routes/boards.php' => self::ROUTES."Route::post('/cards', fn () => 1)->middleware('auth');\n",
        ]);

        $this->assertContains(self::OPEN_GROUP.':6', $this->issuesOf($files, [], true));
    }

    public function test_a_static_group_loading_a_file_registering_routes_it_does_not_read_is_reported(): void
    {
        $files = self::app("Route::group(['prefix' => 'boards'], base_path('routes/boards.php'));\n", [
            'routes/boards.php' => self::ROUTES."Route::post('/cards', fn () => 1)->middleware('auth');\n\$router->post('/lanes', fn () => 1);\n",
        ]);

        $this->assertContains(self::OPEN_GROUP.':6', $this->issuesOf($files, [], true));
    }

    public function test_a_static_group_loading_a_missing_file_is_reported(): void
    {
        $files = self::app("Route::group(['prefix' => 'boards'], base_path('routes/boards.php'));\n");

        $this->assertSame([self::OPEN_GROUP], $this->issuesOf($files));
    }

    // =====================================================================
    // #848: an exclusion on one route of an authenticated registration
    // =====================================================================

    private const MEMBERS = "use App\\Http\\Controllers\\RosterController;\n\nRoute::post('/roster', [RosterController::class, 'store']);\nRoute::post('/roster/import', [RosterController::class, 'import'])->withoutMiddleware('auth');\n";

    private const ROSTER_STORE = "use App\\Http\\Controllers\\RosterController;\n\nRoute::post('/roster', [RosterController::class, 'store']);\n";

    /** @return array<string, string> */
    private static function rosterController(): array
    {
        return ['app/Http/Controllers/RosterController.php' => "<?php\n\nnamespace App\\Http\\Controllers;\n\nclass RosterController\n{\n    public function store()\n    {\n        return 1;\n    }\n\n    public function import()\n    {\n        return 1;\n    }\n}\n"];
    }

    /** @return array<string, array{string}> */
    public static function routeExclusionProvider(): array
    {
        return [
            'chained on the route' => ["Route::post('/roster/import', [RosterController::class, 'import'])->withoutMiddleware('auth');\n"],
            'chained after other route calls' => ["Route::post('/roster/import', [RosterController::class, 'import'])->name('roster.import')->withoutMiddleware(['auth']);\n"],
            'on the registrar before the verb' => ["Route::withoutMiddleware('auth')->post('/roster/import', [RosterController::class, 'import']);\n"],
        ];
    }

    /**
     * @dataProvider routeExclusionProvider
     */
    #[DataProvider('routeExclusionProvider')]
    public function test_an_exclusion_on_one_route_leaves_the_registration_auth_on_the_others(string $exclusion): void
    {
        $files = self::app('', ['routes/roster.php' => self::ROUTES.self::ROSTER_STORE.$exclusion, ...self::rosterController()], "Route::middleware('auth')->group(base_path('routes/roster.php'));");

        // The route excluding auth opts out of it, as on master
        $this->assertSame([], $this->issuesOf($files, [], true));
    }

    public function test_an_exclusion_on_a_group_leaves_the_registration_auth_outside_it(): void
    {
        $routes = self::ROUTES."Route::post('/roster', fn () => 1);\nRoute::withoutMiddleware('auth')->group(function () {\n    Route::post('/roster/import', fn () => 1);\n});\n";
        $files = self::app('', ['routes/roster.php' => $routes], "Route::middleware('auth')->group(base_path('routes/roster.php'));");

        $this->assertSame([
            'POST closure route without authentication middleware @routes/roster.php:7',
        ], $this->issuesOf($files, [], true));
    }

    public function test_an_exclusion_on_a_group_given_a_closure_variable_still_withholds_the_registration_auth_from_the_file(): void
    {
        $routes = self::ROUTES."\$open = function () {\n    Route::post('/roster/import', fn () => 1);\n};\nRoute::post('/roster', fn () => 1);\nRoute::withoutMiddleware('auth')->group(\$open);\n";
        $files = self::app('', ['routes/roster.php' => $routes], "Route::middleware('auth')->group(base_path('routes/roster.php'));");

        $this->assertContains('POST closure route without authentication middleware @routes/roster.php:8', $this->issuesOf($files, [], true));
    }

    public function test_an_action_array_exclusion_on_one_route_leaves_the_registration_auth_on_the_others(): void
    {
        $routes = self::ROUTES."Route::post('/roster', fn () => 1);\nRoute::post('/roster/import', ['uses' => fn () => 1, 'excluded_middleware' => ['auth']]);\n";
        $files = self::app('', ['routes/roster.php' => $routes], "Route::middleware('auth')->group(base_path('routes/roster.php'));");

        // The route excluding auth opts out of it, as on master
        $this->assertSame([], $this->issuesOf($files, [], true));
    }

    public function test_a_file_without_a_registration_auth_still_reports_every_open_route(): void
    {
        $files = self::app('', ['routes/roster.php' => self::ROUTES.self::MEMBERS, ...self::rosterController()], "Route::middleware('web')->group(base_path('routes/roster.php'));");

        $this->assertSame([
            'POST route without authentication middleware @routes/roster.php:7',
            'Sensitive method RosterController::store() without authentication check @app/Http/Controllers/RosterController.php:7',
        ], $this->issuesOf($files, [], true));
    }

    // =====================================================================
    // #889: the prefix a route file wrapper gives the file it loads
    // =====================================================================

    /** @return array<string, array{string, string}> */
    public static function prefixedLoadProvider(): array
    {
        $require = "Route::prefix('desk')->group(function () {\n    require __DIR__.'/desk.php';\n});\n";
        $path = "Route::prefix('desk')->group(base_path('routes/desk.php'));\n";

        return [
            'a require in a prefix group, exact' => [$require, '/desk/tickets'],
            'a require in a prefix group, wildcard' => [$require, '/desk/*'],
            'a prefix group given the path, exact' => [$path, '/desk/tickets'],
            'a prefix group given the path, wildcard' => [$path, '/desk/*'],
        ];
    }

    /**
     * @dataProvider prefixedLoadProvider
     */
    #[DataProvider('prefixedLoadProvider')]
    public function test_a_route_file_loaded_under_a_prefix_matches_public_routes_under_it(string $web, string $public): void
    {
        $files = self::app($web, ['routes/desk.php' => self::ROUTES."Route::post('/tickets', fn () => 1);\n"]);

        $this->assertSame([], $this->issuesOf($files, [$public]));
    }

    /** @return array<string, array{string}> */
    public static function prefixedLoadWrapperProvider(): array
    {
        return array_map(fn (array $case): array => [$case[0]], self::prefixedLoadProvider());
    }

    /**
     * @dataProvider prefixedLoadWrapperProvider
     */
    #[DataProvider('prefixedLoadWrapperProvider')]
    public function test_a_route_file_loaded_under_a_prefix_is_reported_when_public_routes_name_another_prefix(string $web): void
    {
        $files = self::app($web, ['routes/desk.php' => self::ROUTES."Route::post('/tickets', fn () => 1);\n"]);

        $this->assertSame(['POST closure route without authentication middleware @routes/desk.php'], $this->issuesOf($files, ['/admin/tickets']));
    }

    /** @return array<string, array{string}> */
    public static function loadedUnderSeveralPrefixesProvider(): array
    {
        return [
            'required unprefixed and in a prefix group' => ["require __DIR__.'/desk.php';\nRoute::prefix('desk')->group(function () {\n    require __DIR__.'/desk.php';\n});\n"],
            'loaded under two prefixes' => ["Route::prefix('desk')->group(base_path('routes/desk.php'));\nRoute::prefix('help')->group(base_path('routes/desk.php'));\n"],
        ];
    }

    /**
     * Every URL a route is served at must be public for it to be.
     *
     * @dataProvider loadedUnderSeveralPrefixesProvider
     */
    #[DataProvider('loadedUnderSeveralPrefixesProvider')]
    public function test_a_route_file_loaded_under_several_prefixes_is_public_only_at_every_one(string $web): void
    {
        $files = self::app($web, ['routes/desk.php' => self::ROUTES."Route::post('/tickets', fn () => 1);\n"]);

        $this->assertContains('POST closure route without authentication middleware @routes/desk.php:5', $this->issuesOf($files, ['/desk/tickets'], true));
    }

    public function test_an_exclusion_on_a_resource_leaves_the_registration_auth_on_the_other_routes(): void
    {
        $routes = self::ROUTES."use App\\Http\\Controllers\\AlbumController;\n\nRoute::post('/members', fn () => 1);\nRoute::resource('albums', AlbumController::class)->withoutMiddleware('auth');\n";
        $files = self::app('', ['routes/members.php' => $routes], "Route::middleware('auth')->group(base_path('routes/members.php'));");

        // The resource excluding auth opts out of it, as a route does
        $this->assertSame([], $this->issuesOf($files, [], true));
    }

    public function test_an_exclusion_for_some_resource_actions_still_withholds_the_registration_auth_from_the_file(): void
    {
        $routes = self::ROUTES."use App\\Http\\Controllers\\AlbumController;\n\nRoute::post('/members', fn () => 1);\nRoute::resource('albums', AlbumController::class)->withoutMiddlewareFor('store', 'auth')->withoutMiddleware('auth');\n";
        $files = self::app('', ['routes/members.php' => $routes], "Route::middleware('auth')->group(base_path('routes/members.php'));");

        $this->assertContains('POST closure route without authentication middleware @routes/members.php:7', $this->issuesOf($files, [], true));
    }

    /**
     * A file loaded both unprefixed and under a prefix is served at both URLs, each of which
     * must be public.
     */
    public function test_a_route_file_loaded_unprefixed_and_under_a_then_prefix_is_public_only_at_both(): void
    {
        $files = self::app("require __DIR__.'/ops.php';\n", ['routes/ops.php' => self::ROUTES."Route::post('/leads', fn () => 1);\n"], "Route::prefix('ops')->group(base_path('routes/ops.php'));");

        $this->assertContains('POST closure route without authentication middleware @routes/ops.php:5', $this->issuesOf($files, ['/ops/leads'], true));
        $this->assertSame([], $this->issuesOf($files, ['/ops/leads', '/leads'], true));
    }

    public function test_a_route_file_loaded_under_an_unreadable_prefix_is_public_only_at_every_url(): void
    {
        $web = "Route::prefix('admin')->group(function () {\n    require __DIR__.'/shared.php';\n});\nRoute::prefix(config('app.area'))->group(function () {\n    require __DIR__.'/shared.php';\n});\n";
        $files = self::app($web, ['routes/shared.php' => self::ROUTES."Route::post('/tickets', fn () => 1);\n"]);

        $this->assertContains('POST closure route without authentication middleware @routes/shared.php:5', $this->issuesOf($files, ['/admin/tickets'], true));
    }
}
