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
 * Route files an excluded_paths pattern matches (#884) are not graded, top-level or nested.
 * Their routes still run in the application, so they still feed what the analysis reads
 * about controllers and about the files they load.
 */
class AuthenticationAnalyzerExcludedRouteFilesTest extends AnalyzerTestCase
{
    private const ROUTES = "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n";

    private const OPEN_POST = "Route::post('/tickets', fn () => 1);\n";

    private const OPEN_LEGACY = 'POST closure route without authentication middleware @routes/legacy.php';

    protected function createAnalyzer(): AnalyzerInterface
    {
        $config = new Repository(['shieldci' => ['analyzers' => ['security' => [
            'enabled' => true,
            'authentication-authorization' => ['public_routes' => ['/login', '/up']],
        ]]]]);

        return new AuthenticationAnalyzer($this->parser, $config);
    }

    /**
     * @param  array<string, string>  $files
     * @param  list<string>  $excluded
     * @param  string  $dir  Set to the project's directory
     */
    private function analyzerFor(array $files, array $excluded, string &$dir = ''): AuthenticationAnalyzer
    {
        $dir = $this->createTempDirectory($files);
        $analyzer = $this->createAnalyzer();
        $this->assertInstanceOf(AuthenticationAnalyzer::class, $analyzer);
        $analyzer->setBasePath($dir);
        $analyzer->setExcludePatterns($excluded);

        return $analyzer;
    }

    /**
     * The issues a project made of $files raises, as "message @file relative to the project".
     *
     * @param  array<string, string>  $files
     * @param  list<string>  $excluded
     * @param  list<string>  $paths  shieldci.paths.analyze
     * @return list<string>
     */
    private function issuesOf(array $files, array $excluded = [], array $paths = ['app']): array
    {
        $dir = '';
        $analyzer = $this->analyzerFor($files, $excluded, $dir);
        $analyzer->setPaths($paths);

        return $this->issuesOfAnalyzer($analyzer, $dir);
    }

    /**
     * The issues $analyzer raises on the project in $dir, as issuesOf() lists them.
     *
     * @return list<string>
     */
    private function issuesOfAnalyzer(AuthenticationAnalyzer $analyzer, string $dir): array
    {
        $result = $analyzer->analyze();
        // An analysis that errors reports no issues, which would read as a pass
        $this->assertNotSame(Status::Error, $result->getStatus(), $result->getMessage());

        $real = realpath($dir);
        $issues = [];
        foreach ($result->getIssues() as $issue) {
            $file = (string) $issue->location?->file;
            $issues[] = $issue->message.' @'.str_replace([$dir.'/', ($real !== false ? $real : $dir).'/'], '', $file);
        }
        sort($issues);

        return $issues;
    }

    /**
     * A Laravel 11 application registering routes/web.php under web.
     *
     * @param  array<string, string>  $extra
     * @return array<string, string>
     */
    private static function app(string $web, array $extra = []): array
    {
        return array_merge(self::bootstrap('routes/web.php'), ['routes/web.php' => self::ROUTES.$web], $extra);
    }

    /**
     * A Laravel 11 bootstrap/app.php registering $web under web.
     *
     * @return array<string, string>
     */
    private static function bootstrap(string $web): array
    {
        return ['bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(\n        web: __DIR__.'/../{$web}',\n        health: '/up',\n    )\n    ->create();\n"];
    }

    // =====================================================================
    // An excluded route file is not graded (each fails on master)
    // =====================================================================

    /** @return array<string, array{string}> */
    public static function legacyPatternProvider(): array
    {
        return [
            'its exact path' => ['routes/legacy.php'],
            'a glob' => ['routes/legacy*'],
        ];
    }

    /**
     * @dataProvider legacyPatternProvider
     */
    #[DataProvider('legacyPatternProvider')]
    public function test_excluded_top_level_route_file_is_not_graded(string $pattern): void
    {
        $issues = $this->issuesOf(['routes/legacy.php' => self::ROUTES.self::OPEN_POST], [$pattern]);

        $this->assertSame([], $issues);
    }

    public function test_excluded_nested_route_file_is_not_graded(): void
    {
        $files = self::app(
            "Route::get('/', fn () => 1);\nRoute::prefix('admin')->group(base_path('routes/admin/users.php'));\n",
            ['routes/admin/users.php' => self::ROUTES."Route::post('/users', fn () => 1);\n"],
        );

        $this->assertSame([], $this->issuesOf($files, ['routes/admin/*']));
    }

    public function test_excluded_route_file_does_not_count_towards_should_run(): void
    {
        $analyzer = $this->analyzerFor(['routes/legacy.php' => self::ROUTES.self::OPEN_POST], ['routes/*']);

        $this->assertFalse($analyzer->shouldRun());
    }

    // =====================================================================
    // Controls: what is not excluded is still graded
    // =====================================================================

    public function test_route_file_is_graded_without_an_exclusion(): void
    {
        $this->assertSame([self::OPEN_LEGACY], $this->issuesOf(['routes/legacy.php' => self::ROUTES.self::OPEN_POST]));
    }

    public function test_sibling_of_an_excluded_route_file_is_still_graded(): void
    {
        $issues = $this->issuesOf([
            'routes/legacy.php' => self::ROUTES.self::OPEN_POST,
            'routes/web.php' => self::ROUTES."Route::post('/orders', fn () => 1);\n",
        ], ['routes/legacy.php']);

        $this->assertSame(['POST closure route without authentication middleware @routes/web.php'], $issues);
    }

    /** @return array<string, array{list<string>}> */
    public static function analyzedPathsProvider(): array
    {
        return [
            'paths reading routes/' => [['app', 'routes']],
            'paths leaving out routes/' => [['app']],
        ];
    }

    /**
     * The analysis runs whether or not shieldci.paths.analyze reads routes/: a route file
     * nothing excludes, at any depth, is a file to analyze before the analysis works out
     * which nested files a load reaches.
     *
     * @dataProvider analyzedPathsProvider
     *
     * @param  list<string>  $paths
     */
    #[DataProvider('analyzedPathsProvider')]
    public function test_nested_file_loaded_from_an_excluded_route_file_is_still_graded(array $paths): void
    {
        $files = self::app(
            "Route::get('/', fn () => 1);\nRoute::prefix('admin')->group(base_path('routes/admin/users.php'));\n",
            ['routes/admin/users.php' => self::ROUTES."Route::post('/users', fn () => 1);\n"],
        );

        $this->assertSame(
            ['POST closure route without authentication middleware @routes/admin/users.php'],
            $this->issuesOf($files, ['routes/web.php'], $paths),
        );
    }

    public function test_application_whose_route_files_are_all_nested_is_graded(): void
    {
        $files = self::bootstrap('routes/desk/tickets.php')
            + ['routes/desk/tickets.php' => self::ROUTES.self::OPEN_POST];

        $this->assertSame(
            ['POST closure route without authentication middleware @routes/desk/tickets.php'],
            $this->issuesOf($files),
        );
    }

    /**
     * A file listed twice is graded where it is first listed. A listing an exclusion takes
     * out does not count, so the file is still graded where it is not excluded.
     */
    public function test_nested_file_reached_by_a_load_is_graded_when_only_a_top_level_link_to_it_is_excluded(): void
    {
        $dir = '';
        $analyzer = $this->analyzerFor(self::app(
            "Route::get('/', fn () => 1);\nRoute::prefix('admin')->group(base_path('routes/admin/users.php'));\n",
            ['routes/admin/users.php' => self::ROUTES."Route::post('/users', fn () => 1);\n"],
        ), ['routes/legacy.php'], $dir);
        $analyzer->setPaths(['app']);
        if (! @symlink($dir.'/routes/admin/users.php', $dir.'/routes/legacy.php')) {
            $this->markTestSkipped('Symbolic links are not supported here');
        }

        $this->assertSame(
            ['POST closure route without authentication middleware @routes/admin/users.php'],
            $this->issuesOfAnalyzer($analyzer, $dir),
        );
    }

    public function test_nested_file_reached_by_a_load_is_graded_when_only_a_nested_link_to_it_listed_first_is_excluded(): void
    {
        $dir = '';
        $analyzer = $this->analyzerFor(self::app(
            "Route::get('/', fn () => 1);\nRoute::prefix('admin')->group(base_path('routes/admin/users.php'));\n",
            ['routes/admin/users.php' => self::ROUTES."Route::post('/users', fn () => 1);\n"],
        ), ['routes/aa/*'], $dir);
        $analyzer->setPaths(['app']);
        @mkdir($dir.'/routes/aa', 0777, true);
        if (! @symlink($dir.'/routes/admin/users.php', $dir.'/routes/aa/users.php')) {
            $this->markTestSkipped('Symbolic links are not supported here');
        }

        $this->assertSame(
            ['POST closure route without authentication middleware @routes/admin/users.php'],
            $this->issuesOfAnalyzer($analyzer, $dir),
        );
    }

    public function test_unreadable_directory_under_routes_does_not_escape_analyze(): void
    {
        if (function_exists('posix_getuid') && posix_getuid() === 0) {
            $this->markTestSkipped('root reads a directory whatever its mode');
        }
        $dir = '';
        $analyzer = $this->analyzerFor([
            'routes/web.php' => self::ROUTES."Route::post('/orders', fn () => 1);\n",
            'routes/locked/x.php' => "<?php\n",
        ], [], $dir);
        $analyzer->setPaths(['app']);
        chmod($dir.'/routes/locked', 0000);
        try {
            // The walk under routes/ fails inside the analysis, which reports it as an error
            // of this analyzer alone rather than throwing out of the whole run
            $this->assertSame(Status::Error, $analyzer->analyze()->getStatus());
        } finally {
            chmod($dir.'/routes/locked', 0755);
        }
    }

    /** @return array<string, array{array<string, string>, string, list<string>}> */
    public static function unreadableSkipProvider(): array
    {
        return [
            'an excluded directory under routes/' => [['routes/locked/x.php' => "<?php\n"], 'routes/locked', ['routes/locked/*']],
            'routes/ itself' => [['routes/web.php' => self::ROUTES.self::OPEN_POST], 'routes', []],
        ];
    }

    /**
     * A directory that cannot be opened where no graded route file is listed leaves the
     * analyzer skipped, rather than running an analysis that errors on it.
     *
     * @dataProvider unreadableSkipProvider
     *
     * @param  array<string, string>  $files
     * @param  list<string>  $excluded
     */
    #[DataProvider('unreadableSkipProvider')]
    public function test_unreadable_directory_under_an_exclusion_does_not_turn_a_skip_into_an_error(array $files, string $locked, array $excluded): void
    {
        if (function_exists('posix_getuid') && posix_getuid() === 0) {
            $this->markTestSkipped('root reads a directory whatever its mode');
        }
        $dir = '';
        $analyzer = $this->analyzerFor($files, $excluded, $dir);
        $analyzer->setPaths(['app']);
        chmod($dir.'/'.$locked, 0000);
        try {
            $this->assertSame(Status::Skipped, $analyzer->analyze()->getStatus());
        } finally {
            chmod($dir.'/'.$locked, 0755);
        }
    }

    public function test_route_file_with_a_rejected_pattern_still_runs(): void
    {
        $analyzer = $this->analyzerFor(['routes/legacy.php' => self::ROUTES.self::OPEN_POST], ['routes/other.php']);

        $this->assertTrue($analyzer->shouldRun());
    }

    // =====================================================================
    // An excluded route file still feeds the controller facts
    // =====================================================================

    public function test_authenticated_route_in_an_excluded_file_still_covers_its_controller(): void
    {
        $controller = "<?php\n\nnamespace App\\Http\\Controllers;\n\nclass TicketController extends Controller\n{\n    public function store()\n    {\n        return 1;\n    }\n}\n";
        $files = [
            'routes/legacy.php' => self::ROUTES."use App\\Http\\Controllers\\TicketController;\n\nRoute::middleware('auth')->post('/tickets', [TicketController::class, 'store']);\n",
            'app/Http/Controllers/TicketController.php' => $controller,
        ];

        // The route reaching store() carries auth, so the controller is covered whether or
        // not its route file is graded
        $this->assertSame([], $this->issuesOf($files));
        $this->assertSame([], $this->issuesOf($files, ['routes/legacy.php']));

        // Without that route, store() is reported: the route file is what covers it
        unset($files['routes/legacy.php']);
        $files['routes/web.php'] = self::ROUTES;
        $this->assertSame(
            ['Sensitive method TicketController::store() without authentication check @app/Http/Controllers/TicketController.php'],
            $this->issuesOf($files),
        );
    }
}
