<?php

declare(strict_types=1);

namespace ShieldCI\Analyzers\Security;

use Closure;
use Illuminate\Contracts\Config\Repository as Config;
use PhpParser\Node;
use PhpParser\NodeFinder;
use PhpParser\NodeTraverser;
use PhpParser\NodeVisitor\CloningVisitor;
use PhpParser\NodeVisitorAbstract;
use ShieldCI\AnalyzersCore\Abstracts\AbstractFileAnalyzer;
use ShieldCI\AnalyzersCore\Contracts\ResultInterface;
use ShieldCI\AnalyzersCore\Enums\Category;
use ShieldCI\AnalyzersCore\Enums\Severity;
use ShieldCI\AnalyzersCore\Support\AstParser;
use ShieldCI\AnalyzersCore\Support\FileParser;
use ShieldCI\AnalyzersCore\ValueObjects\AnalyzerMetadata;
use ShieldCI\AnalyzersCore\ValueObjects\Issue;
use ShieldCI\Concerns\DetectsLaravelVersion;
use ShieldCI\Concerns\MatchesProjectPaths;
use ShieldCI\Concerns\ReadsMiddlewareConfigurator;
use ShieldCI\Concerns\ResolvesClassNames;
use ShieldCI\Support\BootstrapRouteParser;
use ShieldCI\Support\ClassHierarchyIndex;

/**
 * Detects missing authentication and authorization protection.
 *
 * Checks for:
 * - Routes without authentication middleware
 * - Controllers without middleware protection
 * - Missing authorization checks
 * - Unprotected sensitive endpoints
 * - Auth::user() usage without null checks
 */
class AuthenticationAnalyzer extends AbstractFileAnalyzer
{
    use DetectsLaravelVersion;
    use MatchesProjectPaths;
    use ReadsMiddlewareConfigurator;
    use ResolvesClassNames;

    /**
     * The parameters of ApplicationBuilder::withRouting(), in order.
     */
    private const WITH_ROUTING_PARAMETERS = ['using', 'web', 'api', 'commands', 'channels', 'pages', 'health', 'apiPrefix', 'then'];

    /**
     * The router class and the classes the container aliases to the router key
     * (Application::registerCoreContainerAliases()), each resolving the same router.
     */
    private const ROUTER_ALIASES = ['Illuminate\\Routing\\Router', 'Illuminate\\Contracts\\Routing\\Registrar', 'Illuminate\\Contracts\\Routing\\BindingRegistrar'];

    /**
     * @var array<string>
     */
    private array $sensitiveControllerMethods = [
        'destroy',
        'delete',
        'update',
        'edit',
        'store',
        'create',
    ];

    /**
     * @var array<string>
     */
    private array $publicRoutes = [];

    /**
     * Cache of resolved custom middleware auth status.
     *
     * @var array<string, bool>
     */
    private array $resolvedAuthMiddleware = [];

    /**
     * Memoized middleware alias => FQCN map, parsed from bootstrap/app.php
     * (`$middleware->alias([...])`) and app/Http/Kernel.php ($middlewareAliases
     * / legacy $routeMiddleware). Null until first resolved.
     *
     * @var array<string, string>|null
     */
    private ?array $middlewareAliasMap = null;

    /**
     * Whether bootstrap/app.php builds the app with Application::configure(), whose
     * Middleware configurator registers the framework's default aliases. Null until read.
     */
    private ?bool $onApplicationBuilder = null;

    /**
     * The middleware group names route files and bootstrap/app.php define on the router,
     * which the group map does not read, and whether one is given a name that cannot be
     * read. Null until read.
     *
     * @var array{names: array<string, true>, unread: bool}|null
     */
    private ?array $routerDefinedGroups = null;

    /**
     * The groups and aliases defined under a literal name that may make a name resolve
     * otherwise than its shape says (see self::literalDefinitions()). Null until read.
     *
     * @var array{groups: array<string, true>, aliases: array<string, list<string|false>>}|null
     */
    private ?array $literalDefinitions = null;

    /**
     * Whether each middleware group read so far has a single definition nothing else may
     * change (see self::settledGroup()), by name.
     *
     * @var array<string, bool>
     */
    private array $settledGroups = [];

    /**
     * Whether any middleware group may change where the analysis does not read it (see
     * self::groupsMayChangeUnread()). Null until read.
     */
    private ?bool $groupsMayChangeUnread = null;

    /**
     * The classes any alias source maps guest to (see self::guestAliasTargets()). Null until
     * read.
     *
     * @var list<string>|null
     */
    private ?array $guestAliasTargets = null;

    /**
     * Memoized middleware group name => members map, parsed from bootstrap/app.php
     * (`$middleware->group(...)` and the calls that add to or remove from a group),
     * app/Http/Kernel.php ($middlewareGroups) and the listed providers' router calls. Null
     * until first resolved.
     *
     * @var array<string, list<string>>|null
     */
    private ?array $middlewareGroupMap = null;

    /**
     * The groups resolveMiddlewareGroups() cannot read, by name: one a replaceInGroup() call
     * or a web() or api() replace: argument targets, or a removeFromGroup() or replaceInGroup()
     * call, a web() or api() remove: argument, or a provider's router call (see
     * applyProviderMiddlewareGroups()) changes with an argument that cannot be read, each
     * mapped to no member; '*' when such a configurator call names a group that cannot be
     * read, which may be any group. Set with $middlewareGroupMap.
     *
     * @var array<string, true>
     */
    private array $unreadMiddlewareGroups = [];

    /**
     * The groups a provider sets in full after every configurator change (see
     * applyProviderMiddlewareGroups()), read as their members even while
     * $unreadMiddlewareGroups holds '*'. Set with $middlewareGroupMap.
     *
     * @var array<string, true>
     */
    private array $definedMiddlewareGroups = [];

    /**
     * Map of controller methods that are intentionally public.
     * Format: ['ControllerClass::method' => true]
     *
     * @var array<string, true>
     */
    private array $publicControllerMethods = [];

    /**
     * Route-level auth statistics per controller method.
     *
     * Format:
     * [
     *   'Controller::method' => [
     *     'total' => int,
     *     'authenticated' => int,
     *   ]
     * ]
     *
     * @var array<string, array{total: int, authenticated: int}>
     */
    private array $routeAuthStats = [];

    /**
     * Per controller method, how many of the routes reaching it carry auth middleware,
     * counted alike whether or not the route's URI is public: a public_routes entry says
     * a route may go unauthenticated, not that the auth middleware it carries is gone.
     * Read beside $routeAuthStats['total'] by the Auth::user() null check only.
     *
     * @var array<string, int>
     */
    private array $routeAuthCarried = [];

    /**
     * Controller methods a route reaches without auth for a reason other than its URI being
     * listed as public: a guest route, a route that removes auth, which strips the
     * controller's own middleware too, or a GET-only route without auth middleware. Read by
     * the Auth::user() null check only, which lets controller-level auth protect a method
     * public only through public_routes.
     *
     * @var array<string, true>
     */
    private array $routeOpenControllerMethods = [];

    /**
     * Controller methods a route reaches with auth removed at any level, which strips the
     * controller's own auth middleware too (Router::gatherRouteMiddleware()). Read by the
     * Auth::user() null check and the sensitive-method check only, each with what every such
     * route excludes, or null for one that also excludes middleware the analysis cannot read.
     *
     * @var array<string, list<list<string>|null>>
     */
    private array $routeAuthRemovedMethods = [];

    /**
     * Per-run memos of what the new controller-level and middleware-class reads compute:
     * App\ class declarations by lowercase name, whether a class extends Authenticate, and,
     * by spl_object_id() of a class declaration, whether it implements HasMiddleware and
     * the auth entries controllerAuthCovers() reads.
     *
     * @var array<string, array{Node\Stmt\Class_, array<Node>}|null>
     */
    private array $appClassMemo = [];

    /** @var array<string, bool> */
    private array $extendsAuthenticateMemo = [];

    /** @var array<int, bool> */
    private array $hasMiddlewareMemo = [];

    /** @var array<int, list<array{string, array{only?: array<string>, except?: array<string>}, bool}>> */
    private array $controllerAuthEntriesMemo = [];

    /**
     * File-level URI prefixes the framework applies when registering whole route
     * files (e.g. 'api' for routes/api.php), keyed by route file (see
     * {@see self::routeFileRelativeKey()}): one per
     * registration of the file, '' for one without a prefix, and whether they are required,
     * read from registrations that provably run, so every URL they give must be public for
     * the file's routes to be (see {@see self::resolveRouteFileBasePrefixes()}).
     *
     * @var array<string, array{prefixes: non-empty-list<string>, required: bool}>
     */
    private array $routeFileBasePrefixes = [];

    /**
     * Middleware the framework applies when registering whole route files, keyed by route
     * file (see {@see self::routeFileRelativeKey()}): what every registration of the file
     * applies, when each of them authenticates (see
     * {@see self::resolveRouteFileBaseMiddleware()}).
     *
     * @var array<string, list<string>>
     */
    private array $routeFileBaseMiddleware = [];

    /**
     * The middleware each registration of a route file gives it, keyed as above, for the files
     * $routeFileBaseMiddleware holds: each load runs its own, so the auth a file's exclusions
     * leave must survive on every one (see {@see self::authSurvivesEveryLoad()}).
     *
     * @var array<string, list<list<string>>>
     */
    private array $routeFileLoadMiddleware = [];

    /**
     * The position of the action each route registration method takes, by lowercase name
     * (Router::get() and the other verbs, match(), fallback() and addRoute()).
     */
    private const ROUTE_ACTION_POSITIONS = ['get' => 1, 'post' => 1, 'put' => 1, 'patch' => 1, 'delete' => 1, 'options' => 1, 'any' => 1, 'match' => 2, 'fallback' => 0, 'addroute' => 2];

    /**
     * The route files in subdirectories of routes/ a load that provably runs, and that the
     * analysis reads, reaches (see {@see self::resolveNestedRouteFiles()}), graded beside the
     * files directly under routes/.
     *
     * @var list<string>
     */
    private array $nestedRouteFiles = [];

    /**
     * Per FormRequest class, lowercase, the public controller methods that take it (see
     * {@see self::controllerParameterTypes()}), read once per analysis. Null until read.
     *
     * @var array<string, list<array{controllerClass: string, namespace: string, methodName: string, classNode: Node\Stmt\Class_}>>|null
     */
    private ?array $controllerParameterTypes = null;

    /**
     * Each route file's routes and groups as RouteAuthVisitor collects them, keyed by path,
     * read once per analysis.
     *
     * @var array<string, RouteAuthVisitor>
     */
    private array $routeVisitors = [];

    /**
     * The parser every route file is visited with, one per analysis, so what it reads off the
     * whole project, such as which files a require may run inside another scope, is read once.
     */
    private ?BootstrapRouteParser $routeFileParser = null;

    public function __construct(
        private AstParser $parser,
        private Config $config
    ) {}

    protected function metadata(): AnalyzerMetadata
    {
        return new AnalyzerMetadata(
            id: 'authentication-authorization',
            name: 'Authentication & Authorization Analyzer',
            description: 'Detects missing authentication and authorization protection on routes and controllers',
            category: Category::Security,
            severity: Severity::Critical,
            tags: ['authentication', 'authorization', 'security', 'middleware'],
            timeToFix: 25
        );
    }

    public function shouldRun(): bool
    {
        // Any route file not excluded, at any depth: which nested files a load reaches is
        // known only once the analysis runs
        try {
            $routeFiles = (new BootstrapRouteParser($this->getBasePath(), $this->parser))->phpFilesUnder('routes');
        } catch (\UnexpectedValueException) {
            // A directory under routes/ that cannot be opened: run when a graded file lists
            // directly under routes/, so the analysis reports it as this analyzer's error
            // instead of it escaping the whole run
            $routeFiles = null;
        }
        $hasRoutes = $routeFiles === null
            ? $this->getGradedRouteFiles() !== []
            : array_filter($routeFiles, fn (string $file): bool => ! $this->isExcludedPath($file)) !== [];

        // Check if there are any PHP files to analyze (controllers)
        $hasPhpFiles = ! empty($this->getPhpFiles());

        // Run if we have either routes or PHP files to check
        return $hasRoutes || $hasPhpFiles;
    }

    public function getSkipReason(): string
    {
        return 'No routes or controllers found to analyze';
    }

    protected function runAnalysis(): ResultInterface
    {
        // Load public routes from configuration
        $this->loadPublicRoutes();

        // Drop what an earlier analysis on this instance read, which may be of another project
        $this->resolvedAuthMiddleware = [];
        $this->middlewareAliasMap = null;
        $this->onApplicationBuilder = null;
        $this->routerDefinedGroups = null;
        $this->literalDefinitions = null;
        $this->settledGroups = [];
        $this->groupsMayChangeUnread = null;
        $this->guestAliasTargets = null;
        $this->middlewareGroupMap = null;
        $this->publicControllerMethods = [];
        $this->routeAuthStats = [];
        $this->routeAuthCarried = [];
        $this->routeOpenControllerMethods = [];
        $this->routeAuthRemovedMethods = [];
        $this->appClassMemo = [];
        $this->extendsAuthenticateMemo = [];
        $this->hasMiddlewareMemo = [];
        $this->controllerAuthEntriesMemo = [];
        $this->routeVisitors = [];
        $this->routeFileParser = null;
        $this->controllerParameterTypes = null;
        $this->nestedRouteFiles = [];

        // Resolve file-level prefixes and middleware the framework applies outside the route
        // files. One parser follows the registrations for both, as a closure importing a
        // registrar by value reads it (see BootstrapRouteParser::__construct()). Its walk gives
        // the variables it reads their values on the trees it parses, which other analyzers
        // reading a captured variable must not find, so it walks copies of the shared parser's
        // trees, which still parses each file once and logs each that does not parse
        $shared = $this->parser;
        $this->parser = new class($shared) extends AstParser
        {
            /** @var array<string, array<Node>> */
            private array $copies = [];

            public function __construct(private readonly AstParser $shared)
            {
                parent::__construct();
            }

            public function parseFile(string $filePath): array
            {
                return $this->copies[$filePath] ??= (new NodeTraverser(new CloningVisitor))->traverse($this->shared->parseFile($filePath));
            }

            public function hasFailure(string $path): bool
            {
                return $this->shared->hasFailure($path);
            }
        };
        try {
            $routeParser = new BootstrapRouteParser($this->getBasePath(), $this->parser, byValueCaptures: true);
            $this->routeFileBasePrefixes = $this->resolveRouteFileBasePrefixes($routeParser);
            $this->routeFileBaseMiddleware = $this->resolveRouteFileBaseMiddleware($routeParser);
            $this->resolveNestedRouteFiles($routeParser);
        } finally {
            // What the registrations read memoized came from those trees: read the rest afresh
            $this->parser = $shared;
            $this->resolvedAuthMiddleware = [];
            $this->appClassMemo = [];
            $this->extendsAuthenticateMemo = [];
            $this->middlewareAliasMap = null;
            $this->middlewareGroupMap = null;
        }

        $issues = [];

        // First pass: Build map of public controller methods from routes, excluded files
        // included, as their routes still run and reach the controllers graded below
        $routeFiles = $this->getRouteFiles();
        foreach ($routeFiles as $file) {
            $this->buildPublicControllerMap($file);
        }

        // Check route files
        foreach ($this->getGradedRouteFiles() as $file) {
            $this->checkRouteFile($file, $issues);
        }

        // Check controllers
        $controllers = $this->getControllerFiles();
        foreach ($controllers as $file) {
            $this->checkController($file, $issues);
        }

        // Check FormRequest classes
        $formRequests = $this->getFormRequestFiles();
        foreach ($formRequests as $file) {
            $this->checkFormRequest($file, $issues);
        }

        // Check for unsafe Auth::user() usage
        foreach ($this->getPhpFiles() as $file) {
            $this->checkUnsafeAuthUsage($file, $issues);
        }

        $summary = empty($issues)
            ? 'No authentication/authorization issues detected'
            : sprintf('Found %d potential authentication/authorization issue%s', count($issues), count($issues) === 1 ? '' : 's');

        /** @var array<Issue> $issues */
        return $this->resultBySeverity($summary, $issues);
    }

    /**
     * Load public routes from configuration.
     */
    private function loadPublicRoutes(): void
    {
        $defaultRoutes = [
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

        $configRoutes = $this->config->get(
            'shieldci.analyzers.security.authentication-authorization.public_routes', []
        );

        if (! is_array($configRoutes)) {
            $configRoutes = [];
        }

        $this->publicRoutes = array_values(array_unique(array_filter(array_merge($defaultRoutes, $configRoutes), 'is_string')));
    }

    /**
     * Determine whether a route URI is considered public.
     *
     * Matching is leading-slash insensitive and supports glob "*" wildcards
     * via fnmatch(), so a configured pattern like "/welcome/*" matches a route
     * registered as "welcome/{employee}". Patterns without wildcards fall back
     * to an exact (slash-normalized) comparison.
     */
    private function isPublicRoute(string $uri): bool
    {
        $normalizedUri = '/'.ltrim($uri, '/');

        foreach ($this->publicRoutes as $pattern) {
            $normalizedPattern = '/'.ltrim($pattern, '/');

            if ($normalizedPattern === $normalizedUri || fnmatch($normalizedPattern, $normalizedUri)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Determine whether a collected route is public through its URI candidates (full
     * composed path, AST-visible composition, own declared segment), one list per URL it is
     * served at, one per registration of its file: each URL must match when the URLs are
     * required (see {@see self::resolveRouteFileBasePrefixes()}), any one otherwise.
     *
     * @param  array{uri: string, match_uris: list<list<string>>, http_methods: list<string>, controller: string|null, action: string|null, is_closure: bool, middleware: list<string>, unregistered_middleware: list<string>, direct_remove: list<string>, action_remove: list<string>, removed: list<string>, middleware_before_direct: list<string>, removed_before_direct: list<string>, opaque_removals: bool, line: int, every_url: bool, resource_actions: list<string>, registration: int}  $route
     */
    private function isRoutePublic(array $route): bool
    {
        foreach ($route['match_uris'] as $candidates) {
            $matches = array_filter($candidates, $this->isPublicRoute(...)) !== [];
            if ($matches !== $route['every_url']) {
                return $matches;
            }
        }

        return $route['every_url'];
    }

    /**
     * Resolve file-level URI prefixes the framework applies when registering
     * whole route files, keyed by route file (see {@see self::routeFileRelativeKey()}),
     * one per registration. A file in a subdirectory of routes/ that is graded takes its
     * prefixes from the loads reaching it instead (see {@see self::resolveNestedRouteFiles()}).
     *
     * - the registrations the route parser follows (see
     *   {@see self::extractFollowedRoutePrefixes()}): those that provably run give a file
     *   its required URLs, every one of which must be public for its routes to be; when it
     *   has none, the others give it optional URLs, any one of which suffices
     * - for a file those leave unmapped, optional URLs from best-effort literal discovery:
     *   bootstrap/app.php (Laravel 11+) withRouting(api: ..., apiPrefix: ...), and
     *   registrar chains inside its then: callback, read as below;
     *   app/Providers/RouteServiceProvider.php (Laravel 9/10) registrar chains
     *   ending ->group(base_path('routes/X.php')) or a list of such files,
     *   including custom route files
     * - convention fallback: routes/api.php → 'api', when nothing above maps it
     *
     * @return array<string, array{prefixes: non-empty-list<string>, required: bool}>
     */
    private function resolveRouteFileBasePrefixes(BootstrapRouteParser $routeParser): array
    {
        $map = [];
        foreach ($this->extractFollowedRoutePrefixes($routeParser) as $basename => $prefixes) {
            $list = $prefixes['required'] !== [] ? $prefixes['required'] : $prefixes['optional'];
            if ($list !== []) {
                $map[$basename] = ['prefixes' => $list, 'required' => $prefixes['required'] !== []];
            }
        }

        $bootstrap = $this->buildPath('bootstrap/app.php');
        $literal = $this->extractBootstrapRoutePrefixes($bootstrap);
        $registered = [
            $this->extractBootstrapThenRoutePrefixes($bootstrap),
            $this->extractProviderRoutePrefixes($this->buildPath('app/Providers/RouteServiceProvider.php')),
        ];
        foreach ($registered as $prefixes) {
            foreach ($prefixes as $basename => $list) {
                $literal[$basename] = array_values(array_unique([...$literal[$basename] ?? [], ...$list]));
            }
        }

        foreach ($literal as $basename => $prefixes) {
            $map[$basename] ??= ['prefixes' => $prefixes, 'required' => false];
        }
        $map['api.php'] ??= ['prefixes' => ['api'], 'required' => false];

        return $map;
    }

    /**
     * Extract the api route file and its prefix from bootstrap/app.php's
     * withRouting(...) call (Laravel 11+). An api file registered without an
     * explicit apiPrefix gets the framework default 'api'.
     *
     * @return array<string, non-empty-list<string>>
     */
    private function extractBootstrapRoutePrefixes(string $file): array
    {
        if (! is_file($file)) {
            return [];
        }

        $ast = $this->parser->parseFile($file);
        if (empty($ast)) {
            return [];
        }

        foreach ($this->parser->findMethodCalls($ast, 'withRouting') as $call) {
            if (! ($call instanceof Node\Expr\MethodCall)) {
                continue;
            }

            $apiFile = null;
            $apiPrefix = null;

            foreach ($call->args as $arg) {
                if (! ($arg instanceof Node\Arg) || $arg->name === null) {
                    continue;
                }

                if ($arg->name->toString() === 'api') {
                    $apiFile = $this->extractRouteFileKey($arg->value);
                } elseif ($arg->name->toString() === 'apiPrefix' && $arg->value instanceof Node\Scalar\String_) {
                    $apiPrefix = trim($arg->value->value, '/');
                }
            }

            if ($apiFile !== null) {
                return [$apiFile => [$apiPrefix ?? 'api']];
            }
        }

        return [];
    }

    /**
     * Extract a route file's key from a withRouting file argument (see
     * {@see self::routesRelativeName()}): a string literal or a __DIR__.'/../routes/api.php'
     * style concat.
     */
    private function extractRouteFileKey(Node\Expr $expr): ?string
    {
        if ($expr instanceof Node\Scalar\String_) {
            $path = $expr->value;
        } elseif ($expr instanceof Node\Expr\BinaryOp\Concat && $expr->right instanceof Node\Scalar\String_) {
            $path = $expr->right->value;
        } else {
            return null;
        }

        return str_ends_with($path, '.php') ? $this->routesRelativeName($path) : null;
    }

    /**
     * Extract per-file prefixes from registrar chains inside bootstrap/app.php's
     * withRouting(then: ...) callback (Laravel 11+), read as
     * {@see self::extractGroupRoutePrefixes()} reads them.
     *
     * @return array<string, non-empty-list<string>>
     */
    private function extractBootstrapThenRoutePrefixes(string $file): array
    {
        if (! is_file($file)) {
            return [];
        }

        $ast = $this->parser->parseFile($file);
        if (empty($ast)) {
            return [];
        }

        $callbacks = [];
        foreach ($this->parser->findMethodCalls($ast, 'withRouting') as $call) {
            if (! ($call instanceof Node\Expr\MethodCall)) {
                continue;
            }

            foreach ($call->args as $arg) {
                if ($arg instanceof Node\Arg
                    && $arg->name !== null
                    && $arg->name->toString() === 'then'
                    && ($arg->value instanceof Node\Expr\Closure || $arg->value instanceof Node\Expr\ArrowFunction)) {
                    $callbacks[] = $arg->value;
                }
            }
        }

        return $this->extractGroupRoutePrefixes($callbacks);
    }

    /**
     * Extract per-file prefixes from RouteServiceProvider registrations, read as
     * {@see self::extractGroupRoutePrefixes()} reads them.
     *
     * @return array<string, non-empty-list<string>>
     */
    private function extractProviderRoutePrefixes(string $file): array
    {
        if (! is_file($file)) {
            return [];
        }

        $ast = $this->parser->parseFile($file);
        if (empty($ast)) {
            return [];
        }

        return $this->extractGroupRoutePrefixes($ast);
    }

    /**
     * Extract per-file prefixes from registrar chains under the given nodes:
     * chains ending ->group(base_path('routes/X.php')) or a list of such files,
     * lifting prefix('...') from the same chain onto every file, each prefix a file is
     * given kept. A chain without a readable prefix gives none.
     *
     * @param  array<Node>  $nodes
     * @return array<string, non-empty-list<string>>
     */
    private function extractGroupRoutePrefixes(array $nodes): array
    {
        $map = [];
        $routeParser = new BootstrapRouteParser($this->getBasePath(), $this->parser);

        foreach ($this->parser->findMethodCalls($nodes, 'group') as $call) {
            if (! ($call instanceof Node\Expr\MethodCall)) {
                continue;
            }

            $prefix = $this->extractPrefixFromRegistrarChain($call);
            if ($prefix === '') {
                continue;
            }

            foreach ($routeParser->groupRoutes($call->args) as $entry) {
                $key = $this->extractBasePathRouteFile($entry);
                if ($key !== null && ! in_array($prefix, $map[$key] ?? [], true)) {
                    $map[$key][] = $prefix;
                }
            }
        }

        return $map;
    }

    /**
     * Extract a route file's key from a base_path('routes/X.php') argument (see
     * {@see self::routesRelativeName()}).
     */
    private function extractBasePathRouteFile(?Node\Expr $expr): ?string
    {
        if (! ($expr instanceof Node\Expr\FuncCall)
            || ! ($expr->name instanceof Node\Name)
            || $expr->name->toString() !== 'base_path') {
            return null;
        }

        $arg = $expr->args[0]->value ?? null;
        if (! ($arg instanceof Node\Scalar\String_) || ! str_ends_with($arg->value, '.php')) {
            return null;
        }

        return $this->routesRelativeName($arg->value);
    }

    /**
     * Lift the prefix('...') value from a route registrar chain ending in
     * ->group(...). Mirrors RouteAuthVisitor::extractGroupPrefix() for
     * provider-level route file registrations.
     */
    private function extractPrefixFromRegistrarChain(Node\Expr\MethodCall $groupCall): string
    {
        $current = $groupCall->var;

        while ($current instanceof Node\Expr\MethodCall) {
            if ($current->name instanceof Node\Identifier
                && $current->name->toLowerString() === 'prefix'
                && ($arg = $current->args[0]->value ?? null) instanceof Node\Scalar\String_) {
                return trim($arg->value, '/');
            }
            $current = $current->var;
        }

        if ($current instanceof Node\Expr\StaticCall
            && $current->name instanceof Node\Identifier
            && $current->name->toLowerString() === 'prefix'
            && ($arg = $current->args[0]->value ?? null) instanceof Node\Scalar\String_) {
            return trim($arg->value, '/');
        }

        return '';
    }

    /**
     * Per-file prefixes from the registrations the route parser follows, as csrf-protection
     * and login-throttling read them (see BootstrapRouteParser::getExternalRouteFileLoads()):
     * route files loaded by a group on the router, as a path argument, a list of them or a
     * variable holding them, or require'd inside a group's closure, in bootstrap/app.php and
     * every file under app/Providers/, with a variable holding a registrar followed to the
     * calls that built it. A file takes the prefixes of the groups loading it, composed as
     * Laravel composes them (see {@see self::composeGroupPrefixes()}), '' when they set none.
     *
     * Required: the registrations that provably run, those inside the routing callback
     * bootstrap/app.php's withRouting() runs (see {@see self::withRoutingCallback()}), the
     * web: and api: files it registers (see
     * {@see self::extractFollowedWithRoutingPrefixes()}), and those a provider Laravel
     * provably registers runs (see {@see self::registeredProviderCalls()}). Optional: those
     * in any other service provider under app/Providers/, in its boot(), register() or map(),
     * or a method of the same class they call (see {@see self::providerRegistrationCalls()}),
     * which Laravel runs only if something registers the provider.
     *
     * Only a file directly under routes/ is recorded: a nested file is read by
     * {@see self::resolveNestedRouteFiles()}.
     *
     * A file registered several times keeps the prefix of each registration, as Laravel
     * serves its routes at each URL whatever order it registers them in. A registration
     * whose prefix cannot be read adds none.
     *
     * @return array<string, array{required: list<string>, optional: list<string>}>
     */
    private function extractFollowedRoutePrefixes(BootstrapRouteParser $routeParser): array
    {
        $routesDir = realpath($this->buildPath('routes'));
        if ($routesDir === false) {
            return [];
        }
        $routesDir = str_replace('\\', '/', $routesDir);

        // The walk annotates the parser's cached trees, so it runs before bootstrap/app.php is read
        $loads = $routeParser->getExternalRouteFileLoads();

        $bootstrap = $this->getBasePath().'/bootstrap/app.php';
        $ast = is_file($bootstrap) ? $this->parser->parseFile($bootstrap) : [];

        $map = [];
        $registrationCalls = [$bootstrap => []];
        foreach ($this->parser->findMethodCalls($ast, 'withRouting') as $call) {
            if (! ($call instanceof Node\Expr\MethodCall)) {
                continue;
            }

            foreach ($this->extractFollowedWithRoutingPrefixes($call) as $basename => $prefixes) {
                $map[$basename]['required'] = [...$map[$basename]['required'] ?? [], ...$prefixes];
            }

            $callback = $this->withRoutingCallback($call);
            if ($callback !== null) {
                $registrationCalls[$bootstrap] += $this->callIds([$callback]);
            }
        }

        $registered = null;
        foreach ($loads as $load) {
            $calls = $load['calls'];
            if ($calls === [] || $this->normalizedDirname($load['file']) !== $routesDir) {
                continue;
            }

            $source = $load['source'];
            $id = spl_object_id($calls[0]);
            if ($source === $bootstrap) {
                $kind = isset($registrationCalls[$bootstrap][$id]) ? 'required' : null;
            } else {
                $registered ??= $this->registeredProviderCalls();
                $registrationCalls[$source] ??= $this->providerRegistrationCalls($source);
                $kind = isset($registered[$id]) ? 'required' : (isset($registrationCalls[$source][$id]) ? 'optional' : null);
            }

            $prefix = $kind !== null ? $this->composeGroupPrefixes($routeParser, $calls, '') : null;
            if ($kind !== null && $prefix !== null) {
                $map[basename($load['file'])][$kind][] = $prefix;
            }
        }

        return array_map(fn (array $prefixes): array => [
            'required' => array_values(array_unique($prefixes['required'] ?? [])),
            'optional' => array_values(array_unique($prefixes['optional'] ?? [])),
        ], $map);
    }

    /**
     * Per-file middleware from the registrations of the route files directly under routes/,
     * keyed by basename (a nested file's is read by {@see self::resolveNestedRouteFiles()}):
     * when each registration of a file authenticates, as Laravel runs the file's routes under
     * each registration's, the middleware every one of them gives it, with
     * the middleware each authenticates by, each registration's own list kept apart in
     * $routeFileLoadMiddleware.
     *
     * A file's registrations are those the route parser follows (see
     * {@see self::extractFollowedRoutePrefixes()}), each giving what its groups would give
     * routes inside them (see RouteAuthVisitor::registrationMiddleware()), and the files
     * withRouting() names: its web: and api: files, under the web and api groups, and its
     * commands: and channels: files, under none. A file another route file loads whenever it
     * runs, as one of its statements or in its group callbacks, takes, per registration of
     * the loading file, what it gives with what the groups give (see
     * {@see self::runningRouteFileLoads()}). A file gets nothing when one of
     * them gives no authentication or cannot be read, when another route file loads it any
     * other way, or when a group call or a require the walk does not follow may load it; and
     * no file gets anything when
     * a withRouting() file argument, or the path a require in a route file, bootstrap/app.php
     * or a provider loads, cannot be read.
     *
     * @return array<string, list<string>>
     */
    private function resolveRouteFileBaseMiddleware(BootstrapRouteParser $routeParser): array
    {
        $this->routeFileLoadMiddleware = [];
        $routesDir = realpath($this->buildPath('routes'));
        if ($routesDir === false) {
            return [];
        }
        $routesDir = str_replace('\\', '/', $routesDir);

        // Each registration of a file, as the middleware it gives, null when it cannot be read
        $registrations = [];
        // Whether each load of a file runs it with $router the router: a group given its path,
        // which RouteFileRegistrar requires with $router set to it, or a require in a group
        // callback taking the router (see self::requiredWithRouter()); any other require
        // shares a scope whose $router may hold anything
        $byRegistrar = [];
        $isGroupPath = fn (Node $node): bool => ($node instanceof Node\Expr\MethodCall || $node instanceof Node\Expr\StaticCall)
            && $node->name instanceof Node\Identifier && $node->name->toLowerString() === 'group';
        $followed = [];
        $reader = new RouteAuthVisitor($routeParser, [], readsCanAttribute: $this->isLaravel11OrNewer());
        foreach ($routeParser->getExternalRouteFileLoads() as $load) {
            foreach ($load['calls'] as $call) {
                $followed[spl_object_id($call)] = true;
            }
            if ($this->normalizedDirname($load['file']) === $routesDir) {
                $registrations[$this->routeFileKey($load['file'])][] = $this->registrationMiddleware($reader, $load['calls']);
                $byRegistrar[$this->routeFileKey($load['file'])][] = $isGroupPath($load['node']) || $this->requiredWithRouter($routeParser, $reader, $load);
            }
        }

        $bootstrap = $this->getBasePath().'/bootstrap/app.php';
        $ast = is_file($bootstrap) ? $this->parser->parseFile($bootstrap) : [];
        foreach ($this->parser->findMethodCalls($ast, 'withRouting') as $call) {
            // web: and api: files are registered as groups given their paths; commands: and
            // channels: files are required
            foreach (['web' => ['web'], 'api' => ['api'], 'commands' => [], 'channels' => []] as $name => $middleware) {
                $files = $call instanceof Node\Expr\MethodCall ? $this->withRoutingArgument($call, $name) : null;
                if ($files === null) {
                    continue;
                }
                if (! $this->routeFileArgumentReadable($files)) {
                    return [];
                }
                foreach ($this->extractRouteFileBasenames($files) as $basename) {
                    $registrations[$this->routeFileKey($this->buildPath('routes/'.$basename))][] = ['add' => $middleware, 'remove' => []];
                    $byRegistrar[$this->routeFileKey($this->buildPath('routes/'.$basename))][] = $middleware !== [];
                }
            }
        }

        // The other loads: by a route file, a provider outside app/Providers/ the application
        // lists, or another file under app/ that may name the router; and any such load, in
        // any of these files, whose path cannot be read. A file the analysis reads nowhere
        // else is parsed apart, so the shared parser neither keeps it nor logs it when it does
        // not parse; one it reads is read by the path it reads it by
        $apart = new AstParser;
        $apartRouteParser = new BootstrapRouteParser($this->getBasePath(), $apart, byValueCaptures: true);
        $walked = array_fill_keys([$bootstrap, ...$routeParser->phpFilesUnder('app/Providers')], true);
        $routeFiles = array_fill_keys($routeParser->phpFilesUnder('routes'), true);
        $listed = $this->listedProviderFiles($apart);
        if ($listed === null) {
            return [];
        }
        // The loads route files make that run whenever they do: the loading file's key, the
        // loaded one's, the reader and group calls to read them with, the calls made on the
        // router in group callbacks and on the file's own $router, and whether the load needs
        // the loading file registered
        $running = [];
        // The same loads as the loading file's key, the loaded one's and the prefix the groups
        // enclosing the load give, null when one cannot be read
        $prefixLoads = [];
        $providers = array_fill_keys(array_diff($listed, array_keys($walked)), true);
        $analyzed = [];
        foreach ($this->getPhpFiles() as $file) {
            $analyzed[realpath($file) ?: $file] = $file;
        }
        // Laravel requires each config file when it boots
        $sources = array_values(array_unique([...array_keys($routeFiles), ...array_keys($walked), ...array_keys($providers), ...$routeParser->phpFilesUnder('app'), ...$routeParser->phpFilesUnder('config')]));
        // A provider a read provider registers is read as a listed one, appended as found
        for ($index = 0; $index < count($sources); $index++) {
            $source = $sources[$index];
            $routeFile = isset($routeFiles[$source]);
            if (! $routeFile && ! $this->mayLoadRouteFiles($source, isset($walked[$source]) || isset($providers[$source]))) {
                continue;
            }
            // Laravel reads route files directly under routes/, and the walk bootstrap/app.php
            // and app/Providers/
            $read = isset($walked[$source]) || ($routeFile && $this->normalizedDirname($source) === $routesDir);
            $path = $read ? $source : ($analyzed[realpath($source) ?: $source] ?? null);
            [$parser, $sourceRouteParser, $path] = $path !== null ? [$this->parser, $routeParser, $path] : [$apart, $apartRouteParser, $source];
            $tree = is_file($path) ? $parser->parseFile($path) : [];
            if ($parser->hasFailure($path)) {
                return [];
            }

            $registered = $this->registeredProviderNames($tree);
            $registeredFiles = $registered !== null ? $this->providerFiles($registered, $apart) : null;
            if ($registeredFiles === null) {
                return [];
            }
            foreach ($registeredFiles as $file) {
                if (! isset($walked[$file]) && ! isset($providers[$file])) {
                    $providers[$file] = true;
                    $sources[] = $file;
                }
            }

            $walk = $sourceRouteParser->routeFileWalk($path);
            $loads = isset($walked[$source]) ? [] : [...$walk['loads'], ...$walk['routesFrom']];
            $sourceReader = $sourceRouteParser === $routeParser ? $reader : new RouteAuthVisitor($sourceRouteParser, [], readsCanAttribute: $this->isLaravel11OrNewer());
            $unfollowed = $this->unfollowedRouteFileLoads($sourceRouteParser, $sourceReader, $tree, $walk, dirname($path), $source === $bootstrap);
            if ($unfollowed === null) {
                return [];
            }
            // A load that runs whenever a route file Laravel reads runs, in its group callbacks or
            // as one of its own statements, takes the middleware of the groups enclosing it
            $found = $routeFile && $this->normalizedDirname(realpath($source) ?: $source) === $routesDir
                ? $this->runningRouteFileLoads($sourceRouteParser, $sourceReader, $tree, $walk, dirname($path))
                : ['callbacks' => [], 'statements' => [], 'routers' => [], 'fileRouters' => []];
            foreach ($loads as $load) {
                if ($this->normalizedDirname($load['file']) !== $routesDir) {
                    continue;
                }
                $byRegistrar[$this->routeFileKey($load['file'])][] = $isGroupPath($load['node']) || $this->requiredWithRouter($sourceRouteParser, $sourceReader, $load);
                $signature = $load['file'].'|'.implode(',', array_map(spl_object_id(...), $load['calls']));
                foreach (['callbacks' => false, 'statements' => true] as $kind => $needsLoader) {
                    if (($found[$kind][$signature] ?? 0) > 0) {
                        $found[$kind][$signature]--;
                        $running[] = [$this->routeFileKey($source), $this->routeFileKey($load['file']), $sourceReader, $load['calls'], $found['routers'], $found['fileRouters'], $needsLoader];
                        $prefixLoads[] = [$this->routeFileKey($source), $this->routeFileKey($load['file']), $this->composeGroupPrefixes($sourceRouteParser, $load['calls'], '')];

                        continue 2;
                    }
                }
                $registrations[$this->routeFileKey($load['file'])][] = isset($providers[$source]) ? $this->registrationMiddleware($sourceReader, $load['calls']) : null;
            }
            foreach ($unfollowed as $file) {
                if ($this->normalizedDirname($file) === $routesDir) {
                    $registrations[$this->routeFileKey($file)][] = null;
                    $byRegistrar[$this->routeFileKey($file)][] = false;
                }
            }
        }

        // A route file's own $router is the router only when every load of it runs it so
        $groupLoads = [];
        foreach ($running as [$from, $to, $loadReader, $calls, $routers, $fileRouters, $needsLoader]) {
            $registrar = isset($byRegistrar[$from]) && ! in_array(false, $byRegistrar[$from], true);
            $groupLoads[] = [$from, $to, $this->registrationMiddleware($loadReader, $calls, $registrar ? $routers + $fileRouters : $routers), $needsLoader];
        }

        $loaded = array_fill_keys(array_column($groupLoads, 1), true);
        $memo = [];
        foreach (array_keys($loaded) as $key) {
            $registrations[$key] = $this->groupLoadMiddleware($registrations, $groupLoads, $loaded, $key, [], $memo)[0];
        }

        $map = [];
        foreach ($registrations as $basename => $layers) {
            $base = $this->authenticatingBase($layers);
            if ($base !== null) {
                [$map[$basename], $this->routeFileLoadMiddleware[$basename]] = $base;
            }
        }

        // The loaded files take the prefixes of those loads too, where they take their middleware.
        // Their routes are served at each URL those loads give, unprefixed ones included, beside
        // any their own registrations may give, so each of them must be public for a route to be
        $prefixes = [];
        $memo = [];
        foreach (array_unique(array_column($prefixLoads, 1)) as $key) {
            $prefixes[$key] = $this->groupLoadPrefixes($prefixLoads, $key, [], $memo)[0];
        }
        foreach ($prefixes as $key => $list) {
            if ($list !== []) {
                $this->routeFileBasePrefixes[$key] = ['prefixes' => array_values(array_unique([...$this->routeFileBasePrefixes[$key]['prefixes'] ?? [], ...$list])), 'required' => true];
            }
        }

        return $map;
    }

    /**
     * The prefixes a route file other route files load is served under: those its own
     * registrations that provably run give it (see {@see self::resolveRouteFileBasePrefixes()}),
     * and for each such load, each prefix of the loading file, read the same way, with the
     * prefix of the groups enclosing the load appended, as RouteGroup::formatPrefix() appends
     * them, one that cannot be read appending none. A loading file given none that way, such as
     * one only the routes/api.php convention gives a prefix, is served under none; a load
     * back into a file being read, which require_once skips, adds none. Empty when the file
     * is given none. A file's are read once, unless reading them skipped such a load back,
     * as they then depend on where the read started (see {@see self::groupLoadMiddleware()}).
     *
     * @param  list<array{string, string, string|null}>  $prefixLoads  The loading file, the loaded one, and the prefix the groups enclosing the load give
     * @param  list<string>  $reading  The files whose prefixes are being read
     * @param  array<string, list<string>>  $memo  The prefixes read once, by file
     * @return array{list<string>, bool} The prefixes, and whether reading them skipped a load back
     */
    private function groupLoadPrefixes(array $prefixLoads, string $key, array $reading, array &$memo): array
    {
        if (isset($memo[$key])) {
            return [$memo[$key], false];
        }

        $own = $this->routeFileBasePrefixes[$key] ?? null;
        $found = $own !== null && $own['required'] ? $own['prefixes'] : [];
        $skipped = false;
        $reading[] = $key;
        foreach ($prefixLoads as [$from, $to, $prefix]) {
            if ($to !== $key) {
                continue;
            }
            // A prefix that cannot be read is read as none, as an inline group's is, so the
            // route must still be public at every URL the other loads give
            $prefix ??= '';
            if (in_array($from, $reading, true)) {
                $skipped = true;

                continue;
            }
            [$outers, $outerSkipped] = $this->groupLoadPrefixes($prefixLoads, $from, $reading, $memo);
            $skipped = $skipped || $outerSkipped;
            foreach ($outers ?: [''] as $outer) {
                $found[] = trim(trim($outer, '/').'/'.$prefix, '/');
            }
        }
        $found = array_values(array_unique($found));
        if (! $skipped) {
            $memo[$key] = $found;
        }

        return [$found, $skipped];
    }

    /**
     * The middleware a route file's registrations give it when every one of them
     * authenticates: the middleware they share, with what each authenticates by, such as
     * auth:web under one and auth:sanctum under another, which the file's exclusions may
     * leave in place where they take out what is shared; and the middleware each gives.
     * Null when there are none, or one cannot be read, excludes auth in any form or does not
     * authenticate.
     *
     * @param  list<array{add: list<string>, remove: list<string>}|null>  $layers
     * @return array{list<string>, list<list<string>>}|null
     */
    private function authenticatingBase(array $layers): ?array
    {
        $shared = null;
        $authenticating = [];
        $loads = [];
        foreach ($layers as $layer) {
            if ($layer === null || $this->removesAuthInAnyForm($layer['remove']) || ! $this->isRouteMiddlewareAuthenticated($layer['add'], $layer['remove'])) {
                return null;
            }
            $shared = $shared === null ? $layer['add'] : array_values(array_intersect($shared, $layer['add']));
            $loads[] = $layer['add'];
            foreach ($layer['add'] as $middleware) {
                if ($this->isRouteMiddlewareAuthenticated([$middleware], $layer['remove'])) {
                    $authenticating[] = $middleware;
                }
            }
        }

        return $shared !== null ? [array_values(array_unique([...$shared, ...$authenticating])), $loads] : null;
    }

    /**
     * Grade the route files in subdirectories of routes/ that a load the analysis reads, and
     * that provably runs, reaches, under the prefixes and middleware those loads give. A load
     * is read from:
     *
     * - bootstrap/app.php, through the withRouting() of the chain it returns (see
     *   {@see self::returnedBuilderCalls()}): the web: and api: files it registers, at any
     *   depth under routes/, under web and api,
     *   unless it runs a using: callback in place of its own, and the loads among the
     *   statements of the routing callback it runs (see {@see self::withRoutingCallback()})
     * - each App\ service provider the application lists (see {@see self::listedProviders()})
     *   that directly extends the framework's ServiceProvider or RouteServiceProvider,
     *   implements no interface, uses no trait and does not override isDeferred(), so it is
     *   not deferred, those bootstrap/providers.php lists only when withProviders() does not
     *   turn it off: the loads among the statements of its own boot() and, in a
     *   RouteServiceProvider declaring none of register(), loadRoutes() and routes(), of the
     *   callback the one $this->routes() call of boot(), as a statement of it, is handed
     * - each route file: the loads among its own statements
     *
     * each read as {@see self::runningLoads()} reads them: a group given the file's path, or a
     * require or include, as one of the statements or in the callback of such a group, before
     * any statement that may leave the body (see {@see self::mayLeave()}). A load in a route
     * file gives the loaded file each registration of the loading one, composed with the
     * groups enclosing it (see {@see self::reachingRegistrations()}). A require_once or
     * include_once gives nothing, as it runs only where the file is first loaded, which may be
     * a load the analysis does not read.
     *
     * A nested file is graded only when such a load reaches it and every one that does gives
     * middleware and a prefix the analysis reads; its routes register where it declares them,
     * as it declares no function or class and keeps no closure registering routes anywhere
     * but in a group() call (see {@see self::registersRoutesThroughOtherCalls()}); and, when a
     * require or include reaches it, it reads no variable it does not bind itself (see
     * {@see self::readsUnboundVariables()}) and writes out all its middleware (see
     * {@see self::middlewareWrittenOut()}), as such a load shares the loading scope. It is
     * then graded as a file directly under routes/ given the same registrations is. A nested
     * file no such load reaches is not read. Its prefixes are those of its loads, each URL they give required.
     */
    private function resolveNestedRouteFiles(BootstrapRouteParser $routeParser): void
    {
        $routesDir = realpath($this->buildPath('routes'));
        if ($routesDir === false) {
            return;
        }
        $routesDir = str_replace('\\', '/', $routesDir);
        $normalized = fn (string $path): string => str_replace('\\', '/', realpath($path) ?: $path);
        $routeFiles = $routeParser->phpFilesUnder('routes');
        // A file is nested by the path it is listed under, wherever a symbolic link leads
        $listedNested = fn (string $path): bool => str_contains($this->routeFileRelativeKey($path), '/');
        $nested = array_values(array_filter($routeFiles, $listedNested));
        if ($nested === []) {
            return;
        }
        sort($nested);

        $reader = new RouteAuthVisitor($routeParser, [], readsCanAttribute: $this->isLaravel11OrNewer());
        // Each load of a file: the route file making it, null for bootstrap/app.php or a
        // provider, and the middleware and prefix the groups enclosing it give. A require_once
        // or include_once runs only where the file is first loaded, which may be a load the
        // analysis does not read, so it gives nothing
        $edges = [];
        $add = function (?string $from, array $found, BootstrapRouteParser $parser, RouteAuthVisitor $visitor) use (&$edges): void {
            foreach ($found['loads'] as $load) {
                if ($load['once']) {
                    continue;
                }
                $readable = array_filter($load['calls'], fn (Node\Expr\MethodCall|Node\Expr\StaticCall $call): bool => ! $visitor->addedMiddlewareReadable($call) || ! $visitor->registrarChainKnown($call)) === [];
                $edges[$load['file']][] = [
                    'from' => $from,
                    'middleware' => $readable ? $this->registrationMiddleware($visitor, $load['calls'], $found['routers']) : null,
                    'prefix' => $this->composeGroupPrefixes($parser, $load['calls'], ''),
                    'include' => $load['include'],
                ];
            }
        };
        $bootstrap = $this->getBasePath().'/bootstrap/app.php';
        $tree = is_file($bootstrap) ? $this->parser->parseFile($bootstrap) : [];
        // Each withRouting() call replaces the routing callback the one before set, so only the
        // last runs
        foreach (array_slice($this->returnedBuilderCalls($tree, 'withRouting'), -1) as $call) {
            $then = $this->withRoutingArgument($call, 'then');
            $using = $this->withRoutingArgument($call, 'using');
            // Beside a using: callback, Laravel registers web: and api: only when then: is
            // callable when it runs, as only a closure literal surely is
            $thenCallback = $then !== null ? BootstrapRouteParser::heldValue($then) : null;
            $builds = $thenCallback instanceof Node\Expr\Closure || $thenCallback instanceof Node\Expr\ArrowFunction || $using === null || $this->isNullLiteral($using);
            $apiPrefix = $this->withRoutingArgument($call, 'apiPrefix');
            $apiPrefix = $apiPrefix !== null ? BootstrapRouteParser::heldValue($apiPrefix) : new Node\Scalar\String_('api');
            foreach (['web' => ['web'], 'api' => ['api'], 'commands' => [], 'channels' => []] as $name => $middleware) {
                $files = $this->withRoutingArgument($call, $name);
                if ($files === null) {
                    continue;
                }
                // Each file it names, resolved as the route parser resolves a group's path
                $held = BootstrapRouteParser::heldValue($files);
                $files = [];
                foreach ($held instanceof Node\Expr\Array_ ? $held->items : [$held] as $entry) {
                    $entry = $entry instanceof Node\Expr\ArrayItem ? ($entry->unpack ? null : BootstrapRouteParser::heldValue($entry->value)) : $entry;
                    $file = $entry instanceof Node\Expr ? $routeParser->groupRouteFile($entry, dirname($bootstrap)) : null;
                    if ($file !== null) {
                        $files[] = $file;
                    }
                }
                if (! $builds || $middleware === []) {
                    continue;
                }
                $prefix = $name === 'web' ? '' : ($apiPrefix instanceof Node\Scalar\String_ ? trim($apiPrefix->value, '/') : null);
                foreach ($files as $file) {
                    $edges[$file][] = ['from' => null, 'middleware' => ['add' => $middleware, 'remove' => []], 'prefix' => $prefix, 'include' => false];
                }
            }
            $callback = $this->withRoutingCallback($call);
            if ($callback !== null) {
                $body = $callback instanceof Node\Expr\ArrowFunction ? [$callback->expr] : $callback->stmts;
                $add(null, $this->runningLoads($routeParser, $reader, $tree, $body, $routeParser->routeFileWalk($bootstrap), dirname($bootstrap), true), $routeParser, $reader);
            }
        }

        // bootstrap/providers.php is read only when no withProviders() call turns it off
        $listed = $this->listedProvidersBySource();
        foreach ($this->parser->findMethodCalls($tree, 'withProviders') as $call) {
            $argument = $call instanceof Node\Expr\MethodCall ? $this->callArgument($call, 1, 'withBootstrapProviders') : null;
            if ($argument !== null && ! ($argument instanceof Node\Expr\ConstFetch && $argument->name->toLowerString() === 'true')) {
                $listed['bootstrap'] = [];
            }
        }
        $seen = [];
        foreach ([...$listed['bootstrap'], ...$listed['config'], ...$listed['with']] as $provider) {
            $file = $this->getBasePath().'/app/'.str_replace('\\', '/', substr($provider, 4)).'.php';
            if (isset($seen[strtolower($provider)]) || ! str_starts_with(strtolower($provider), 'app\\') || ! is_file($file)) {
                continue;
            }
            $seen[strtolower($provider)] = true;
            $found = $this->appClass($provider);
            $boot = $found !== null ? $found[0]->getMethod('boot') : null;
            if ($found === null || $boot === null) {
                continue;
            }
            [$class, $tree] = $found;
            // A deferred provider boots only when something resolves what it provides, and
            // ServiceProvider::isDeferred() reads any DeferrableProvider, however it gets there:
            // only a provider extending the framework's own, implementing nothing, using no
            // trait, which may declare isDeferred(), and keeping isDeferred() as it is, is known
            // to boot
            $parent = $class->extends !== null ? strtolower($this->resolvedName($class->extends)) : '';
            $traits = array_filter($class->stmts, fn (Node\Stmt $statement): bool => $statement instanceof Node\Stmt\TraitUse);
            if (! in_array($parent, ['illuminate\\support\\serviceprovider', 'illuminate\\foundation\\support\\providers\\routeserviceprovider'], true)
                || $class->implements !== [] || $traits !== [] || $class->getMethod('isDeferred') !== null) {
                continue;
            }
            // RouteServiceProvider::register() runs the routes() callback through loadRoutes(),
            // so only one routes() call, in a class overriding none of the three, is read
            $routesCalls = array_filter($this->parser->findMethodCalls([$boot], 'routes'), fn (Node $call): bool => $call instanceof Node\Expr\MethodCall
                && $call->var instanceof Node\Expr\Variable && $call->var->name === 'this');
            $readsRoutes = str_ends_with($parent, 'routeserviceprovider') && count($routesCalls) === 1
                && $class->getMethod('register') === null && $class->getMethod('loadRoutes') === null && $class->getMethod('routes') === null;
            $bodies = [$boot->stmts ?? []];
            foreach ($readsRoutes ? $boot->stmts ?? [] : [] as $statement) {
                if ($this->mayLeave($statement)) {
                    break;
                }
                $routes = $statement instanceof Node\Stmt\Expression ? $statement->expr : null;
                $callback = $routes instanceof Node\Expr\MethodCall && $routes->var instanceof Node\Expr\Variable && $routes->var->name === 'this'
                    && $routes->name instanceof Node\Identifier && $routes->name->toLowerString() === 'routes'
                    ? ($routes->getArgs()[0] ?? null)?->value : null;
                if ($callback instanceof Node\Expr\Closure) {
                    $bodies[] = $callback->stmts;
                } elseif ($callback instanceof Node\Expr\ArrowFunction) {
                    $bodies[] = [$callback->expr];
                }
            }
            $walk = $routeParser->routeFileWalk($file);
            foreach ($bodies as $body) {
                $add(null, $this->runningLoads($routeParser, $reader, $tree, $body, $walk, dirname($file), true), $routeParser, $reader);
            }
        }

        // A file the analysis reads nowhere else is parsed apart, as it is not graded
        $apart = new AstParser;
        $apartRouteParser = new BootstrapRouteParser($this->getBasePath(), $apart, byValueCaptures: true);
        $apartReader = new RouteAuthVisitor($apartRouteParser, [], readsCanAttribute: $this->isLaravel11OrNewer());
        foreach ($routeFiles as $path) {
            $file = $normalized($path);
            [$parser, $sourceParser, $sourceReader] = ! $listedNested($path) ? [$this->parser, $routeParser, $reader] : [$apart, $apartRouteParser, $apartReader];
            $tree = $parser->parseFile($path);
            if ($parser->hasFailure($path)) {
                continue;
            }
            $top = [];
            foreach ($tree as $statement) {
                array_push($top, ...$statement instanceof Node\Stmt\Namespace_ ? $statement->stmts : [$statement]);
            }
            $add($file, $this->runningLoads($sourceParser, $sourceReader, $tree, $top, $sourceParser->routeFileWalk($path), dirname($path), true), $sourceParser, $sourceReader);
        }

        // A file listed twice, such as through a symbolic link into a subdirectory, is graded
        // where it is first listed, a file directly under routes/ before any nested one. A
        // listing excluded_paths takes out is not graded, so it leaves the file to the next
        $graded = [];
        foreach ($routeFiles as $path) {
            if (! $listedNested($path) && ! $this->isExcludedPath($path)) {
                $graded[$normalized($path)] = true;
            }
        }
        $memo = [];
        foreach ($nested as $path) {
            if (isset($graded[$normalized($path)])) {
                continue;
            }
            if (! $this->isExcludedPath($path)) {
                $graded[$normalized($path)] = true;
            }
            $registrations = $this->reachingRegistrations($normalized($path), $edges, [], $memo);
            $layers = [];
            $prefixes = [];
            foreach ($registrations as $registration) {
                if ($registration['middleware'] === null || $registration['prefix'] === null) {
                    continue 2;
                }
                $layers[] = $registration['middleware'];
                $prefixes[] = $registration['prefix'];
            }
            if ($prefixes === []) {
                continue;
            }

            $ast = $this->parser->parseFile($path);
            if ($ast === [] || $this->parser->hasFailure($path)) {
                continue;
            }
            $ast = $this->resolveNamesForMatching($ast);
            if ($this->parser->findNodes($ast, Node\Stmt\Function_::class) !== [] || $this->parser->findNodes($ast, Node\Stmt\ClassLike::class) !== []
                || $this->registersRoutesThroughOtherCalls($ast, unpassed: true)) {
                continue;
            }
            // A file a require or include loads runs in the loading scope, whose variables it
            // may read, such as the middleware a group is given
            $included = array_filter($edges[$normalized($path)] ?? [], fn (array $edge): bool => $edge['include']) !== [];
            if ($included && ($this->readsUnboundVariables($ast) || ! $this->middlewareWrittenOut($ast))) {
                continue;
            }
            // Exclusions that may take out the auth the loads give withhold it, as for a file
            // directly under routes/ (see self::visitRouteFile())
            $base = $this->authenticatingBase($layers);

            $key = $this->routeFileRelativeKey($path);
            $this->routeFileBasePrefixes[$key] = ['prefixes' => array_values(array_unique($prefixes)), 'required' => true];
            unset($this->routeFileBaseMiddleware[$key], $this->routeFileLoadMiddleware[$key]);
            if ($base !== null) {
                [$this->routeFileBaseMiddleware[$key], $this->routeFileLoadMiddleware[$key]] = $base;
            }
            $this->nestedRouteFiles[] = $path;
        }
    }

    /**
     * Whether an expression is a route registration chain on the Route facade: a static call
     * on a class named Route, and each method call made on it, each a RouteRegistrar
     * attribute method or where*() constraint, group(), or a route registration method (see
     * {@see self::ROUTE_ACTION_POSITIONS}). Any other call, such as getFacadeApplication(),
     * leaves the router.
     */
    private function onRouteFacade(Node\Expr $expr): bool
    {
        $known = fn (Node\Identifier|Node\Expr $name): bool => $name instanceof Node\Identifier
            && (in_array($name->toLowerString(), [...RouteAuthVisitor::REGISTRAR_CHAIN_METHODS, 'group'], true)
                || isset(self::ROUTE_ACTION_POSITIONS[$name->toLowerString()]) || str_starts_with($name->toLowerString(), 'where'));
        while ($expr instanceof Node\Expr\MethodCall) {
            if (! $known($expr->name)) {
                return false;
            }
            $expr = $expr->var;
        }

        return $expr instanceof Node\Expr\StaticCall && $expr->class instanceof Node\Name && strcasecmp($expr->class->getLast(), 'Route') === 0 && $known($expr->name);
    }

    /**
     * Whether a call only reads the arguments it is given: a global function taking them by
     * value, such as in_array() or count(), called by its fully qualified name, or unqualified
     * in a file declaring no namespace, where PHP may find a namespaced one first; a single
     * logging call, logger()->info() or Log::info() and the other levels, or logger() or
     * info(); or a route registration method called on a router: a chain on the Route facade
     * (see {@see self::onRouteFacade()}) or one of $routers.
     *
     * @param  array<string, true>  $routers
     */
    private function readsArgumentsOnly(Node\Expr\CallLike $call, array $routers, bool $namespaced): bool
    {
        $levels = ['info', 'debug', 'notice', 'warning', 'error', 'critical', 'alert', 'emergency', 'log'];
        $global = fn (Node\Name $name): bool => count($name->getParts()) === 1 && ($name->isFullyQualified() || ! $namespaced);
        if ($call instanceof Node\Expr\FuncCall) {
            return $call->name instanceof Node\Name && $global($call->name) && in_array($call->name->toLowerString(), [
                'in_array', 'count', 'sizeof', 'array_merge', 'array_key_exists', 'implode', 'is_array', 'array_values', 'array_keys',
                'array_unique', 'array_diff', 'array_intersect', 'json_encode', 'array_map', 'array_filter', 'array_search', 'array_flip',
                'print_r', 'dump', 'info', 'logger',
            ], true);
        }
        if (! ($call instanceof Node\Expr\MethodCall || $call instanceof Node\Expr\NullsafeMethodCall || $call instanceof Node\Expr\StaticCall)
            || ! $call->name instanceof Node\Identifier) {
            return false;
        }
        $name = $call->name->toLowerString();
        if (in_array($name, $levels, true)
            && (($call instanceof Node\Expr\MethodCall && $call->var instanceof Node\Expr\FuncCall && $call->var->name instanceof Node\Name
                    && $global($call->var->name) && $call->var->name->toLowerString() === 'logger' && $call->var->args === [])
                || ($call instanceof Node\Expr\StaticCall && $call->class instanceof Node\Name
                    && in_array(strtolower($this->resolvedName($call->class)), ['log', 'illuminate\\support\\facades\\log'], true)))) {
            return true;
        }
        $root = $call instanceof Node\Expr\StaticCall ? $call : $this->chainRoot($call instanceof Node\Expr\NullsafeMethodCall ? $call->var : $call);
        $registration = isset(self::ROUTE_ACTION_POSITIONS[$name])
            || in_array($name, ['middleware', 'withoutmiddleware', 'middlewarefor', 'withoutmiddlewarefor', 'group', 'controller', 'resource', 'apiresource', 'singleton', 'apisingleton'], true);

        return $registration && ($this->onRouteFacade($call)
            || ($root instanceof Node\Expr\Variable && is_string($root->name) && isset($routers[$root->name])));
    }

    /**
     * Whether a closure names the router in any form, so it may register routes: a class
     * named Route, Router, RouteRegistrar or Registrar, such as the Registrar contract, in a
     * static call, a class constant, new, instanceof or a type, as the file's imports resolve
     * it, or a string naming one of the last two, as app('router') or
     * resolve('Illuminate\\Routing\\Router') do. A function's name, such as the route()
     * helper's, and a static call reading the current route, such as Route::current(), are
     * not read.
     */
    private function namesRouter(Node\FunctionLike $closure): bool
    {
        $routerClass = function (Node\Name $name): bool {
            $segments = explode('\\', $this->resolvedName($name));

            return in_array(strtolower(end($segments)), ['route', 'router', 'routeregistrar', 'registrar'], true);
        };
        foreach ($this->parser->findNodes([$closure], Node::class) as $node) {
            // A Route facade call reading the current route registers nothing
            if ($node instanceof Node\Expr\StaticCall && $node->name instanceof Node\Identifier && in_array($node->name->toLowerString(), [
                'current', 'currentroutename', 'currentrouteaction', 'currentroutenamed', 'currentrouteuses', 'is', 'has', 'getcurrentroute',
                'getcurrentrequest', 'getroutes', 'input', 'uses', 'getgroupstack', 'hasgroupstack', 'getmiddleware', 'getmiddlewaregroups',
                'getpatterns',
            ], true)) {
                continue;
            }
            $classes = match (true) {
                $node instanceof Node\Expr\StaticCall, $node instanceof Node\Expr\ClassConstFetch, $node instanceof Node\Expr\New_,
                $node instanceof Node\Expr\Instanceof_ => [$node->class],
                $node instanceof Node\Param => $node->type !== null ? $this->parser->findNodes([$node->type], Node\Name::class) : [],
                $node instanceof Node\FunctionLike => $node->getReturnType() !== null ? $this->parser->findNodes([$node->getReturnType()], Node\Name::class) : [],
                default => [],
            };
            foreach ($classes as $class) {
                if ($class instanceof Node\Name && $routerClass($class)) {
                    return true;
                }
            }
            if ($node instanceof Node\Scalar\String_) {
                $segments = explode('\\', $node->value);
                if (in_array(strtolower(end($segments)), ['router', 'registrar'], true)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Whether a file writes out every middleware it gives or excludes, as literals (see
     * RouteAuthVisitor::middlewareLiteral()) or in a variable the file binds once, by a plain
     * assignment that is one of its own statements, to such a literal: each argument of each
     * middleware() and withoutMiddleware() call; the attribute array each group() call given
     * routes beside it is given, in place or in such a variable, with no unpacked item and only
     * literal keys; the 'middleware' and 'excluded_middleware' entries, the 'can' abilities
     * as strings or lists of them, and a 'prefix' string, of each array any call is given,
     * such as a route's action array; the middleware arguments of middlewareFor() and
     * withoutMiddlewareFor(); and the action of each route registered, a closure, a string, a
     * ::class constant or such an array, as is a controller() given. A method named by an
     * expression, or an attribute() call, may set any attribute, and a file making a goto, or
     * holding a label, may skip the binding read: each writes out nothing. All of it is read
     * in every call, whatever router or registrar it is made on, but those in a route
     * handler, a closure given as a route verb's action or an action array's 'uses', which
     * runs on a request and registers nothing.
     *
     * @param  array<Node>  $ast
     */
    private function middlewareWrittenOut(array $ast): bool
    {
        if ($this->parser->findNodes($ast, Node\Stmt\Goto_::class) !== [] || $this->parser->findNodes($ast, Node\Stmt\Label::class) !== []) {
            return false;
        }
        // Variables read or written by a name the file does not write out (see
        // self::readsUnnamedVariables()), an include, which runs in the file's scope, and
        // extract(), parse_str() or get_defined_vars() called through call_user_func()
        foreach ($this->parser->findNodes($ast, Node::class) as $node) {
            $function = $node instanceof Node\Expr\FuncCall && $node->name instanceof Node\Name ? strtolower($node->name->getLast()) : null;
            $callback = in_array($function, ['call_user_func', 'call_user_func_array'], true) && $node instanceof Node\Expr\FuncCall
                ? ($node->getArgs()[0] ?? null)?->value : null;
            if (self::readsUnnamedVariables($node) || ($function === 'parse_str' && $node instanceof Node\Expr\FuncCall && count($node->args) < 2)
                || ($callback instanceof Node\Scalar\String_ && in_array(strtolower(ltrim($callback->value, '\\')), ['extract', 'parse_str', 'get_defined_vars'], true))) {
                return false;
            }
        }

        // How many times each variable is bound anywhere in the file, and the value of each
        // plain assignment that is one of its own statements
        $bindings = [];
        $count = function (?Node $target) use (&$bindings): void {
            foreach ($target !== null ? $this->parser->findNodes([$target], Node\Expr\Variable::class) : [] as $variable) {
                if ($variable instanceof Node\Expr\Variable && is_string($variable->name)) {
                    $bindings[$variable->name] = ($bindings[$variable->name] ?? 0) + 1;
                }
            }
        };
        foreach ($this->parser->findNodes($ast, Node::class) as $node) {
            if ($node instanceof Node\Expr\Assign || $node instanceof Node\Expr\AssignRef || $node instanceof Node\Expr\AssignOp
                || $node instanceof Node\Param || $node instanceof Node\StaticVar || $node instanceof Node\Stmt\Catch_) {
                $count($node->var);
            } elseif ($node instanceof Node\Stmt\Foreach_) {
                $count($node->keyVar);
                $count($node->valueVar);
            } elseif ($node instanceof Node\Stmt\Global_) {
                foreach ($node->vars as $global) {
                    $count($global);
                }
            }
            // One taken by reference, in an assignment, an array item or a spread, or iterated
            // by reference, may be changed through the reference
            if ($node instanceof Node\Expr\AssignRef) {
                $count($node->expr);
            }
            if ($node instanceof Node\Expr\ArrayItem && $node->byRef) {
                $count($node->value);
            }
            if ($node instanceof Node\Expr\PreInc || $node instanceof Node\Expr\PostInc || $node instanceof Node\Expr\PreDec || $node instanceof Node\Expr\PostDec) {
                $count($node->var);
            }
            if ($node instanceof Node\Stmt\Foreach_ && $node->byRef) {
                $count($node->expr);
            }
        }

        // A variable is a router only when the file binds it once, to such a chain, and a group
        // callback's parameter only when nothing in the file assigns its name
        $assigned = [];
        foreach ($this->parser->findNodes($ast, Node::class) as $node) {
            if ($node instanceof Node\Expr\Assign || $node instanceof Node\Expr\AssignRef || $node instanceof Node\Expr\AssignOp) {
                foreach ($this->parser->findNodes([$node->var], Node\Expr\Variable::class) as $target) {
                    if ($target instanceof Node\Expr\Variable && is_string($target->name)) {
                        $assigned[$target->name] = true;
                    }
                }
            }
        }
        // The routers the file registers on, which the reads below and the handler reading
        // trust
        $routers = [];
        foreach ($this->parser->findNodes($ast, Node::class) as $node) {
            if ($node instanceof Node\Expr\Assign && $node->var instanceof Node\Expr\Variable && is_string($node->var->name)
                && ($bindings[$node->var->name] ?? 0) === 1 && $this->onRouteFacade($node->expr)) {
                $routers[$node->var->name] = true;
            }
            if (($node instanceof Node\Expr\MethodCall || $node instanceof Node\Expr\StaticCall) && $node->name instanceof Node\Identifier
                && $node->name->toLowerString() === 'group' && ! $node->isFirstClassCallable()) {
                foreach ($node->getArgs() as $argument) {
                    $parameter = $argument->value instanceof Node\FunctionLike ? $argument->value->getParams()[0] ?? null : null;
                    if ($parameter !== null && $parameter->var instanceof Node\Expr\Variable && is_string($parameter->var->name)
                        && ! isset($assigned[$parameter->var->name]) && ($bindings[$parameter->var->name] ?? 0) === 1) {
                        $routers[$parameter->var->name] = true;
                    }
                }
            }
        }
        $namespaced = array_filter($ast, fn (Node $statement): bool => $statement instanceof Node\Stmt\Namespace_ && $statement->name !== null) !== [];
        // A variable handed to a call may be changed there by reference, such as by
        // array_push(): but a function taking its arguments by value, a logger, and a route
        // registration method made on a router, which only reads them
        foreach ($this->parser->findNodes($ast, Node\Expr\CallLike::class) as $node) {
            if (! $node instanceof Node\Expr\CallLike || $node->isFirstClassCallable() || $this->readsArgumentsOnly($node, $routers, $namespaced)) {
                continue;
            }
            foreach ($node->getArgs() as $argument) {
                if ($argument->value instanceof Node\Expr\Variable) {
                    $count($argument->value);
                    // A router so handed may be replaced
                    if (is_string($argument->value->name)) {
                        unset($routers[$argument->value->name]);
                    }
                }
            }
        }
        $values = [];
        foreach ($ast as $statement) {
            foreach ($statement instanceof Node\Stmt\Namespace_ ? $statement->stmts : [$statement] as $own) {
                if ($own instanceof Node\Stmt\Expression && $own->expr instanceof Node\Expr\Assign
                    && $own->expr->var instanceof Node\Expr\Variable && is_string($own->expr->var->name)) {
                    $values[$own->expr->var->name] = $own->expr->expr;
                }
            }
        }
        $variable = fn (Node\Expr\Variable $read): ?Node\Expr => is_string($read->name) && ($bindings[$read->name] ?? 0) === 1 ? $values[$read->name] ?? null : null;
        $resolve = fn (Node\Expr $value): Node\Expr => $value instanceof Node\Expr\Variable ? ($variable($value) ?? $value) : $value;
        $literal = fn (Node\Expr $value): bool => RouteAuthVisitor::middlewareLiteral($value, $variable);

        $classLiteral = function (Node\Expr $value) use ($resolve): bool {
            $value = $resolve($value);

            return $value instanceof Node\Scalar\String_
                || ($value instanceof Node\Expr\ClassConstFetch && $value->class instanceof Node\Name && $value->name instanceof Node\Identifier && $value->name->toLowerString() === 'class');
        };
        // A route action: a closure, a string, a ::class constant, or an array, checked below,
        // whose controller and method, given as a list, are literals
        $action = function (Node\Expr $value) use ($resolve, $classLiteral): bool {
            $value = $resolve($value);
            if ($value instanceof Node\Expr\Array_) {
                $listed = array_values(array_filter($value->items, fn (?Node\Expr\ArrayItem $item): bool => $item !== null && $item->key === null));

                // [Controller::class, 'method'], or a closure, as Router::convertToControllerAction()
                // finds the first callable item
                if (isset($listed[0]) && ($listed[0]->value instanceof Node\Expr\Closure || $listed[0]->value instanceof Node\Expr\ArrowFunction)) {
                    return true;
                }

                return (! isset($listed[0]) || $classLiteral($listed[0]->value)) && (! isset($listed[1]) || $resolve($listed[1]->value) instanceof Node\Scalar\String_);
            }

            return $value instanceof Node\Expr\Closure || $value instanceof Node\Expr\ArrowFunction || $classLiteral($value);
        };
        // A can attribute: an ability string, or a list of them or of [ability, ...arguments]
        $abilities = function (Node\Expr $value) use (&$abilities, $resolve): bool {
            $value = $resolve($value);
            if ($value instanceof Node\Expr\Array_) {
                foreach ($value->items as $item) {
                    if (! $item instanceof Node\Expr\ArrayItem || $item->unpack || $item->byRef || $item->key !== null || ! $abilities($item->value)) {
                        return false;
                    }
                }

                return true;
            }

            return $value instanceof Node\Scalar\String_;
        };
        // A middleware_for resource option: a list of middleware per method
        $middlewareFor = function (Node\Expr $value) use ($resolve, $literal): bool {
            $value = $resolve($value);
            if (! $value instanceof Node\Expr\Array_) {
                return false;
            }
            foreach ($value->items as $item) {
                if (! $item instanceof Node\Expr\ArrayItem || $item->unpack || $item->byRef
                    || ($item->key !== null && ! $item->key instanceof Node\Scalar\String_) || ! $literal($item->value)) {
                    return false;
                }
            }

            return true;
        };

        // The calls inside a route handler, which runs on a request and registers nothing: the
        // body of a closure or arrow function given as the action of a route a registration
        // registers, in place, as an action array's 'uses' or as one of its unkeyed items. A
        // registration is a chain on the Route facade, on a variable assigned one, or on the
        // router a group callback is given. A closure given anywhere else, such as to group()
        // or Cache::get(), is read, and so is a handler that names the router in any form, as
        // it may register routes itself (see self::namesRouter())
        $handlers = [];
        foreach ($this->parser->findNodes($ast, Node\Expr\CallLike::class) as $node) {
            if (! ($node instanceof Node\Expr\MethodCall || $node instanceof Node\Expr\StaticCall) || ! $node->name instanceof Node\Identifier || $node->isFirstClassCallable()) {
                continue;
            }
            $actionAt = self::ROUTE_ACTION_POSITIONS[$node->name->toLowerString()] ?? null;
            $root = $this->chainRoot($node);
            $registers = $this->onRouteFacade($node) || ($root instanceof Node\Expr\Variable && is_string($root->name) && isset($routers[$root->name]));
            if ($actionAt === null || ! $registers) {
                continue;
            }
            foreach ($node->getArgs() as $index => $argument) {
                if (! ($argument->name !== null ? $argument->name->toLowerString() === 'action' : $index === $actionAt)) {
                    continue;
                }
                $actions = [$argument->value];
                foreach ($argument->value instanceof Node\Expr\Array_ ? $argument->value->items : [] as $item) {
                    if ($item instanceof Node\Expr\ArrayItem && ($item->key === null || ($item->key instanceof Node\Scalar\String_ && $item->key->value === 'uses'))) {
                        $actions[] = $item->value;
                    }
                }
                foreach ($actions as $handler) {
                    if (($handler instanceof Node\Expr\Closure || $handler instanceof Node\Expr\ArrowFunction) && ! $this->namesRouter($handler)) {
                        foreach ($this->parser->findNodes([$handler], Node\Expr\CallLike::class) as $inner) {
                            $handlers[spl_object_id($inner)] = true;
                        }
                    }
                }
            }
        }

        foreach ($this->parser->findNodes($ast, Node\Expr\CallLike::class) as $call) {
            if (! $call instanceof Node\Expr\CallLike || $call->isFirstClassCallable()) {
                continue;
            }
            $method = $call instanceof Node\Expr\MethodCall || $call instanceof Node\Expr\NullsafeMethodCall || $call instanceof Node\Expr\StaticCall;
            $name = $method && $call->name instanceof Node\Identifier ? $call->name->toLowerString() : null;
            $arguments = $call->getArgs();
            // Middleware given in any call of these names
            if (in_array($name, ['middleware', 'withoutmiddleware'], true)) {
                foreach ($arguments as $argument) {
                    if ($argument->unpack || ! $literal($argument->value)) {
                        return false;
                    }
                }
            }
            // middlewareFor($methods, $middleware) and withoutMiddlewareFor($methods, $middleware)
            if (in_array($name, ['middlewarefor', 'withoutmiddlewarefor'], true)) {
                foreach ($arguments as $index => $argument) {
                    $methods = $argument->name !== null ? $argument->name->toLowerString() === 'methods' : $index === 0;
                    if ($argument->unpack || (! $methods && ! $literal($argument->value))) {
                        return false;
                    }
                }
            }

            // The rest reads every call but those in a route handler, whatever it is made on, as
            // a router or registrar may be reached any way
            if (isset($handlers[spl_object_id($call)])) {
                continue;
            }
            // A method named by an expression may be any, and attribute() sets any attribute
            if (($method && ! $call->name instanceof Node\Identifier) || $name === 'attribute') {
                return false;
            }
            if ($name === 'controller') {
                foreach ($arguments as $argument) {
                    if ($argument->unpack || ! $classLiteral($argument->value)) {
                        return false;
                    }
                }
            }
            $actionAt = self::ROUTE_ACTION_POSITIONS[$name] ?? (in_array($name, ['resource', 'apiresource', 'singleton', 'apisingleton'], true) ? 1 : null);
            foreach ($actionAt !== null ? $arguments : [] as $index => $argument) {
                $isAction = $argument->name !== null ? in_array($argument->name->toLowerString(), ['action', 'controller'], true) : $index === $actionAt;
                if ($argument->unpack || ($isAction && ! $action($argument->value))) {
                    return false;
                }
            }
            if ($name === 'group' && count($arguments) > 1 && ! $resolve($arguments[0]->value) instanceof Node\Expr\Array_) {
                return false;
            }
            foreach ($arguments as $argument) {
                $array = $resolve($argument->value);
                if (! $array instanceof Node\Expr\Array_) {
                    continue;
                }
                foreach ($array->items as $item) {
                    if (! $item instanceof Node\Expr\ArrayItem || $item->unpack
                        || ($item->key !== null && ! $item->key instanceof Node\Scalar\String_ && ! $item->key instanceof Node\Scalar\Int_)) {
                        return false;
                    }
                    $key = $item->key instanceof Node\Scalar\String_ ? $item->key->value : null;
                    if ((in_array($key, ['middleware', 'excluded_middleware'], true) && ! $literal($item->value))
                        || ($key === 'can' && ! $abilities($item->value))
                        || ($key === 'middleware_for' && ! $middlewareFor($item->value))
                        || ($key === 'uses' && ! $action($item->value))
                        || ($key === 'controller' && ! $classLiteral($item->value))
                        || ($key === 'prefix' && ! $resolve($item->value) instanceof Node\Scalar\String_)) {
                        return false;
                    }
                }
            }
        }

        return true;
    }

    /**
     * Whether a file reads, in its own scope, a variable it has not bound there before: in file
     * order, a variable is bound only by a plain = assignment, of it or of a list holding it,
     * that is one of the file's own statements and whose value reads no variable not yet
     * bound. A compound assignment such as ??=, a binding by reference, and a variable bound
     * in a closure bind nothing in the file's scope. A closure reads the variables it imports
     * by use, and an arrow function those it reads but its parameters; what a closure binds
     * and reads in its own body stays in it. $this is bound by the class, and a variable
     * named by an expression may be any of them.
     *
     * @param  array<Node>  $ast
     */
    private function readsUnboundVariables(array $ast): bool
    {
        $statements = [];
        foreach ($ast as $statement) {
            array_push($statements, ...$statement instanceof Node\Stmt\Namespace_ ? $statement->stmts : [$statement]);
        }

        $bound = ['this' => true];
        foreach ($statements as $statement) {
            $read = $statement;
            $targets = [];
            $assign = $statement instanceof Node\Stmt\Expression && $statement->expr instanceof Node\Expr\Assign ? $statement->expr : null;
            if ($assign !== null && $assign->var instanceof Node\Expr\Variable) {
                [$read, $targets] = [$assign->expr, [$assign->var]];
            } elseif ($assign !== null && ($assign->var instanceof Node\Expr\List_ || $assign->var instanceof Node\Expr\Array_)) {
                $read = $assign->expr;
                foreach ($assign->var->items as $item) {
                    if ($item === null) {
                        continue;
                    }
                    if ($item->key !== null || $item->byRef || $item->unpack || ! $item->value instanceof Node\Expr\Variable) {
                        return true;
                    }
                    $targets[] = $item->value;
                }
            }

            foreach ($this->scopeReads($read) as $name) {
                if ($name === null || ! isset($bound[$name])) {
                    return true;
                }
            }
            foreach ($targets as $target) {
                if (! is_string($target->name)) {
                    return true;
                }
                $bound[$target->name] = true;
            }
        }

        return false;
    }

    /**
     * The variables a node reads in the scope it is in, by name, null for one named by an
     * expression: those under it, but in the body of a closure, which reads only the variables
     * it imports by use, and of an arrow function, which reads the scope's variables but its
     * own parameters; a function or class declared has a scope of its own.
     *
     * @return list<string|null>
     */
    private function scopeReads(Node $node): array
    {
        if ($node instanceof Node\Expr\Variable) {
            return [is_string($node->name) ? $node->name : null];
        }
        if ($node instanceof Node\Expr\Closure) {
            return array_values(array_map(fn (Node\ClosureUse $use): ?string => is_string($use->var->name) ? $use->var->name : null, $node->uses));
        }
        if ($node instanceof Node\Expr\ArrowFunction) {
            $parameters = [];
            foreach ($node->params as $param) {
                if ($param->var instanceof Node\Expr\Variable && is_string($param->var->name)) {
                    $parameters[] = $param->var->name;
                }
            }

            return array_values(array_filter($this->scopeReads($node->expr), fn (?string $name): bool => ! in_array($name, $parameters, true)));
        }
        if ($node instanceof Node\Stmt\Function_ || $node instanceof Node\Stmt\ClassLike) {
            return [];
        }

        $reads = [];
        foreach ($node->getSubNodeNames() as $subNode) {
            $value = $node->{$subNode};
            foreach (is_array($value) ? $value : [$value] as $child) {
                if ($child instanceof Node) {
                    array_push($reads, ...$this->scopeReads($child));
                }
            }
        }

        return $reads;
    }

    /**
     * The calls named $name in the method chain bootstrap/app.php returns, which Laravel runs:
     * the chain of the first return among the file's own statements, started by a static
     * call such as Application::configure(). A call on a builder held in a variable, inside
     * a condition or in a function is not read.
     *
     * @param  array<Node>  $tree
     * @return list<Node\Expr\MethodCall>
     */
    private function returnedBuilderCalls(array $tree, string $name): array
    {
        foreach ($tree as $statement) {
            if (! $statement instanceof Node\Stmt\Return_) {
                continue;
            }
            $calls = [];
            $link = $statement->expr;
            while ($link instanceof Node\Expr\MethodCall) {
                if ($link->name instanceof Node\Identifier && $link->name->toLowerString() === strtolower($name)) {
                    $calls[] = $link;
                }
                $link = $link->var;
            }

            return $link instanceof Node\Expr\StaticCall ? array_reverse($calls) : [];
        }

        return [];
    }

    /**
     * The registrations that reach a route file through the loads {@see self::resolveNestedRouteFiles()}
     * reads, each as the middleware and prefix it gives the file's routes, null where one
     * cannot be read: a load from bootstrap/app.php or a provider gives what its groups give,
     * and a load from a route file gives each registration of that file composed with what its
     * groups give, their exclusions applied to both, as the groups' exclusions accumulate
     * (RouteGroup::merge()), and their prefixes appended. A load back into a file being read,
     * a cycle the analysis cannot order, gives a registration that cannot be read. Equal
     * registrations are kept once, and a file's are read once.
     *
     * @param  array<string, list<array{from: string|null, middleware: array{add: list<string>, remove: list<string>}|null, prefix: string|null, include: bool}>>  $edges
     * @param  array<string, true>  $reading  The files whose registrations are being read
     * @param  array<string, list<array{middleware: array{add: list<string>, remove: list<string>}|null, prefix: string|null}>>  $memo
     * @return list<array{middleware: array{add: list<string>, remove: list<string>}|null, prefix: string|null}>
     */
    private function reachingRegistrations(string $file, array $edges, array $reading, array &$memo): array
    {
        if (isset($memo[$file])) {
            return $memo[$file];
        }

        $found = [];
        $reading[$file] = true;
        foreach ($edges[$file] ?? [] as $edge) {
            if ($edge['from'] === null) {
                $found[] = ['middleware' => $edge['middleware'], 'prefix' => $edge['prefix']];

                continue;
            }
            if (isset($reading[$edge['from']])) {
                $found[] = ['middleware' => null, 'prefix' => null];

                continue;
            }
            $outers = $this->reachingRegistrations($edge['from'], $edges, $reading, $memo);
            foreach ($outers as $outer) {
                $middleware = null;
                if ($outer['middleware'] !== null && $edge['middleware'] !== null) {
                    $remove = array_values(array_unique([...$outer['middleware']['remove'], ...$edge['middleware']['remove']]));
                    $middleware = ['add' => array_values(array_diff(array_unique([...$outer['middleware']['add'], ...$edge['middleware']['add']]), $remove)), 'remove' => $remove];
                }
                $prefix = $outer['prefix'] !== null && $edge['prefix'] !== null ? trim(trim($outer['prefix'], '/').'/'.$edge['prefix'], '/') : null;
                $found[] = ['middleware' => $middleware, 'prefix' => $prefix];
            }
        }

        $unique = [];
        foreach ($found as $registration) {
            $unique[serialize($registration)] = $registration;
        }

        return $memo[$file] = array_values($unique);
    }

    /**
     * The registrations of a route file other route files load in their group callbacks: its
     * own, and for each such load, each registration of the loading file, read the same way,
     * with what the groups enclosing the load give, their exclusions applied to both, as the
     * groups' exclusions accumulate (RouteGroup::merge()). A loading file nothing registers is
     * read as registered with no middleware, but for a load that needs it registered (see
     * {@see self::runningRouteFileLoads()}), which gives nothing; a load back into a file already being read, which
     * require_once skips, adds none. Equal registrations are kept once, and a file's are read
     * once, unless reading them skipped such a load back, as they then depend on where the
     * read started.
     *
     * @param  array<string, list<array{add: list<string>, remove: list<string>}|null>>  $registrations
     * @param  list<array{string, string, array{add: list<string>, remove: list<string>}|null, bool}>  $groupLoads  The loading file, the loaded one, what the groups give, and whether the load needs the loading file registered
     * @param  array<string, true>  $loaded  The files route files load in their group callbacks
     * @param  list<string>  $reading  The files whose registrations are being read, outermost first
     * @param  array<string, list<array{add: list<string>, remove: list<string>}|null>>  $memo  The registrations read once, by file
     * @return array{list<array{add: list<string>, remove: list<string>}|null>, bool} The registrations, and whether reading them skipped a load back
     */
    private function groupLoadMiddleware(array $registrations, array $groupLoads, array $loaded, string $key, array $reading, array &$memo): array
    {
        if (isset($memo[$key])) {
            return [$memo[$key], false];
        }

        $found = $registrations[$key] ?? [];
        $skipped = false;
        $reading[] = $key;
        foreach ($groupLoads as [$from, $to, $layer, $needsLoader]) {
            if ($to !== $key) {
                continue;
            }
            if (in_array($from, $reading, true)) {
                $skipped = true;

                continue;
            }
            [$outers, $outerSkipped] = isset($registrations[$from]) || isset($loaded[$from])
                ? $this->groupLoadMiddleware($registrations, $groupLoads, $loaded, $from, $reading, $memo)
                : [[$needsLoader ? null : ['add' => [], 'remove' => []]], false];
            $skipped = $skipped || $outerSkipped;
            foreach ($outers as $outer) {
                $remove = $outer !== null && $layer !== null ? array_values(array_unique([...$outer['remove'], ...$layer['remove']])) : null;
                $found[] = $remove !== null ? ['add' => array_values(array_diff(array_unique([...$outer['add'], ...$layer['add']]), $remove)), 'remove' => $remove] : null;
            }
        }

        $unique = [];
        foreach ($found as $registration) {
            $unique[serialize($registration)] = $registration;
        }
        $found = array_values($unique);
        if (! $skipped) {
            $memo[$key] = $found;
        }

        return [$found, $skipped];
    }

    /**
     * Whether a statement may leave the body it is in, so the statements after it may never
     * run: it holds a return, a goto, a throw, an exit or die, a call to abort(), abort_if(),
     * abort_unless(), dd(), throw_if() or throw_unless(), or any method or static call named
     * abort(), such as app()->abort() or App::abort(). A closure or arrow function given to
     * any call, or called in place as (function () { ... })(), may run there, so its body is
     * read too, for what leaves more than the closure: all of these but a return or a goto,
     * which end only the closure. A closure that is not called, and a function or class
     * declared, is not read.
     */
    private function mayLeave(Node $statement): bool
    {
        // Each node, with whether it is inside a closure read as running in place
        $pending = [[$statement, false]];
        $runs = [];
        while ($pending !== []) {
            [$node, $inClosure] = array_pop($pending);
            $name = match (true) {
                $node instanceof Node\Expr\FuncCall && $node->name instanceof Node\Name => strtolower(ltrim($node->name->toString(), '\\')),
                ($node instanceof Node\Expr\MethodCall || $node instanceof Node\Expr\NullsafeMethodCall || $node instanceof Node\Expr\StaticCall)
                    && $node->name instanceof Node\Identifier => $node->name->toLowerString(),
                default => null,
            };
            if ((! $inClosure && ($node instanceof Node\Stmt\Return_ || $node instanceof Node\Stmt\Goto_))
                || $node instanceof Node\Expr\Throw_ || $node instanceof Node\Expr\Exit_
                || ($node instanceof Node\Expr\FuncCall && in_array($name, ['abort', 'abort_if', 'abort_unless', 'dd', 'throw_if', 'throw_unless'], true))
                || (! $node instanceof Node\Expr\FuncCall && $name === 'abort')) {
                return true;
            }
            if ($node instanceof Node\Expr\FuncCall && ($node->name instanceof Node\Expr\Closure || $node->name instanceof Node\Expr\ArrowFunction)) {
                $runs[spl_object_id($node->name)] = true;
            }
            if ($node instanceof Node\Expr\CallLike && ! $node->isFirstClassCallable()) {
                foreach ($node->getArgs() as $arg) {
                    $runs[spl_object_id($arg->value)] = true;
                }
            }
            if (($node instanceof Node\FunctionLike && ! isset($runs[spl_object_id($node)])) || $node instanceof Node\Stmt\ClassLike) {
                continue;
            }
            $inClosure = $inClosure || $node instanceof Node\FunctionLike;
            foreach ($node->getSubNodeNames() as $subNode) {
                $value = $node->{$subNode};
                foreach (is_array($value) ? $value : [$value] as $child) {
                    if ($child instanceof Node) {
                        $pending[] = [$child, $inClosure];
                    }
                }
            }
        }

        return false;
    }

    /**
     * The route files a route file loads as its own statements or as statements of the
     * callback of a group on the router, or of a group nested that way, before any return,
     * which run whenever the file and the groups do: a require or include, alone, assigned to
     * a variable or returned, or a group given the file's path. A statement of a namespace
     * block is one of the file's own, and a return in any block ends the file. Each is
     * counted under the file it loads and the group calls enclosing it, its own group call
     * last, as the walk records them (see BootstrapRouteParser::routeFileWalk()): a require
     * or include in a group callback under 'callbacks', and the others, which give the
     * loaded file the loading file's registrations as they are, under 'statements'. One inside
     * another statement or expression, closure or function, which may run later or not at all,
     * is not counted. 'routers' holds the group calls among them made on the router itself
     * (see RouteAuthVisitor::groupOnRouter()) as the first parameter of a group callback, and
     * 'fileRouters' those made on the file's own $router, which only RouteFileRegistrar sets
     * to the router, by spl_object_id(). An include in the scope leaves the variable the
     * router when it runs after the group, in a scope without goto, or loads a file whose own
     * statements never write it (see {@see self::includeLeavesVariable()}).
     *
     * @param  array<Node>  $tree
     * @param  array{closures: list<array{closure: Node, calls: non-empty-list<Node\Expr\MethodCall|Node\Expr\StaticCall>}>, groups: array<int, list<Node\Expr>>}  $walk
     * @return array{callbacks: array<string, int>, statements: array<string, int>, routers: array<int, true>, fileRouters: array<int, true>}
     */
    private function runningRouteFileLoads(BootstrapRouteParser $routeParser, RouteAuthVisitor $reader, array $tree, array $walk, string $dir): array
    {
        $top = [];
        foreach ($tree as $statement) {
            array_push($top, ...$statement instanceof Node\Stmt\Namespace_ ? $statement->stmts : [$statement]);
        }

        $found = $this->runningLoads($routeParser, $reader, $tree, $top, $walk, $dir);
        $callbacks = [];
        $statements = [];
        foreach ($found['loads'] as $load) {
            $signature = $load['file'].'|'.implode(',', array_map(spl_object_id(...), $load['calls']));
            if ($load['include'] && $load['calls'] !== []) {
                $callbacks[$signature] = ($callbacks[$signature] ?? 0) + 1;
            } else {
                $statements[$signature] = ($statements[$signature] ?? 0) + 1;
            }
        }

        return ['callbacks' => $callbacks, 'statements' => $statements, 'routers' => $found['routers'], 'fileRouters' => $found['fileRouters']];
    }

    /**
     * The route files the statements $top of a file load whenever they run, read as
     * {@see self::runningRouteFileLoads()} reads a route file's own statements: each require
     * or include among them or among the statements of the callback of a group on the router
     * they make, or of a group nested that way, before any return, and each group among them
     * given a file's path, with the group calls enclosing the load, its own group call last,
     * whether it is a require or include, and whether it is a require_once or include_once,
     * which runs nothing when the file was loaded before. 'routers' and 'fileRouters' hold
     * the group calls made on the router as {@see self::runningRouteFileLoads()} reads them,
     * $tree being the file's statements. With $untilLeaving, a body is read only up to its
     * first statement that may leave it (see {@see self::mayLeave()}), not only its first
     * return.
     *
     * @param  array<Node>  $tree
     * @param  array<Node>  $top
     * @param  array{closures: list<array{closure: Node, calls: non-empty-list<Node\Expr\MethodCall|Node\Expr\StaticCall>}>, groups: array<int, list<Node\Expr>>}  $walk
     * @return array{loads: list<array{file: string, calls: list<Node\Expr\MethodCall|Node\Expr\StaticCall>, include: bool, once: bool}>, routers: array<int, true>, fileRouters: array<int, true>}
     */
    private function runningLoads(BootstrapRouteParser $routeParser, RouteAuthVisitor $reader, array $tree, array $top, array $walk, string $dir, bool $untilLeaving = false): array
    {
        $closures = [];
        foreach ($walk['closures'] as $closure) {
            $closures[spl_object_id($closure['closure'])] = $closure['calls'];
        }

        $loads = [];
        $routers = [];
        $fileRouters = [];
        $harmless = fn (Node\Expr\Include_ $include, Node\Expr\MethodCall $group, string $variable, bool $ordered): bool => ($ordered && $include->getStartFilePos() > $group->getEndFilePos())
            || $this->includeLeavesVariable($routeParser, $reader, $include, $dir, $variable, []);
        // Statements with the group calls enclosing them and the callback they are the body of
        $pending = [[$top, [], null]];
        while ($pending !== []) {
            [$body, $calls, $callback] = array_pop($pending);
            foreach ($body as $statement) {
                if ($untilLeaving && $this->mayLeave($statement)) {
                    break;
                }
                $expr = $statement instanceof Node\Stmt\Expression || $statement instanceof Node\Stmt\Return_ ? $statement->expr : $statement;
                // $routes = require ...; runs the require
                if ($expr instanceof Node\Expr\Assign && $expr->var instanceof Node\Expr\Variable && $expr->expr instanceof Node\Expr\Include_) {
                    $expr = $expr->expr;
                }
                if ($expr instanceof Node\Expr\Include_ && ($file = $routeParser->includedFile($expr, $dir)) !== null) {
                    $once = in_array($expr->type, [Node\Expr\Include_::TYPE_INCLUDE_ONCE, Node\Expr\Include_::TYPE_REQUIRE_ONCE], true);
                    $loads[] = ['file' => $file, 'calls' => $calls, 'include' => true, 'once' => $once];
                } elseif (($expr instanceof Node\Expr\MethodCall || $expr instanceof Node\Expr\StaticCall) && isset($walk['groups'][spl_object_id($expr)])) {
                    if ($expr instanceof Node\Expr\MethodCall && $reader->groupOnRouter($expr, $callback, $tree, $harmless)) {
                        if ($callback !== null) {
                            $routers[spl_object_id($expr)] = true;
                        } else {
                            $fileRouters[spl_object_id($expr)] = true;
                        }
                    }
                    foreach ($walk['groups'][spl_object_id($expr)] as $entry) {
                        $file = $routeParser->groupRouteFile($entry, $dir);
                        if ($file !== null) {
                            $loads[] = ['file' => $file, 'calls' => [...$calls, $expr], 'include' => false, 'once' => false];
                        }
                    }
                    foreach ($routeParser->closureArguments($expr->args) as $closure) {
                        $inner = $closures[spl_object_id($closure)] ?? null;
                        if ($inner !== null && $closure instanceof Node\FunctionLike) {
                            $pending[] = [$closure instanceof Node\Expr\ArrowFunction ? [$closure->expr] : $closure->getStmts() ?? [], $inner, $closure];
                        }
                    }
                }
                if ($statement instanceof Node\Stmt\Return_) {
                    break;
                }
            }
        }

        return ['loads' => $loads, 'routers' => $routers, 'fileRouters' => $fileRouters];
    }

    /**
     * Whether an include leaves a variable of the scope it runs in as it was: it loads, by a
     * path anchored to a directory (see {@see self::anchoredPath()}), a file the analysis
     * reads whose own statements only call methods on the variable or hand it to a closure by
     * value, and whose includes do the same, as a required file shares the scope requiring it.
     * A relative path, which PHP looks up on the include path first, a path it cannot read, a
     * file that does not parse, or a load back into a file being read may write it.
     *
     * @param  array<string, true>  $seen  The files being read, by path
     */
    private function includeLeavesVariable(BootstrapRouteParser $routeParser, RouteAuthVisitor $reader, Node\Expr\Include_ $include, string $dir, string $variable, array $seen): bool
    {
        $file = $this->anchoredPath($include->expr) ? $routeParser->includedFile($include, $dir) : null;
        if ($file === null || isset($seen[$file])) {
            return false;
        }
        $tree = $this->parser->parseFile($file);
        if ($this->parser->hasFailure($file)) {
            return false;
        }

        return $reader->leavesVariable($tree, $variable, fn (Node\Expr\Include_ $inner): bool => $this->includeLeavesVariable($routeParser, $reader, $inner, dirname($file), $variable, $seen + [$file => true]));
    }

    /**
     * Whether a path starts at a directory PHP does not look up on the include path: __DIR__,
     * dirname() of such a path, a Laravel path helper, or an absolute literal, alone or with
     * more concatenated after it.
     */
    private function anchoredPath(Node\Expr $path): bool
    {
        while ($path instanceof Node\Expr\BinaryOp\Concat) {
            $path = $path->left;
        }
        if ($path instanceof Node\Scalar\MagicConst\Dir) {
            return true;
        }
        if ($path instanceof Node\Scalar\String_) {
            return str_starts_with($path->value, '/');
        }
        if (! $path instanceof Node\Expr\FuncCall || ! $path->name instanceof Node\Name || $path->isFirstClassCallable()) {
            return false;
        }
        $name = strtolower(ltrim($path->name->toString(), '\\'));
        $first = $path->getArgs()[0] ?? null;

        return in_array($name, ['base_path', 'app_path', 'config_path', 'database_path', 'lang_path', 'public_path', 'resource_path', 'storage_path'], true)
            || ($name === 'dirname' && $first !== null && $this->anchoredPath($first->value));
    }

    /**
     * Whether a route file a load requires runs with $router the router: the load is a
     * require or include statement of the callback of the group the walk records it in,
     * whose first parameter, by value, is $router, which Laravel calls with the router, and
     * the callback leaves $router as it was, an include in it running no earlier than the
     * load, by its position in the file, and the callback making no goto (see
     * RouteAuthVisitor::leavesVariable()).
     *
     * @param  array{calls: list<Node\Expr\MethodCall|Node\Expr\StaticCall>, node: Node}  $load
     */
    private function requiredWithRouter(BootstrapRouteParser $routeParser, RouteAuthVisitor $reader, array $load): bool
    {
        $include = $load['node'];
        $group = $load['calls'] !== [] ? $load['calls'][count($load['calls']) - 1] : null;
        if (! $include instanceof Node\Expr\Include_ || $group === null) {
            return false;
        }
        foreach ($routeParser->closureArguments($group->args) as $callback) {
            if (! $callback instanceof Node\FunctionLike) {
                continue;
            }
            $body = $callback instanceof Node\Expr\ArrowFunction ? [$callback->expr] : $callback->getStmts() ?? [];
            $statement = false;
            foreach ($body as $node) {
                $statement = $statement || $node === $include || ($node instanceof Node\Stmt\Expression && $node->expr === $include);
            }
            $param = $callback->getParams()[0] ?? null;
            if ($statement && $param !== null && ! $param->byRef && ! $param->variadic && $param->var instanceof Node\Expr\Variable && $param->var->name === 'router'
                && RouteAuthVisitor::runsInOrder($body)
                && $reader->leavesVariable($body, 'router', fn (Node\Expr\Include_ $other): bool => $other === $include || $other->getStartFilePos() > $include->getEndFilePos())) {
                return true;
            }
        }

        return false;
    }

    /**
     * The middleware a registration's group calls, outermost first, give the routes of the
     * file it loads (see RouteAuthVisitor::registrationMiddleware()): what they add less what
     * any of them excludes, as the groups' exclusions accumulate (RouteGroup::merge()), and
     * what they exclude. Null when one of them cannot be read.
     *
     * @param  list<Node\Expr\MethodCall|Node\Expr\StaticCall>  $calls
     * @param  array<int, true>  $routers  The calls known to be made on the router itself, by spl_object_id()
     * @return array{add: list<string>, remove: list<string>}|null
     */
    private function registrationMiddleware(RouteAuthVisitor $reader, array $calls, array $routers = []): ?array
    {
        $add = [];
        $remove = [];
        foreach ($calls as $call) {
            $layer = $reader->registrationMiddleware($call, isset($routers[spl_object_id($call)]));
            if ($layer === null) {
                return null;
            }
            array_push($add, ...$layer['add']);
            array_push($remove, ...$layer['remove']);
        }

        return ['add' => array_values(array_diff(array_unique($add), $remove)), 'remove' => array_values(array_unique($remove))];
    }

    /**
     * The providers a tree registers on the application: register() called on $this->app,
     * $app, app() or the App facade, given a ::class constant, a new expression or a class
     * name string. Null when one is given anything else.
     *
     * @param  array<Node>  $tree
     * @return list<string>|null
     */
    private function registeredProviderNames(array $tree): ?array
    {
        $names = [];
        foreach ($this->parser->findNodes($tree, Node\Expr\CallLike::class) as $call) {
            if (! ($call instanceof Node\Expr\MethodCall || $call instanceof Node\Expr\StaticCall)
                || ! $call->name instanceof Node\Identifier || $call->name->toLowerString() !== 'register') {
                continue;
            }
            $application = $call instanceof Node\Expr\StaticCall
                ? $call->class instanceof Node\Name && strcasecmp($call->class->getLast(), 'App') === 0
                : ($call->var instanceof Node\Expr\PropertyFetch && $call->var->var instanceof Node\Expr\Variable && $call->var->var->name === 'this'
                    && $call->var->name instanceof Node\Identifier && $call->var->name->toString() === 'app')
                    || ($call->var instanceof Node\Expr\Variable && $call->var->name === 'app')
                    || ($call->var instanceof Node\Expr\FuncCall && $call->var->name instanceof Node\Name && strtolower($call->var->name->toString()) === 'app' && $call->var->args === []);
            if (! $application) {
                continue;
            }
            $provider = $this->registeredProvider($call);
            if ($provider === []) {
                return null;
            }
            array_push($names, ...$provider);
        }

        return $names;
    }

    /**
     * Whether a file may load route files in a way the walk of the registrations does not
     * follow, as a cheap read of its text tells, erring towards yes: unless $namesRouter says
     * it is known to, it may name the router (the word router, the Router class, the
     * Registrar contract, a Route facade call or import, a group() or loadRoutesFrom() call)
     * or a filesystem; and it gives group() something other than a closure, calls
     * loadRoutesFrom() or a filesystem's require methods, or requires or includes a path
     * that names routes/, a variable or a call.
     */
    private function mayLoadRouteFiles(string $file, bool $namesRouter = false): bool
    {
        $code = is_file($file) ? file_get_contents($file) : false;
        if (! is_string($code) || (! $namesRouter && preg_match('/router|registrar|route::|facades\\\\route|->\s*group\s*\(|loadroutesfrom|requireonce|getrequire|files|filesystem|include|require|file::/i', $code) !== 1)) {
            return false;
        }
        if (preg_match('/\bgroup\s*\(\s*(?!(?:static\s+)?(?:function|fn)\b)|loadRoutesFrom\s*\(|\brequire(?:Once)?\s*\(|getRequire\s*\(|->\s*register\s*\(|App::register\s*\(/i', $code) === 1) {
            return true;
        }

        // A require or include of a literal path, alone or under __DIR__ or a path helper,
        // that names no route file loads a known file
        preg_match_all('/\b(?:require|include)(?:_once)?\b([^;]*)/i', $code, $includes);
        foreach ($includes[1] as $path) {
            if (stripos($path, 'routes') !== false
                || preg_match('/^\s*\(?\s*(?:(?:__DIR__\s*\.\s*)?[\'"][^\'"$]*[\'"]|(?:base|app|config|storage|database|resource|public|lang)_path\(\s*[\'"][^\'"$]*[\'"]\s*\))\s*\)?\s*$/i', $path) !== 1) {
                return true;
            }
        }

        return false;
    }

    /**
     * The group() calls a tree makes on the withMiddleware() configurator, by spl_object_id():
     * on the first parameter of the closure or arrow function given to the withMiddleware()
     * of a chain Application::configure() starts,
     * directly or through a chain of its calls, each returning the configurator, when the
     * callback leaves the parameter as it was (see RouteAuthVisitor::leavesVariable()), so it
     * holds nothing but the Middleware instance Laravel calls it with.
     *
     * @param  array<Node>  $tree
     * @return array<int, true>
     */
    private function configuratorGroups(RouteAuthVisitor $reader, array $tree): array
    {
        // The walk resolved the tree's names, but read them here whatever reached it first
        $tree = $this->resolveNamesForMatching($tree);
        $groups = [];
        foreach ($this->parser->findNodes($tree, Node\Expr\MethodCall::class) as $with) {
            if (! $with instanceof Node\Expr\MethodCall || ! $with->name instanceof Node\Identifier || $with->name->toLowerString() !== 'withmiddleware') {
                continue;
            }
            $builder = $with->var;
            while ($builder instanceof Node\Expr\MethodCall) {
                $builder = $builder->var;
            }
            if (! $builder instanceof Node\Expr\StaticCall || ! $this->configuresApplication($builder)) {
                continue;
            }
            $callback = $this->callArgument($with, 0, 'callback');
            $param = $callback instanceof Node\Expr\Closure || $callback instanceof Node\Expr\ArrowFunction ? $callback->params[0] ?? null : null;
            if ($param === null || $param->byRef || $param->variadic || ! $param->var instanceof Node\Expr\Variable || ! is_string($param->var->name)) {
                continue;
            }
            $body = $callback instanceof Node\Expr\ArrowFunction ? [$callback->expr] : ($callback instanceof Node\Expr\Closure ? $callback->stmts : []);
            if (! $reader->leavesVariable($body, $param->var->name)) {
                continue;
            }
            foreach ($this->configuratorCalls($this->parser, $body) as $call) {
                $root = $call->var;
                while ($root instanceof Node\Expr\MethodCall) {
                    $root = $root->var;
                }
                if ($call->name instanceof Node\Identifier && $call->name->toLowerString() === 'group' && $root instanceof Node\Expr\Variable && $root->name === $param->var->name) {
                    $groups[spl_object_id($call)] = true;
                }
            }
        }

        return $groups;
    }

    /**
     * The route files a file's tree loads in ways its walk (see
     * BootstrapRouteParser::routeFileWalk()) does not record: a group() on anything but a
     * facade other than Route the walk does not read as made on the router, a
     * loadRoutesFrom() not on $this, and a filesystem's require(), requireOnce() or
     * getRequire(). Null when one of them, or a group the walk finds made on the router, is
     * given a path that cannot be read, or a require or include inside code that registers
     * routes (see {@see self::routeRegisteringCode()}) is, as it may load any route file. A
     * closure loads no file but through its body, and neither does a variable holding one,
     * nor a parameter of a function the file declares, such as a macro's routes, nor, in
     * bootstrap/app.php ($bootstrap), a group() on the withMiddleware() configurator (see
     * {@see self::configuratorGroups()}), which defines a middleware group.
     *
     * @param  array<Node>  $tree
     * @param  array{groups: array<int, list<Node\Expr>>, closures: list<array{closure: Node, calls: non-empty-list<Node\Expr\MethodCall|Node\Expr\StaticCall>}>}  $walk
     * @return list<string>|null
     */
    private function unfollowedRouteFileLoads(BootstrapRouteParser $routeParser, RouteAuthVisitor $reader, array $tree, array $walk, string $dir, bool $bootstrap = false): ?array
    {
        $configurator = $bootstrap ? $this->configuratorGroups($reader, $tree) : [];
        // One read of the tree: the parameters typed as closures, the calls, and the code that
        // registers routes
        $parameters = [];
        $calls = [];
        $code = array_column($walk['closures'], 'closure');
        $classes = [];
        foreach ($this->parser->findNodes($tree, Node::class) as $node) {
            // A parameter only a closure can be given loads no file but through its body
            $closureType = $node instanceof Node\Param ? ($node->type instanceof Node\NullableType ? $node->type->type : $node->type) : null;
            if ($node instanceof Node\Param && $node->var instanceof Node\Expr\Variable && is_string($node->var->name)
                && (($closureType instanceof Node\Name && strcasecmp($closureType->getLast(), 'Closure') === 0)
                    || ($closureType instanceof Node\Identifier && $closureType->toLowerString() === 'callable'))) {
                $parameters[$node->var->name] = true;
            }
            if (($node instanceof Node\Expr\MethodCall || $node instanceof Node\Expr\StaticCall) && $node->name instanceof Node\Identifier) {
                $calls[] = $node;
            }
            if ($node instanceof Node\Stmt\Class_) {
                $classes[] = $node;
            }
        }

        $hierarchy = new ClassHierarchyIndex;
        foreach ($classes as $class) {
            if ($class->namespacedName instanceof Node\Name) {
                $hierarchy->record($class->namespacedName->toString(), $class->extends !== null ? $this->resolvedName($class->extends) : null, []);
            }
        }
        foreach ($classes as $class) {
            if ($this->extendsClassNamed($class, $hierarchy, '/^RouteServiceProvider$/i')) {
                foreach ($class->getMethods() as $method) {
                    if (str_starts_with($method->name->toLowerString(), 'map')) {
                        $code[] = $method;
                    }
                }
            }
        }

        $loads = [];
        foreach ($calls as $call) {
            $name = $call->name instanceof Node\Identifier ? $call->name->toLowerString() : '';
            if ($call instanceof Node\Expr\MethodCall) {
                $arguments = match ($name) {
                    'withrouting' => array_filter([$this->withRoutingArgument($call, 'then'), $this->withRoutingArgument($call, 'using')]),
                    'routes', 'loadroutesusing' => array_map(fn (Node\Arg $arg): Node\Expr => $arg->value, $call->getArgs()),
                    default => [],
                };
                foreach ($arguments as $argument) {
                    $callback = BootstrapRouteParser::heldValue($argument);
                    if ($callback instanceof Node\Expr\Closure || $callback instanceof Node\Expr\ArrowFunction) {
                        $code[] = $callback;
                    }
                }
            }

            $root = $this->chainRoot($call);
            $followed = isset($walk['groups'][spl_object_id($call)]);
            // A class whose name does not name a route or router, such as the Schedule facade,
            // is no router
            $facade = $root instanceof Node\Expr\StaticCall && $root->class instanceof Node\Name
                && stripos($this->resolvedName($root->class), 'route') === false;
            if ($name === 'group' && ! $followed && isset($configurator[spl_object_id($call)])) {
                continue;
            }
            if ($name === 'group' && ($followed || ! $facade)) {
                // Router::group() takes its attribute array first
                $attributes = count($call->args) > 1 && $call->args[0] instanceof Node\Arg ? $call->args[0]->value : null;
                foreach ($walk['groups'][spl_object_id($call)] ?? $routeParser->groupRoutes($call->args) as $entry) {
                    $held = BootstrapRouteParser::heldValue($entry);
                    if ($held instanceof Node\Expr\Closure || $held instanceof Node\Expr\ArrowFunction) {
                        $code[] = $held;

                        continue;
                    }
                    if ($entry === $attributes || ($entry instanceof Node\Expr\Variable && $held === $entry && is_string($entry->name) && isset($parameters[$entry->name]))) {
                        continue;
                    }
                    $paths = $this->routeFilePaths($routeParser, $entry, $dir);
                    if ($paths === null) {
                        return null;
                    }
                    // The walk records the loads of the groups it reads as made on the router
                    if (! $followed) {
                        array_push($loads, ...$paths);
                    }
                }

                continue;
            }

            $receiver = $call instanceof Node\Expr\MethodCall ? $call->var : null;
            // Any require method on an object, as a filesystem may be reached any way, and on
            // the File facade by any import alias
            $files = $call instanceof Node\Expr\MethodCall
                || ($call->class instanceof Node\Name && (strcasecmp($this->resolvedName($call->class), 'Illuminate\\Support\\Facades\\File') === 0
                    || strcasecmp($call->class->getLast(), 'File') === 0));
            $onThis = $receiver instanceof Node\Expr\Variable && $receiver->name === 'this';
            if ($name !== 'loadroutesfrom' && ! ($files && in_array($name, ['require', 'requireonce', 'getrequire'], true))) {
                continue;
            }

            $path = $call->getArgs()[0] ?? null;
            $paths = $path !== null ? $this->routeFilePaths($routeParser, $path->value, $dir) : null;
            if ($paths === null) {
                return null;
            }
            // The walk records $this->loadRoutesFrom() of a path it reads
            if (! ($name === 'loadroutesfrom' && $onThis)) {
                array_push($loads, ...$paths);
            }
        }

        foreach ($code as $registering) {
            foreach ($this->parser->findNodes([$registering], Node\Expr\Include_::class) as $include) {
                if ($include instanceof Node\Expr\Include_ && $routeParser->includedFile($include, $dir) === null) {
                    return null;
                }
            }
        }

        return $loads;
    }

    /**
     * The files of the providers the application lists (see
     * {@see self::readableProviderLists()}) outside app/, which the analyzed project's
     * composer.json maps to a file through its PSR-4 autoload or autoload-dev entries, the
     * longest prefix first. A provider under an App\ name is read from app/ (see
     * {@see self::mayLoadRouteFiles()}), and the framework's, or one an installed package's
     * namespace holds (vendor/composer/autoload_psr4.php), loads none of the application's
     * route files. Null when a list cannot be read, or a listed provider is found nowhere,
     * as it may load any.
     *
     * @return list<string>|null
     */
    private function listedProviderFiles(AstParser $apart): ?array
    {
        $listed = $this->readableProviderLists($apart);

        return $listed !== null ? $this->providerFiles($listed, $apart) : null;
    }

    /**
     * The files of providers outside app/ (see {@see self::listedProviderFiles()}), null when
     * one is found nowhere.
     *
     * @param  list<string>  $listed
     * @return list<string>|null
     */
    private function providerFiles(array $listed, AstParser $apart): ?array
    {
        $composer = $this->buildPath('composer.json');
        $json = is_file($composer) ? json_decode((string) file_get_contents($composer), true) : null;

        $prefixes = [];
        foreach (['autoload', 'autoload-dev'] as $section) {
            $psr4 = is_array($json) && is_array($json[$section] ?? null) && is_array($json[$section]['psr-4'] ?? null) ? $json[$section]['psr-4'] : [];
            foreach ($psr4 as $prefix => $dirs) {
                foreach (is_array($dirs) ? $dirs : [$dirs] as $dir) {
                    if (is_string($prefix) && is_string($dir)) {
                        $prefixes[] = [ltrim($prefix, '\\'), rtrim($dir, '/')];
                    }
                }
            }
        }
        usort($prefixes, fn (array $a, array $b): int => strlen($b[0]) <=> strlen($a[0]));

        $files = [];
        $packages = null;
        foreach ($listed as $provider) {
            if (str_starts_with(strtolower($provider), 'illuminate\\')
                || (str_starts_with(strtolower($provider), 'app\\') && is_file($this->buildPath('app/'.str_replace('\\', '/', substr($provider, 4)).'.php')))) {
                continue;
            }
            foreach ($prefixes as [$prefix, $dir]) {
                $file = $this->buildPath(($dir !== '' ? $dir.'/' : '').str_replace('\\', '/', substr($provider, strlen($prefix))).'.php');
                if (str_starts_with($provider, $prefix) && is_file($file)) {
                    $files[] = $file;

                    continue 2;
                }
            }

            $packages ??= $this->packageNamespaces($apart);
            foreach ($packages as $namespace) {
                if (str_starts_with($provider, $namespace)) {
                    continue 2;
                }
            }

            return null;
        }

        return array_values(array_unique($files));
    }

    /**
     * The providers the application lists: those bootstrap/providers.php returns, those under
     * 'providers' in config/app.php, and those bootstrap/app.php passes to withProviders(),
     * each list a literal one, array_merge() of such lists, or the framework's
     * ServiceProvider::defaultProviders(), merge()d with one or not, as ->toArray(). The two
     * files bootstrap/app.php does not register routes in are parsed apart. Null when a list
     * or an entry is in any other form, or a file does not parse.
     *
     * @return list<string>|null
     */
    private function readableProviderLists(AstParser $apart): ?array
    {
        $lists = [];
        foreach (['bootstrap/providers.php', 'config/app.php'] as $relative) {
            $file = $this->buildPath($relative);
            if (! is_file($file)) {
                continue;
            }
            $ast = $this->resolveNamesForMatching($apart->parseFile($file));
            if ($apart->hasFailure($file)) {
                return null;
            }
            foreach ($ast as $statement) {
                if ($statement instanceof Node\Stmt\Use_ || $statement instanceof Node\Stmt\Declare_ || $statement instanceof Node\Stmt\Nop) {
                    continue;
                }
                if (! $statement instanceof Node\Stmt\Return_ || $statement->expr === null) {
                    return null;
                }
                if ($relative === 'bootstrap/providers.php') {
                    $lists[] = $statement->expr;

                    continue;
                }
                if (! $statement->expr instanceof Node\Expr\Array_) {
                    return null;
                }
                foreach ($statement->expr->items as $item) {
                    if ($item instanceof Node\Expr\ArrayItem && $item->key instanceof Node\Scalar\String_ && $item->key->value === 'providers') {
                        $lists[] = $item->value;
                    }
                }
            }
        }

        $bootstrap = $this->buildPath('bootstrap/app.php');
        $ast = is_file($bootstrap) ? $this->resolveNamesForMatching($this->parser->parseFile($bootstrap)) : [];
        foreach ($this->parser->findMethodCalls($ast, 'withProviders') as $call) {
            $argument = $call instanceof Node\Expr\MethodCall ? ($call->getArgs()[0] ?? null) : null;
            if ($argument !== null) {
                $lists[] = BootstrapRouteParser::heldValue($argument->value);
            }
        }

        $providers = [];
        foreach ($lists as $list) {
            $read = $this->providerList($list);
            if ($read === null) {
                return null;
            }
            array_push($providers, ...$read);
        }

        return $providers;
    }

    /**
     * The providers a provider list names (see {@see self::readableProviderLists()}), null
     * when it is in another form.
     *
     * @return list<string>|null
     */
    private function providerList(Node\Expr $list): ?array
    {
        if ($list instanceof Node\Expr\Array_) {
            $providers = [];
            foreach ($list->items as $item) {
                $value = $item instanceof Node\Expr\ArrayItem && ! $item->unpack ? $item->value : null;
                if ($value instanceof Node\Expr\ClassConstFetch && $value->class instanceof Node\Name) {
                    $providers[] = $this->resolvedName($value->class);
                } elseif ($value instanceof Node\Scalar\String_) {
                    $providers[] = ltrim($value->value, '\\');
                } else {
                    return null;
                }
            }

            return $providers;
        }

        if ($list instanceof Node\Expr\FuncCall && $list->name instanceof Node\Name && strtolower($list->name->toString()) === 'array_merge') {
            $providers = [];
            foreach ($list->args as $arg) {
                $read = $arg instanceof Node\Arg && ! $arg->unpack ? $this->providerList($arg->value) : null;
                if ($read === null) {
                    return null;
                }
                array_push($providers, ...$read);
            }

            return $providers;
        }

        // ServiceProvider::defaultProviders()[->merge([...])]->toArray()
        if ($list instanceof Node\Expr\MethodCall && $list->name instanceof Node\Identifier && $list->name->toLowerString() === 'toarray') {
            $inner = $list->var;
            $merged = [];
            if ($inner instanceof Node\Expr\MethodCall && $inner->name instanceof Node\Identifier && $inner->name->toLowerString() === 'merge') {
                $argument = $inner->getArgs()[0] ?? null;
                $merged = $argument !== null ? $this->providerList($argument->value) : null;
                $inner = $inner->var;
            }
            if ($merged !== null && $inner instanceof Node\Expr\StaticCall && $inner->name instanceof Node\Identifier && $inner->name->toLowerString() === 'defaultproviders') {
                return $merged;
            }
        }

        return null;
    }

    /**
     * The namespace prefixes of the installed packages: the keys of the PSR-4 map Composer
     * generates in vendor/composer/autoload_psr4.php whose directories are under the vendor
     * directory ($vendorDir), read from its tree.
     *
     * @return list<string>
     */
    private function packageNamespaces(AstParser $apart): array
    {
        $file = $this->buildPath('vendor/composer/autoload_psr4.php');
        $namespaces = [];
        foreach (is_file($file) ? $apart->findNodes($apart->parseFile($file), Node\Expr\ArrayItem::class) : [] as $item) {
            if (! $item instanceof Node\Expr\ArrayItem || ! $item->key instanceof Node\Scalar\String_ || ! $item->value instanceof Node\Expr\Array_) {
                continue;
            }
            $vendor = $item->value->items !== [];
            foreach ($item->value->items as $directory) {
                $vendor = $vendor && $directory instanceof Node\Expr\ArrayItem && $directory->value instanceof Node\Expr\BinaryOp\Concat
                    && $directory->value->left instanceof Node\Expr\Variable && $directory->value->left->name === 'vendorDir';
            }
            if ($vendor) {
                $namespaces[] = $item->key->value;
            }
        }

        return $namespaces;
    }

    /**
     * The key of the route file at a path, as the prefix and middleware maps hold it: the
     * path it is listed under relative to routes/, which for a file directly under routes/
     * is its basename, so a nested routes/partners/web.php is kept apart from routes/web.php.
     * The listed path is read, not where a symbolic link leads, so a link keeps the key of the
     * place it is listed at. A path outside routes/ is keyed by its basename.
     */
    private function routeFileRelativeKey(string $file): string
    {
        $path = str_replace('\\', '/', $file);
        foreach (array_unique([$this->buildPath('routes'), $this->getBasePath().'/routes']) as $dir) {
            $dir = rtrim(str_replace('\\', '/', $dir), '/').'/';
            if (str_starts_with($path, $dir)) {
                $relative = substr($path, strlen($dir));

                return str_contains($relative, '/') ? $relative : basename($file);
            }
        }

        return basename($file);
    }

    /**
     * The key a literal route file path names (see {@see self::routeFileRelativeKey()}): the
     * part after its routes/ directory, such as admin/web.php for base_path('routes/admin/web.php')
     * or web.php for __DIR__.'/../routes/web.php', and the basename of any other path.
     */
    private function routesRelativeName(string $path): string
    {
        return preg_match('~(?:^|/)routes/(.+)$~', str_replace('\\', '/', $path), $match) === 1 ? $match[1] : basename($path);
    }

    /**
     * The basename a route file directly under routes/ is keyed by: the name the directory
     * lists for it, so a path naming it in another case on a filesystem that ignores case is
     * the same file.
     */
    private function routeFileKey(string $file): string
    {
        $name = basename($file);
        $listed = is_dir(dirname($file)) ? (scandir(dirname($file)) ?: []) : [];
        if (in_array($name, $listed, true)) {
            return $name;
        }
        foreach ($listed as $entry) {
            if (strcasecmp($entry, $name) === 0) {
                return $entry;
            }
        }

        return $name;
    }

    /**
     * The files a group() routes argument or a loadRoutesFrom() path names: a path, or each
     * path of a list, a variable read as the value the walk knows it holds, and a call the
     * walk computes the path of as that path; none for a closure or arrow function. Null
     * when one cannot be read.
     *
     * @return list<string>|null
     */
    private function routeFilePaths(BootstrapRouteParser $routeParser, Node\Expr $value, string $dir): ?array
    {
        $value = BootstrapRouteParser::heldValue($value);
        $computed = $value->getAttribute(BootstrapRouteParser::HELD_VALUE);
        if ($value instanceof Node\Expr\MethodCall && $computed instanceof Node\Expr) {
            $value = $computed;
        }

        if ($value instanceof Node\Expr\Closure || $value instanceof Node\Expr\ArrowFunction) {
            return [];
        }

        if ($value instanceof Node\Expr\Array_) {
            $paths = [];
            foreach ($value->items as $item) {
                $listed = $item instanceof Node\Expr\ArrayItem && ! $item->unpack ? $this->routeFilePaths($routeParser, $item->value, $dir) : null;
                if ($listed === null) {
                    return null;
                }
                array_push($paths, ...$listed);
            }

            return $paths;
        }

        $file = $routeParser->groupRouteFile($value, $dir);

        return $file !== null ? [$file] : null;
    }

    /**
     * Whether a withRouting() file argument names each of its files in a form
     * {@see self::extractRouteFileBasenames()} reads: a path, or a list of them, a variable
     * holding either read as its value.
     */
    private function routeFileArgumentReadable(Node\Expr $expr): bool
    {
        $expr = BootstrapRouteParser::heldValue($expr);
        $entries = [$expr];
        if ($expr instanceof Node\Expr\Array_) {
            $entries = [];
            foreach ($expr->items as $item) {
                if (! $item instanceof Node\Expr\ArrayItem || $item->unpack) {
                    return false;
                }
                $entries[] = BootstrapRouteParser::heldValue($item->value);
            }
        }

        foreach ($entries as $entry) {
            if (! $entry instanceof Node\Scalar\String_ && ! ($entry instanceof Node\Expr\BinaryOp\Concat && $entry->right instanceof Node\Scalar\String_)
                && $this->extractBasePathRouteFile($entry) === null) {
                return false;
            }
        }

        return true;
    }

    /**
     * A path's directory, with separators normalized as the route parser normalizes paths.
     */
    private function normalizedDirname(string $path): string
    {
        return dirname(str_replace('\\', '/', $path));
    }

    /**
     * The calls under the given nodes, by spl_object_id().
     *
     * @param  array<Node>  $nodes
     * @return array<int, true>
     */
    private function callIds(array $nodes): array
    {
        $ids = [];
        foreach ($this->parser->findNodes($nodes, Node\Expr\CallLike::class) as $call) {
            $ids[spl_object_id($call)] = true;
        }

        return $ids;
    }

    /**
     * The calls, by spl_object_id(), a file under app/Providers/ makes when Laravel runs its
     * service providers: those in a provider's boot() and register(), which Laravel calls,
     * and, in a RouteServiceProvider, in map(), which RouteServiceProvider::loadRoutes()
     * calls, and in each method of the same class one of those calls on $this, self or
     * static, at any depth. A class is a provider when a class it extends, as the file's
     * declarations read, is named *ServiceProvider, and a RouteServiceProvider when one is
     * named RouteServiceProvider. A method reached any other way, such as through a
     * callable array, is not read.
     *
     * Only code that runs when the provider does counts: an abstract provider's entry method
     * is skipped when a subclass the file declares overrides it without calling parent::,
     * and a method is read as {@see self::runningCalls()} reads it.
     *
     * @return array<int, true>
     */
    private function providerRegistrationCalls(string $file): array
    {
        $ast = is_file($file) ? $this->parser->parseFile($file) : [];
        $classes = array_filter(
            $this->parser->findNodes($ast, Node\Stmt\Class_::class),
            fn (Node $class): bool => $class instanceof Node\Stmt\Class_,
        );

        $hierarchy = new ClassHierarchyIndex;
        foreach ($classes as $class) {
            if ($class->namespacedName instanceof Node\Name) {
                $hierarchy->record($class->namespacedName->toString(), $class->extends !== null ? $this->resolvedName($class->extends) : null, []);
            }
        }

        $ids = [];
        foreach ($classes as $class) {
            if (! $this->extendsClassNamed($class, $hierarchy, '/ServiceProvider$/i')) {
                continue;
            }
            $entries = $this->extendsClassNamed($class, $hierarchy, '/^RouteServiceProvider$/i') ? ['boot', 'register', 'map'] : ['boot', 'register'];
            if ($class->isAbstract()) {
                $entries = array_values(array_filter($entries, fn (string $entry): bool => ! $this->overriddenInFile($class, $classes, $entry)));
            }

            $methods = [];
            foreach ($class->getMethods() as $method) {
                $methods[$method->name->toLowerString()] = $method;
            }

            $pending = array_values(array_intersect($entries, array_keys($methods)));
            $reached = array_fill_keys($pending, true);
            while ($pending !== []) {
                $method = $methods[array_pop($pending)];
                foreach ($this->runningCalls($method) as $call) {
                    $ids[spl_object_id($call)] = true;

                    $callee = $this->ownMethodCallee($call);
                    if ($callee !== null && isset($methods[$callee]) && ! isset($reached[$callee])) {
                        $reached[$callee] = true;
                        $pending[] = $callee;
                    }
                }
            }
        }

        return $ids;
    }

    /**
     * The calls a method makes when it runs: those in its statements up to its first
     * top-level return, less those in a closure or arrow function it assigns to a variable
     * it reads nowhere else, which it never calls.
     *
     * @return list<Node\Expr\CallLike>
     */
    private function runningCalls(Node\Stmt\ClassMethod $method): array
    {
        $statements = [];
        foreach ($method->stmts ?? [] as $statement) {
            $statements[] = $statement;
            if ($statement instanceof Node\Stmt\Return_) {
                break;
            }
        }

        $reads = [];
        foreach ($this->parser->findNodes([$method], Node\Expr\Variable::class) as $variable) {
            if ($variable instanceof Node\Expr\Variable && is_string($variable->name)) {
                $reads[$variable->name] = ($reads[$variable->name] ?? 0) + 1;
            }
        }

        $uncalled = [];
        foreach ($statements as $statement) {
            if ($statement instanceof Node\Stmt\Expression && $statement->expr instanceof Node\Expr\Assign
                && $statement->expr->var instanceof Node\Expr\Variable && is_string($statement->expr->var->name)
                && ($statement->expr->expr instanceof Node\Expr\Closure || $statement->expr->expr instanceof Node\Expr\ArrowFunction)
                && $reads[$statement->expr->var->name] === 1) {
                $uncalled += $this->callIds([$statement->expr->expr]);
            }
        }

        return array_values(array_filter(
            $this->parser->findNodes($statements, Node\Expr\CallLike::class),
            fn (Node $call): bool => $call instanceof Node\Expr\CallLike && ! isset($uncalled[spl_object_id($call)]),
        ));
    }

    /**
     * Whether a class among $classes extends $class and declares $method without calling
     * parent::$method(), so $class's own never runs for it.
     *
     * @param  array<Node\Stmt\Class_>  $classes
     */
    private function overriddenInFile(Node\Stmt\Class_ $class, array $classes, string $method): bool
    {
        if ($class->namespacedName === null) {
            return false;
        }

        foreach ($classes as $subclass) {
            $override = $subclass->getMethod($method);
            if ($override === null || $subclass->extends === null
                || strcasecmp($this->resolvedName($subclass->extends), $class->namespacedName->toString()) !== 0) {
                continue;
            }

            $callsParent = false;
            foreach ($this->parser->findNodes([$override], Node\Expr\StaticCall::class) as $call) {
                $callsParent = $callsParent || ($call instanceof Node\Expr\StaticCall && $call->class instanceof Node\Name
                    && $call->class->toLowerString() === 'parent' && $call->name instanceof Node\Identifier && $call->name->toLowerString() === $method);
            }
            if (! $callsParent) {
                return true;
            }
        }

        return false;
    }

    /**
     * The calls, by spl_object_id(), the service providers Laravel provably registers make
     * when it runs them: those bootstrap/providers.php returns, config/app.php lists under
     * 'providers' (see {@see self::mergedProviders()}) and bootstrap/app.php passes to
     * withProviders() (see {@see self::listedProviders()}), and those a provider so
     * registered registers in turn (see {@see self::registeredProvider()}). Each provider
     * runs its boot() and register(), and map() when it extends a RouteServiceProvider, as
     * the nearest class declaring each, itself or a parent, declares it, a parent's only
     * through parent::; and each method of the class it calls on $this, self or static, read
     * as {@see self::runningCalls()} reads them. A class is read only from the file declaring
     * its subclass or the one under app/ Laravel's convention gives an App\ class (see
     * {@see self::appClass()}).
     *
     * @return array<int, true>
     */
    private function registeredProviderCalls(): array
    {
        $pending = $this->listedProviders();
        $seen = [];
        $ids = [];
        while ($pending !== []) {
            $provider = array_pop($pending);
            if (isset($seen[strtolower($provider)])) {
                continue;
            }
            $seen[strtolower($provider)] = true;

            // The class and the parents read, nearest first
            $lineage = [];
            $found = $this->appClass($provider);
            while ($found !== null && count($lineage) < 10) {
                [$class, $ast] = $found;
                $lineage[] = $class;
                $found = $class->extends !== null ? $this->appClass($this->resolvedName($class->extends), $ast) : null;
            }

            $routeProvider = false;
            foreach ($lineage as $class) {
                $parent = $class->extends !== null ? explode('\\', $this->resolvedName($class->extends)) : [''];
                $routeProvider = $routeProvider || strcasecmp(end($parent), 'RouteServiceProvider') === 0;
            }

            // Each [depth to look the method up from, method name, whether it may not run] still
            // to read. RouteServiceProvider::loadRoutes() calls map() only when no routes()
            // callback is set, so beside a routes() call map() may not run
            $methods = $lineage === [] ? [] : [[0, 'boot', false], [0, 'register', false]];
            if ($routeProvider && $lineage !== []) {
                $methods[] = [0, 'map', $this->callsRoutes($lineage)];
            }
            $reached = [];
            while ($methods !== []) {
                [$from, $name, $conditional] = array_pop($methods);
                foreach (array_slice($lineage, $from, null, true) as $depth => $class) {
                    $method = $class->getMethod($name);
                    if ($method === null) {
                        continue;
                    }
                    $key = $depth.':'.$name.':'.($conditional ? 'conditional' : 'runs');
                    if (! isset($reached[$key])) {
                        $reached[$key] = true;
                        array_push($methods, ...$this->readProviderMethod($method, $depth, $conditional, $ids, $pending));
                    }

                    break;
                }
            }
        }

        return $ids;
    }

    /**
     * Record the calls a provider method declared at $depth of its lineage surely runs into
     * $ids, and the providers it surely registers into $pending, returning the methods it
     * calls on the provider as [depth to look the method up from, method name, whether it may
     * not run]. A call in a method that may not run, or in a conditional part of this one
     * (see {@see self::conditionalCallIds()}), may not run, so is not recorded.
     *
     * @param  array<int, true>  $ids
     * @param  list<string>  $pending
     * @return list<array{int, string, bool}>
     */
    private function readProviderMethod(Node\Stmt\ClassMethod $method, int $depth, bool $conditional, array &$ids, array &$pending): array
    {
        $branches = $this->conditionalCallIds($method->stmts ?? []);
        $callees = [];
        foreach ($this->runningCalls($method) as $call) {
            $mayNotRun = $conditional || isset($branches[spl_object_id($call)]);
            if (! $mayNotRun) {
                $ids[spl_object_id($call)] = true;
                array_push($pending, ...$this->registeredProvider($call));
            }

            $callee = $this->ownMethodCallee($call);
            if ($callee !== null) {
                $callees[] = [0, $callee, $mayNotRun];
            }
            if ($call instanceof Node\Expr\StaticCall && $call->class instanceof Node\Name && $call->class->toLowerString() === 'parent'
                && $call->name instanceof Node\Identifier) {
                $callees[] = [$depth + 1, $call->name->toLowerString(), $mayNotRun];
            }
        }

        return $callees;
    }

    /**
     * The calls, by spl_object_id(), in the parts of these statements that run only on some
     * condition: an if, elseif or else body, a switch case, a match arm, a ternary or ?:
     * operand, the right operand of &&, ||, and, or or ??, and a loop body.
     *
     * @param  array<Node>  $statements
     * @return array<int, true>
     */
    private function conditionalCallIds(array $statements): array
    {
        $parts = [];
        foreach ($this->parser->findNodes($statements, Node::class) as $node) {
            array_push($parts, ...match (true) {
                $node instanceof Node\Stmt\If_ => [...$node->stmts, ...$node->elseifs, ...($node->else !== null ? [$node->else] : [])],
                $node instanceof Node\Stmt\Switch_ => $node->cases,
                $node instanceof Node\Expr\Match_ => $node->arms,
                $node instanceof Node\Expr\Ternary => [...($node->if !== null ? [$node->if] : []), $node->else],
                $node instanceof Node\Expr\BinaryOp\BooleanAnd, $node instanceof Node\Expr\BinaryOp\BooleanOr,
                $node instanceof Node\Expr\BinaryOp\LogicalAnd, $node instanceof Node\Expr\BinaryOp\LogicalOr,
                $node instanceof Node\Expr\BinaryOp\Coalesce => [$node->right],
                $node instanceof Node\Stmt\For_, $node instanceof Node\Stmt\Foreach_, $node instanceof Node\Stmt\While_,
                $node instanceof Node\Stmt\Do_ => $node->stmts,
                default => [],
            });
        }

        return $this->callIds($parts);
    }

    /**
     * Whether a class or one of its parents calls $this->routes(...), which sets the callback
     * RouteServiceProvider::loadRoutes() runs in place of map().
     *
     * @param  list<Node\Stmt\Class_>  $lineage
     */
    private function callsRoutes(array $lineage): bool
    {
        foreach ($this->parser->findNodes($lineage, Node\Expr\MethodCall::class) as $call) {
            if ($call instanceof Node\Expr\MethodCall && $call->var instanceof Node\Expr\Variable && $call->var->name === 'this'
                && $call->name instanceof Node\Identifier && $call->name->toLowerString() === 'routes') {
                return true;
            }
        }

        return false;
    }

    /**
     * The provider a register(...) call registers: a ::class constant, a new expression or
     * a class name string as its first argument, the name resolved. None for any other call
     * or argument.
     *
     * @return list<string>
     */
    private function registeredProvider(Node\Expr\CallLike $call): array
    {
        if (! ($call instanceof Node\Expr\MethodCall || $call instanceof Node\Expr\StaticCall)
            || ! $call->name instanceof Node\Identifier || $call->name->toLowerString() !== 'register') {
            return [];
        }

        $argument = $call->args[0] ?? null;
        $value = $argument instanceof Node\Arg ? $argument->value : null;

        return match (true) {
            $value instanceof Node\Expr\ClassConstFetch && $value->class instanceof Node\Name => [$this->resolvedName($value->class)],
            $value instanceof Node\Expr\New_ && $value->class instanceof Node\Name => [$this->resolvedName($value->class)],
            $value instanceof Node\Scalar\String_ => [ltrim($value->value, '\\')],
            default => [],
        };
    }

    /**
     * The providers the application lists: the ::class constants and class name strings in
     * the list bootstrap/providers.php returns, in config/app.php's 'providers', and in each
     * literal list bootstrap/app.php passes to withProviders(). An entry of another form is
     * not read.
     *
     * @return list<string>
     */
    private function listedProviders(): array
    {
        $listed = $this->listedProvidersBySource();

        return [...$listed['bootstrap'], ...$listed['config'], ...$listed['with']];
    }

    /**
     * The providers {@see self::listedProviders()} reads, by the list naming them:
     * bootstrap/providers.php's, config/app.php's 'providers' and those withProviders() is
     * given.
     *
     * @return array{bootstrap: list<string>, config: list<string>, with: list<string>}
     */
    private function listedProvidersBySource(): array
    {
        $lists = ['bootstrap' => [], 'config' => [], 'with' => []];

        $file = $this->buildPath('bootstrap/providers.php');
        foreach (is_file($file) ? $this->resolveNamesForMatching($this->parser->parseFile($file)) : [] as $statement) {
            if ($statement instanceof Node\Stmt\Return_ && $statement->expr !== null) {
                $lists['bootstrap'][] = $statement->expr;
            }
        }

        $file = $this->buildPath('config/app.php');
        foreach (is_file($file) ? $this->resolveNamesForMatching($this->parser->parseFile($file)) : [] as $statement) {
            foreach ($statement instanceof Node\Stmt\Return_ && $statement->expr instanceof Node\Expr\Array_ ? $statement->expr->items : [] as $item) {
                if ($item instanceof Node\Expr\ArrayItem && $item->key instanceof Node\Scalar\String_ && $item->key->value === 'providers') {
                    $lists['config'][] = $this->mergedProviders($item->value);
                }
            }
        }

        $file = $this->buildPath('bootstrap/app.php');
        $ast = is_file($file) ? $this->resolveNamesForMatching($this->parser->parseFile($file)) : [];
        foreach ($this->parser->findMethodCalls($ast, 'withProviders') as $call) {
            $argument = $call instanceof Node\Expr\MethodCall ? ($call->args[0] ?? null) : null;
            $lists['with'][] = $argument instanceof Node\Arg ? $argument->value : null;
        }

        $providers = ['bootstrap' => [], 'config' => [], 'with' => []];
        foreach ($lists as $source => $values) {
            foreach ($values as $list) {
                foreach ($list instanceof Node\Expr\Array_ ? $list->items : [] as $item) {
                    $value = $item instanceof Node\Expr\ArrayItem ? $item->value : null;
                    if ($value instanceof Node\Expr\ClassConstFetch && $value->class instanceof Node\Name) {
                        $providers[$source][] = $this->resolvedName($value->class);
                    } elseif ($value instanceof Node\Scalar\String_) {
                        $providers[$source][] = ltrim($value->value, '\\');
                    }
                }
            }
        }

        return $providers;
    }

    /**
     * The declaration of a class, with the tree of the file declaring it: read from $near,
     * the tree of the file declaring a subclass of it, or, for an App\ class, from the file
     * under app/ Laravel's convention places it in, with names resolved. Null when neither
     * declares it.
     *
     * @param  array<Node>  $near
     * @return array{Node\Stmt\Class_, array<Node>}|null
     */
    private function appClass(string $name, array $near = []): ?array
    {
        if ($near === []) {
            $key = strtolower($name);

            return array_key_exists($key, $this->appClassMemo)
                ? $this->appClassMemo[$key]
                : $this->appClassMemo[$key] = $this->readAppDeclaration($name, [], Node\Stmt\Class_::class);
        }

        return $this->readAppDeclaration($name, $near, Node\Stmt\Class_::class);
    }

    /**
     * Read the declaration {@see self::appClass()} returns, or, given Trait_, the trait
     * declared so.
     *
     * @template T of Node\Stmt\ClassLike
     *
     * @param  array<Node>  $near
     * @param  class-string<T>  $kind
     * @return array{T, array<Node>}|null
     */
    private function readAppDeclaration(string $name, array $near, string $kind): ?array
    {
        // The path the route parser reads app/Providers/ files under, so the trees are the same
        $file = $this->getBasePath().'/app/'.str_replace('\\', '/', substr($name, 4)).'.php';
        $conventional = str_starts_with(strtolower($name), 'app\\') && is_file($file) ? [$this->parser->parseFile($file)] : [];

        foreach ([$near, ...$conventional] as $ast) {
            $ast = $this->resolveNamesForMatching($ast);
            foreach ($this->parser->findNodes($ast, $kind) as $class) {
                if ($class instanceof $kind && $class->namespacedName !== null && strcasecmp($class->namespacedName->toString(), $name) === 0) {
                    return [$class, $ast];
                }
            }
        }

        return null;
    }

    /**
     * The list a config/app.php 'providers' value adds to the framework's own: a list, or
     * the list ServiceProvider::defaultProviders()->merge([...])->toArray() merges in.
     */
    private function mergedProviders(Node\Expr $value): ?Node\Expr
    {
        if ($value instanceof Node\Expr\MethodCall && $value->name instanceof Node\Identifier && $value->name->toLowerString() === 'toarray'
            && $value->var instanceof Node\Expr\MethodCall && $value->var->name instanceof Node\Identifier && $value->var->name->toLowerString() === 'merge'
            && $value->var->var instanceof Node\Expr\StaticCall && $value->var->var->name instanceof Node\Identifier
            && $value->var->var->name->toLowerString() === 'defaultproviders') {
            $merged = $value->var->args[0] ?? null;

            return $merged instanceof Node\Arg ? $merged->value : null;
        }

        return $value;
    }

    /**
     * The method, lowercase, a call makes on the object or class it is made in:
     * $this->name(...), self::name(...) or static::name(...). Null for any other call.
     */
    private function ownMethodCallee(Node $call): ?string
    {
        if ($call instanceof Node\Expr\MethodCall
            && $call->var instanceof Node\Expr\Variable && $call->var->name === 'this'
            && $call->name instanceof Node\Identifier) {
            return $call->name->toLowerString();
        }

        if ($call instanceof Node\Expr\StaticCall
            && $call->class instanceof Node\Name && in_array($call->class->toLowerString(), ['self', 'static'], true)
            && $call->name instanceof Node\Identifier) {
            return $call->name->toLowerString();
        }

        return null;
    }

    /**
     * Whether a class extends, directly or through classes the file declares, a class
     * whose short name matches $pattern, such as /ServiceProvider$/i for
     * Illuminate\Support\ServiceProvider or
     * Illuminate\Foundation\Support\Providers\RouteServiceProvider. The class's own name
     * is not read.
     */
    private function extendsClassNamed(Node\Stmt\Class_ $class, ClassHierarchyIndex $hierarchy, string $pattern): bool
    {
        $parent = $class->extends !== null ? $this->resolvedName($class->extends) : null;
        $seen = [];
        while ($parent !== null && ! isset($seen[ClassHierarchyIndex::key($parent)])) {
            $seen[ClassHierarchyIndex::key($parent)] = true;
            $segments = explode('\\', $parent);
            if (preg_match($pattern, end($segments)) === 1) {
                return true;
            }
            $parent = $hierarchy->parentOf($parent);
        }

        return false;
    }

    /**
     * A name as the route parser's walk resolved it, without a leading backslash.
     */
    private function resolvedName(Node\Name $name): string
    {
        $resolved = $name->getAttribute('resolvedName');

        return ltrim(($resolved instanceof Node\Name ? $resolved : $name)->toString(), '\\');
    }

    /**
     * The route files withRouting() registers: its web: files without a prefix, and its api:
     * files under its apiPrefix, or 'api' when no apiPrefix is given, each a path, or each
     * path of a list, as ApplicationBuilder::buildRoutingCallback() reads both, a variable
     * holding either read as its value. No api: file when the apiPrefix given cannot be read,
     * and none at all when withRouting() runs a using: callback in place of its own, which
     * never registers web: or api: (a then: callback makes it build its own again).
     *
     * @return array<string, non-empty-list<string>>
     */
    private function extractFollowedWithRoutingPrefixes(Node\Expr\MethodCall $call): array
    {
        $then = $this->withRoutingArgument($call, 'then');
        $using = $this->withRoutingArgument($call, 'using');
        if (($then === null || $this->isNullLiteral($then)) && $using !== null && ! $this->isNullLiteral($using)) {
            return [];
        }

        $map = [];
        $web = $this->withRoutingArgument($call, 'web');
        foreach ($web !== null ? $this->extractRouteFileBasenames($web) : [] as $file) {
            $map[$file][] = '';
        }

        $api = $this->withRoutingArgument($call, 'api');
        $apiPrefix = $this->withRoutingArgument($call, 'apiPrefix');
        $apiPrefix = $apiPrefix !== null ? BootstrapRouteParser::heldValue($apiPrefix) : new Node\Scalar\String_('api');
        if ($api === null || ! $apiPrefix instanceof Node\Scalar\String_) {
            return $map;
        }

        foreach ($this->extractRouteFileBasenames($api) as $file) {
            $map[$file][] = trim($apiPrefix->value, '/');
        }

        return $map;
    }

    /**
     * The routing callback withRouting() runs, as ApplicationBuilder::withRouting() picks
     * it: its then: callback when one is given, as it then builds its own routing callback
     * and never calls using:, otherwise its using: callback. A callback held in a variable
     * is read as the closure the variable holds. Null when it is neither a closure nor an
     * arrow function.
     */
    private function withRoutingCallback(Node\Expr\MethodCall $call): Node\Expr\Closure|Node\Expr\ArrowFunction|null
    {
        $then = $this->withRoutingArgument($call, 'then');
        $callback = $then !== null && ! $this->isNullLiteral($then) ? $then : $this->withRoutingArgument($call, 'using');
        $callback = $callback !== null ? BootstrapRouteParser::heldValue($callback) : null;

        return $callback instanceof Node\Expr\Closure || $callback instanceof Node\Expr\ArrowFunction ? $callback : null;
    }

    /**
     * The value withRouting() is given for parameter $name, by name or at its position
     * in ApplicationBuilder::withRouting(), or null when it is not given.
     */
    private function withRoutingArgument(Node\Expr\MethodCall $call, string $name): ?Node\Expr
    {
        $position = array_search($name, self::WITH_ROUTING_PARAMETERS, true);

        foreach ($call->args as $index => $arg) {
            if (! ($arg instanceof Node\Arg) || $arg->unpack) {
                continue;
            }

            if ($arg->name !== null ? $arg->name->toString() === $name : $index === $position) {
                return $arg->value;
            }
        }

        return null;
    }

    /**
     * Whether an expression is the null literal, which withRouting() reads as no argument.
     */
    private function isNullLiteral(Node\Expr $expr): bool
    {
        return $expr instanceof Node\Expr\ConstFetch && $expr->name->toLowerString() === 'null';
    }

    /**
     * Extract the basenames of the route files directly under routes/ a withRouting file
     * argument names: a path, or each path of a list, a variable holding either read as
     * its value. A path is a string literal, a __DIR__.'/../routes/api.php' style concat or
     * a base_path('routes/api.php') call.
     *
     * @return list<string>
     */
    private function extractRouteFileBasenames(Node\Expr $expr): array
    {
        $expr = BootstrapRouteParser::heldValue($expr);

        $entries = [$expr];
        if ($expr instanceof Node\Expr\Array_) {
            $entries = [];
            foreach ($expr->items as $item) {
                if ($item instanceof Node\Expr\ArrayItem) {
                    $entries[] = BootstrapRouteParser::heldValue($item->value);
                }
            }
        }

        $basenames = [];
        foreach ($entries as $entry) {
            $path = null;
            if ($entry instanceof Node\Scalar\String_) {
                $path = $entry->value;
            } elseif ($entry instanceof Node\Expr\BinaryOp\Concat && $entry->right instanceof Node\Scalar\String_) {
                $path = $entry->right->value;
            } elseif ($this->extractBasePathRouteFile($entry) !== null && $entry instanceof Node\Expr\FuncCall
                && ($arg = $entry->args[0]->value ?? null) instanceof Node\Scalar\String_) {
                $path = $arg->value;
            }

            if ($path !== null && str_ends_with($path, '.php')
                && preg_match('~(^|/)routes$~', $this->normalizedDirname($path)) === 1) {
                $basenames[] = basename($path);
            }
        }

        return $basenames;
    }

    /**
     * The prefix the given group calls, outermost first, register their routes under, with
     * $prefix the one they are registered within: each group's prefix appended to the one
     * before it, as RouteGroup::formatPrefix() merges a group's attributes into the group
     * stack. A group that sets none keeps the prefix before it. Null when a group's prefix
     * cannot be read (see {@see self::groupLayerPrefix()}).
     *
     * @param  list<Node\Expr\MethodCall|Node\Expr\StaticCall>  $calls
     */
    private function composeGroupPrefixes(BootstrapRouteParser $routeParser, array $calls, string $prefix): ?string
    {
        foreach ($calls as $call) {
            $layer = $this->groupLayerPrefix($routeParser, $call);
            if ($layer === null) {
                return null;
            }
            if ($layer !== '') {
                $prefix = trim($prefix, '/').'/'.trim($layer, '/');
            }
        }

        return trim($prefix, '/');
    }

    /**
     * The prefix one group call on the router sets, '' when it sets none, or null when it
     * cannot be read.
     *
     * A ->group() on a registrar: the argument of the last prefix() call among the calls
     * that built it, as the route parser reads them (see
     * BootstrapRouteParser::groupChain()), following a variable holding the registrar, as
     * RouteRegistrar::attribute() overwrites the prefix on each call. A group() made on the
     * router itself, Route::group([...], ...) or $router->group([...], ...): the last
     * 'prefix' key of its attribute array, as PHP keeps the last value an array literal
     * gives one key, or null when the attributes are not an array it can read. Only
     * Router::group() takes attributes: RouteRegistrar::group() takes the routes alone. A
     * chain that starts at a class named Route other than the Route facade or its global
     * alias registers nothing, and cannot be read either.
     */
    private function groupLayerPrefix(BootstrapRouteParser $routeParser, Node\Expr\MethodCall|Node\Expr\StaticCall $groupCall): ?string
    {
        $chain = $routeParser->groupChain($groupCall);

        $root = $chain[0];
        if ($root instanceof Node\Expr\StaticCall && $root->class instanceof Node\Name
            && ! in_array(strtolower($this->resolvedName($root->class)), ['illuminate\\support\\facades\\route', 'route'], true)) {
            return null;
        }

        if (count($chain) > 1) {
            foreach (array_reverse(array_slice($chain, 0, -1)) as $current) {
                if ($current->name instanceof Node\Identifier && $current->name->toLowerString() === 'prefix') {
                    $arg = $current->args[0] ?? null;

                    return $arg instanceof Node\Arg && $arg->value instanceof Node\Scalar\String_ ? $arg->value->value : null;
                }
            }

            return '';
        }

        // Router::group($attributes, $routes): attributes it cannot read may set a prefix
        $attributes = count($groupCall->args) > 1 ? $groupCall->args[0] : null;
        if ($attributes instanceof Node\Arg && ! BootstrapRouteParser::heldValue($attributes->value) instanceof Node\Expr\Array_) {
            return null;
        }

        $prefixes = $routeParser->groupAttributeEntries($groupCall->args, 'prefix');
        if ($prefixes === []) {
            return '';
        }
        $prefix = end($prefixes);

        return $prefix instanceof Node\Scalar\String_ ? $prefix->value : null;
    }

    /**
     * Build route-level authentication statistics per controller method.
     *
     * Uses PHP-Parser AST via RouteAuthVisitor so that all valid PHP formatting
     * variants are handled without regex fragility.
     */
    private function buildPublicControllerMap(string $file): void
    {
        $ast = $this->parser->parseFile($file);
        if (empty($ast)) {
            return;
        }

        // Two-pass: first resolve all names so ClassConstFetch nodes carry FQCNs
        // when the visitor's enterNode fires (enterNode runs before children are visited,
        // so a single-pass NameResolver won't have resolved children's names yet).
        $ast = $this->resolveNamesForMatching($ast);

        $visitor = $this->visitRouteFile($file, $ast);
        $base = $this->routeFileBaseMiddleware[$this->routeFileRelativeKey($file)] ?? [];

        foreach ($visitor->getCollectedRoutes() as $route) {
            $controller = $route['controller'];
            if ($controller === null) {
                continue; // closure routes: no controller to map
            }

            // Expand resource/apiResource routes to individual methods
            $controllerMethods = $this->expandControllerMethods($controller, $route['action'], $route['http_methods'], $route['resource_actions']);

            $isPublicUri = $this->isRoutePublic($route);
            $hasExplicitAuthRemoval = $this->routeOptsOutOfAuth($route, $base);
            // A resource collected once per action reads each read action (index, create,
            // show, edit) as the GET route it registers; a resource collected whole does not
            $isReadOnly = $route['resource_actions'] !== []
                ? array_intersect($route['resource_actions'], RouteAuthVisitor::RESOURCE_WRITE_ACTIONS) === []
                : $this->isReadOnlyRoute($route['http_methods']);
            // A route opting out of auth is open whatever its controller's guest middleware
            $isGuestRoute = $this->isGuestRoute($route, true, $hasExplicitAuthRemoval);

            foreach ($controllerMethods as $method) {
                if (! isset($this->routeAuthStats[$method])) {
                    $this->routeAuthStats[$method] = ['total' => 0, 'authenticated' => 0];
                }
                $this->routeAuthStats[$method]['total']++;

                // Auth removed at any level is stripped from the controller's middleware too
                // (Router::gatherRouteMiddleware()); a group-level removal opens the method
                // here only on a public URI, where master already counts the method public
                $removesAuth = $this->routeDirectRemoveHasAuth($route['removed']);
                if ($this->removesAuthInAnyForm($route['removed'])) {
                    $this->routeAuthRemovedMethods[$method][] = $route['opaque_removals'] ? null : $route['removed'];
                }
                if (! $removesAuth && ! $isGuestRoute && $this->isRouteMiddlewareAuthenticated($route['middleware'], $route['removed'])) {
                    $this->routeAuthCarried[$method] = ($this->routeAuthCarried[$method] ?? 0) + 1;
                } elseif ($hasExplicitAuthRemoval || $isGuestRoute || $isReadOnly || ($isPublicUri && $removesAuth)) {
                    $this->routeOpenControllerMethods[$method] = true;
                }

                // Explicit public signals win
                if ($isPublicUri || $hasExplicitAuthRemoval || $isGuestRoute) {
                    $this->publicControllerMethods[$method] = true;

                    continue;
                }

                if ($this->isRouteMiddlewareAuthenticated($route['middleware'], $route['removed'])) {
                    $this->routeAuthStats[$method]['authenticated']++;
                }
                // Unauthenticated GET routes are read-only, intentionally public. One that only
                // the middleware its file's registration applies authenticates still counts, so
                // reading that middleware never opens a finding on the method
                if ($isReadOnly && ! $this->isRouteMiddlewareAuthenticated($route['unregistered_middleware'], $route['removed'])) {
                    $this->publicControllerMethods[$method] = true;
                }
            }
        }
    }

    /**
     * Expand a controller + action into a list of 'Controller::method' keys,
     * accounting for resource / apiResource expansion.
     *
     * @param  list<string>  $httpMethods
     * @param  list<string>  $resourceActions  The actions a resource route stands for, when collected once per action
     * @return list<string>
     */
    private function expandControllerMethods(string $controller, ?string $action, array $httpMethods, array $resourceActions = []): array
    {
        if (in_array('RESOURCE', $httpMethods, true)) {
            return array_map(
                fn ($m) => "{$controller}::{$m}",
                $resourceActions !== [] ? $resourceActions : RouteAuthVisitor::RESOURCE_ACTIONS
            );
        }

        if (in_array('APIRESOURCE', $httpMethods, true)) {
            return array_map(
                fn ($m) => "{$controller}::{$m}",
                $resourceActions !== [] ? $resourceActions : RouteAuthVisitor::API_RESOURCE_ACTIONS
            );
        }

        return ["{$controller}::".($action ?? '__invoke')];
    }

    /**
     * Whether a route opts out of auth with its own withoutMiddleware(), or the
     * excluded_middleware its action array gives, which is what withoutMiddleware() sets
     * (Route::withoutMiddleware()): naming auth as routeDirectRemoveHasAuth() reads it, or
     * Laravel's Authenticate or AuthenticateWithBasicAuth class itself, with or without
     * parameters (see self::isAuthMiddlewareClass()), whether the route's auth comes from its
     * groups, its controller or nowhere. Router::resolveMiddleware() drops the bare alias for
     * the class without parameters; a class with a guard, such as Authenticate::class.':web',
     * does not drop a bare auth, but is read here as the same explicit opt-out. The route reaches its methods without auth on purpose, so the Auth::user()
     * check credits it with none. A class that only extends one, which keeps the framework
     * class itself, is read as master reads it: its own withoutMiddleware() naming it opts
     * out only a route that would carry auth without it, from its groups, its own
     * middleware or its file's registrations.
     *
     * @param  array{direct_remove: list<string>, action_remove: list<string>, middleware_before_direct: list<string>, removed_before_direct: list<string>}  $route
     * @param  list<string>  $base  The middleware the route file's registrations give it
     */
    private function routeOptsOutOfAuth(array $route, array $base): bool
    {
        foreach ([...$route['direct_remove'], ...$route['action_remove']] as $excluded) {
            if ($this->isAuthMiddleware($excluded) || $this->isAuthMiddlewareClass($excluded) || $this->isAuthorizationMiddleware($excluded)) {
                return true;
            }
        }
        foreach ($route['direct_remove'] as $excluded) {
            if (str_contains($excluded, '\\') && $this->isStrictAuthMiddleware($excluded)) {
                return $this->isRouteMiddlewareAuthenticated(array_values(array_unique([...$base, ...$route['middleware_before_direct']])), $route['removed_before_direct']);
            }
        }

        return false;
    }

    /**
     * Check whether a list of directly-removed middleware contains auth middleware.
     *
     * @param  list<string>  $directRemove
     */
    private function routeDirectRemoveHasAuth(array $directRemove): bool
    {
        foreach ($directRemove as $mw) {
            if ($this->isAuthMiddleware($mw) || $this->isAuthorizationMiddleware($mw)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Check whether the effective middleware list provides authentication.
     *
     * Handles: 'auth', 'auth:api', 'auth.basic', 'can:ability', 'role:admin',
     * 'permission:x', fully-qualified custom auth middleware class names, and
     * bare string aliases that resolve (via bootstrap/app.php or Kernel) to a
     * custom auth middleware class. A middleware group the app defines is read as its
     * members, less those the route excludes (Router::resolveMiddleware()), and a group
     * among them as its own, each group once.
     *
     * @param  list<string>  $middleware
     * @param  list<string>  $removed  The middleware the route excludes
     * @param  array<string, true>  $expanded  The groups already read as their members
     */
    private function isRouteMiddlewareAuthenticated(array $middleware, array $removed = [], array $expanded = []): bool
    {
        foreach ($middleware as $mw) {
            // A group member counts as authentication only by a strict signal (see
            // self::isStrictAuthMiddleware()), and once the route excludes auth in any form,
            // only where the exclusions provably leave it in place (see
            // self::excludedAsResolved()): Router::resolveMiddleware() compares both sides as
            // the strings they resolve to, parameters included, and a bare class as its
            // subclasses too. An authorization member, such as can:<ability>, counts as it does
            // on a route: Authorize runs the gate for every request the group takes, and a
            // route excluding it by name has already taken it out of the members
            if ($expanded !== []) {
                if ($this->isStrictAuthMiddleware($mw)) {
                    // MiddlewareNameResolver drops a group member's parameter of 0, as falsy
                    $parts = explode(':', $mw, 2);
                    // Beside an exclusion of auth, only where every group on the way is read
                    // from a single definition nothing else may change
                    if (! $this->excludesAuth($removed)
                        || (array_filter(array_keys($expanded), fn (string $group): bool => ! $this->settledGroup($group)) === []
                            && ! $this->excludedAsResolved(($parts[1] ?? null) === '0' ? $parts[0] : $mw, $removed))) {
                        return true;
                    }

                    continue;
                }
                if (! isset($this->resolveMiddlewareGroups()[$mw]) && ! $this->isAuthorizationMiddleware($mw)) {
                    continue;
                }
            } elseif ($this->isAuthMiddleware($mw) && $this->excludedAsClass($mw, $removed)) {
                continue;
            } elseif ($this->isAuthMiddleware($mw) || ($this->isAuthMiddlewareClass($mw) && ! $this->excludedAsResolved($mw, $removed))) {
                return true;
            }

            if ($this->isAuthorizationMiddleware($mw)) {
                return true;
            }

            // A group name, matched exactly as MiddlewareNameResolver matches it, before
            // any alias of the same name
            $groups = $this->resolveMiddlewareGroups();
            if (isset($groups[$mw])) {
                if (! isset($expanded[$mw])
                    && $this->isRouteMiddlewareAuthenticated(array_values(array_diff($groups[$mw], $removed)), $removed, $expanded + [$mw => true])) {
                    return true;
                }

                continue;
            }

            // Class-like strings (contain backslash = FQCN from NameResolver)
            if (str_contains($mw, '\\')) {
                if ($this->isCustomAuthMiddlewareClass($mw) || ($this->extendsAuthenticateClass($mw) && ! $this->excludedAsResolved($mw, $removed))) {
                    return true;
                }

                continue;
            }

            // Bare string alias (e.g. 'device.token', 'device.token:param') —
            // resolve via the app's alias map, then introspect the target class
            // for auth signals. The map is memoized, so common 'auth' routes
            // never trigger this lookup.
            $alias = explode(':', $mw, 2)[0];
            $aliasMap = $this->resolveMiddlewareAliases();
            if (isset($aliasMap[$alias]) && ($this->isCustomAuthMiddlewareClass($aliasMap[$alias])
                || ($this->extendsAuthenticateClass($aliasMap[$alias]) && ! $this->excludedAsResolved($mw, $removed)))) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether a route is for guests: it runs the guest middleware without a guard, or with a
     * guard and no auth middleware beside it. The guest middleware is read as
     * self::retainedGuestMiddleware() reads it, or from the controller the route reaches (see
     * self::controllerGuestMiddleware()) when no middleware of the route's authenticates.
     *
     * The route's own guest middleware is read without the middleware its file's
     * registration applies: a registration gives a file middleware only where it
     * authenticates (see self::resolveRouteFileBaseMiddleware()), so a guest-only one gives
     * none. The registration's auth, read with the rest of the route's middleware, does keep
     * the controller's guest middleware from making it a guest route.
     *
     * @param  array{middleware: list<string>, unregistered_middleware: list<string>, removed: list<string>, controller: string|null, action: string|null, http_methods: list<string>}  $route
     * @param  bool  $readOnlyOpen  Whether the caller reads a read-only route as open already, so its controller need not be read
     * @param  bool  $optsOut  Whether the route opts out of auth, which the caller reads as open already, so its controller need not be read
     */
    private function isGuestRoute(array $route, bool $readOnlyOpen = false, bool $optsOut = false): bool
    {
        $middleware = $route['unregistered_middleware'];
        $guest = $this->retainedGuestMiddleware($middleware, $route['removed']);
        if (array_filter($guest, fn (string $mw): bool => ! str_contains($mw, ':')) !== []
            || ($guest !== [] && ! $this->isRouteMiddlewareAuthenticated($middleware, $route['removed']))) {
            return true;
        }

        // The controller's guest middleware opens no route its own middleware, its file's
        // registration's included, authenticates, which is read first as it costs less; nor,
        // given $readOnlyOpen, a read-only route, which the caller reads as open already
        return ! $optsOut && ! ($readOnlyOpen && $this->isReadOnlyRoute($route['http_methods']))
            && ! $this->isRouteMiddlewareAuthenticated($route['middleware'], $route['removed']) && $this->controllerGuestMiddleware($route) !== [];
    }

    /**
     * The guest middleware (see self::isGuestMiddleware()) a middleware list names directly,
     * less what the route excludes (see self::excludedAsResolved()). A middleware group is not
     * read for guest, as master reads it.
     *
     * @param  list<string>  $middleware
     * @param  list<string>  $removed  The middleware the route excludes
     * @return list<string>
     */
    private function retainedGuestMiddleware(array $middleware, array $removed): array
    {
        return array_values(array_filter($middleware, fn (string $mw): bool => $this->isGuestMiddleware($mw) && ! $this->excludedAsResolved($mw, $removed, [], false)));
    }

    /**
     * Whether a middleware is the guest middleware, with or without a guard: the 'guest'
     * alias or Laravel's RedirectIfAuthenticated class, named with or without a leading
     * backslash and compared case-insensitively, the class the app's alias map registers as
     * guest, such as the App\Http\Middleware\RedirectIfAuthenticated a Laravel 9 or 10 kernel
     * does, or a class that extends
     * RedirectIfAuthenticated, directly or through App\ classes read from the files Laravel's
     * convention places them in, none declaring handle() (see self::extendsGuestClass()),
     * named by class. An alias other than guest is not, as master reads it.
     */
    private function isGuestMiddleware(string $middleware): bool
    {
        if ($middleware === 'guest' || str_starts_with($middleware, 'guest:')
            || strcasecmp(ltrim(explode(':', $middleware, 2)[0], '\\'), 'Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated') === 0) {
            return true;
        }
        // An alias other than guest is not read as guest, as master reads it: which class it
        // names at runtime depends on alias() calls that may replace one another
        $name = explode(':', $middleware, 2)[0];
        if (! str_contains($name, '\\')) {
            return false;
        }
        $class = ltrim($name, '\\');
        $aliases = $this->resolveMiddlewareAliases();

        return (isset($aliases['guest']) && strcasecmp($class, ltrim($aliases['guest'], '\\')) === 0)
            || $this->extendsGuestClass($class);
    }

    /**
     * Whether a class is RedirectIfAuthenticated, or an App\ class extending it, directly or
     * through other App\ classes read from the files Laravel's convention places them in,
     * none of which declares handle() or takes it from a trait, or uses a trait that cannot be
     * read (see self::traitMethod()): one that does may let anyone through, as
     * self::authenticatesWithoutTraitHandle() reads an Authenticate subclass.
     *
     * @param  array<string, true>  $seen  The classes already read, lowercase
     */
    private function extendsGuestClass(string $class, array $seen = []): bool
    {
        $class = ltrim($class, '\\');
        if (strcasecmp($class, 'Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated') === 0) {
            return true;
        }
        if (isset($seen[strtolower($class)])) {
            return false;
        }
        $declaration = $this->appClass($class);
        // A handle() of its own, or one a trait gives it or may give it, may let anyone through
        if ($declaration === null || $declaration[0]->getMethod('handle') !== null || $declaration[0]->extends === null
            || $this->traitMethod($declaration[0], $declaration[1], 'handle', []) !== false) {
            return false;
        }

        return $this->extendsGuestClass($this->resolvedName($declaration[0]->extends), $seen + [strtolower($class) => true]);
    }

    /**
     * The guest middleware (see self::isGuestMiddleware()) the controller a route reaches
     * applies to every method the route runs, through its constructor's
     * $this->middleware(...) calls or its HasMiddleware middleware() list, each read as
     * self::controllerMiddlewareEntries() reads it, less what the route excludes, which strips
     * the controller's middleware too (Router::gatherRouteMiddleware()), as
     * self::retainedGuestMiddleware() reads them. A middleware group is not read for guest.
     * The controller is read from the file Laravel's convention gives an App\ class.
     *
     * @param  array{removed: list<string>, controller: string|null, action: string|null, http_methods: list<string>}  $route
     * @return list<string>
     */
    private function controllerGuestMiddleware(array $route): array
    {
        $declaration = $route['controller'] !== null ? $this->appClass(ltrim($route['controller'], '\\')) : null;
        if ($declaration === null) {
            return [];
        }

        $methods = [];
        foreach ($this->expandControllerMethods($route['controller'] ?? '', $route['action'], $route['http_methods']) as $key) {
            $parts = explode('::', $key);
            $methods[] = $parts[count($parts) - 1];
        }

        $guest = [];
        foreach ($this->controllerMiddlewareEntries($declaration[0], $this->isGuestMiddleware(...), true) as [$name, $limits]) {
            foreach ($methods as $method) {
                if ((isset($limits['only']) && ! in_array($method, $limits['only'], true))
                    || (isset($limits['except']) && in_array($method, $limits['except'], true))) {
                    continue 2;
                }
            }
            $guest = [...$guest, ...$this->retainedGuestMiddleware(array_values(array_diff([$name], $route['removed'])), $route['removed'])];
        }

        return $guest;
    }

    /**
     * The middleware a controller applies that $accepts takes, each as it names it, with
     * the only and except lists that limit it: an entry of the list a HasMiddleware
     * controller's middleware() returns (see self::controllerMiddlewareDefinition()), or, on
     * any other controller, as Route::controllerMiddleware() reads one or the other, a
     * constructor's $this->middleware(...) call, its options array's lists replaced by a
     * chained ->only() or ->except() (ControllerMiddlewareOptions). An entry whose lists
     * cannot be read covers no method and is left out.
     *
     * @param  Closure(string): bool  $accepts
     * @param  bool  $untilReturn  Whether to stop reading the constructor at the first statement that may return
     * @return list<array{string, array{only?: list<string>, except?: list<string>}}>
     */
    private function controllerMiddlewareEntries(Node\Stmt\Class_ $class, Closure $accepts, bool $untilReturn = false): array
    {
        // Route::controllerMiddleware() reads a HasMiddleware controller's list alone
        if (! $this->implementsHasMiddleware($class)) {
            $entries = [];
            foreach ($class->getMethod('__construct')->stmts ?? [] as $statement) {
                if ($untilReturn && $this->mayReturn($statement)) {
                    break;
                }
                if ($statement instanceof Node\Stmt\Expression) {
                    $entries = [...$entries, ...$this->constructorMiddlewareEntries($statement->expr, $accepts)];
                }
            }

            return $entries;
        }

        $entries = [];
        foreach ($class->getMethod('middleware')->stmts ?? [] as $statement) {
            if (! $statement instanceof Node\Stmt\Return_ || ! $statement->expr instanceof Node\Expr\Array_) {
                continue;
            }
            foreach ($statement->expr->items as $item) {
                if (! $item instanceof Node\Expr\ArrayItem || $item->key !== null || $item->unpack) {
                    continue;
                }
                foreach ($this->controllerMiddlewareDefinition($item->value, true) as [$name, $limits]) {
                    if ($accepts($name)) {
                        $entries[] = [$name, array_map(array_values(...), $limits)];
                    }
                }
            }
        }

        return $entries;
    }

    /**
     * The middleware $accepts takes that a constructor statement's $this->middleware(...)
     * call applies, as self::controllerMiddlewareEntries() reads it; none when it is no such
     * call, or when a list limiting it cannot be read.
     *
     * @param  Closure(string): bool  $accepts
     * @return list<array{string, array{only?: list<string>, except?: list<string>}}>
     */
    private function constructorMiddlewareEntries(Node\Expr $expr, Closure $accepts): array
    {
        $limits = [];
        while ($expr instanceof Node\Expr\MethodCall && $expr->name instanceof Node\Identifier
            && in_array($expr->name->toLowerString(), ['only', 'except'], true)) {
            // The outermost call is the last made, which replaces any list before it. A list
            // given first is read alone, as ControllerMiddlewareOptions reads it
            // (is_array($methods) ? $methods : func_get_args()); otherwise each argument names a
            // method, and a list among them, kept whole, names none
            $methods = [];
            $first = $expr->args[0] ?? null;
            $listFirst = $first instanceof Node\Arg && $first->value instanceof Node\Expr\Array_;
            foreach ($listFirst ? [$first] : $expr->args as $arg) {
                if (! $listFirst && $arg instanceof Node\Arg && ! $arg->unpack && $arg->value instanceof Node\Expr\Array_) {
                    continue;
                }
                $list = $arg instanceof Node\Arg && ! $arg->unpack ? $this->stringList($arg->value) : null;
                if ($list === null) {
                    return [];
                }
                $methods = [...$methods, ...$list];
            }
            $limits[$expr->name->toLowerString()] ??= $methods;
            $expr = $expr->var;
        }

        // An unpacked argument may carry the middleware or its options, which are not read
        $first = $expr instanceof Node\Expr\MethodCall ? $expr->args[0] ?? null : null;
        $second = $expr instanceof Node\Expr\MethodCall ? $expr->args[1] ?? null : null;
        if (! $expr instanceof Node\Expr\MethodCall || ! $expr->name instanceof Node\Identifier || $expr->name->toLowerString() !== 'middleware'
            || ! $expr->var instanceof Node\Expr\Variable || $expr->var->name !== 'this'
            || ! $first instanceof Node\Arg || $first->unpack || ($second instanceof Node\Arg && $second->unpack)) {
            return [];
        }

        $options = $expr->args[1] ?? null;
        if ($options !== null) {
            if (! $options instanceof Node\Arg || ! $options->value instanceof Node\Expr\Array_) {
                return [];
            }
            // A key given twice keeps its last value, as PHP builds the array; a chained only()
            // or except(), made after the options, replaces it
            $given = [];
            foreach ($options->value->items as $option) {
                if (! $option instanceof Node\Expr\ArrayItem || ! $option->key instanceof Node\Scalar\String_) {
                    return [];
                }
                if (in_array($option->key->value, ['only', 'except'], true)) {
                    $methods = $this->stringList($option->value);
                    if ($methods === null) {
                        return [];
                    }
                    $given[$option->key->value] = $methods;
                }
            }
            foreach ($given as $key => $methods) {
                $limits[$key] ??= $methods;
            }
        }

        $entries = [];
        foreach ($this->controllerMiddlewareNames($first->value) as $name) {
            if ($accepts($name)) {
                $entries[] = [$name, $limits];
            }
        }

        return $entries;
    }

    /**
     * Whether a route's exclusions take out auth: as routeDirectRemoveHasAuth() reads them,
     * or in any form self::excludesAuth() reads, such as the Authenticate class.
     *
     * @param  list<string>  $removed
     */
    private function removesAuthInAnyForm(array $removed): bool
    {
        return $this->routeDirectRemoveHasAuth($removed) || $this->excludesAuth($removed);
    }

    /**
     * Whether the controller a route reaches applies auth to every method the route runs,
     * through its constructor's $this->middleware(...) or its middleware() list, which
     * Route::controllerMiddleware() gathers for the route, less what the route's exclusions
     * take out of them (Router::gatherRouteMiddleware()) when they take out auth in any form,
     * compared as Router::resolveMiddleware() compares them (see self::excludedAsResolved()),
     * so excluding auth leaves an auth:<guard> entry in place; none, when they also exclude
     * middleware the analysis cannot read, which may be any of them. The controller is read
     * from the file Laravel's convention gives an App\ class.
     *
     * @param  array{controller: string|null, action: string|null, http_methods: list<string>, removed: list<string>, resource_actions: list<string>, opaque_removals: bool}  $route
     */
    private function controllerAuthCoversRoute(array $route): bool
    {
        if ($route['controller'] === null) {
            return false;
        }
        $removed = $this->removesAuthInAnyForm($route['removed']) ? $route['removed'] : [];
        if ($removed !== [] && $route['opaque_removals']) {
            return false;
        }

        $declaration = $this->appClass(ltrim($route['controller'], '\\'));
        if ($declaration === null) {
            return false;
        }

        foreach ($this->expandControllerMethods($route['controller'], $route['action'], $route['http_methods'], $route['resource_actions']) as $key) {
            $parts = explode('::', $key);
            if (! $this->controllerAuthCovers($parts[count($parts) - 1], $declaration[0], $removed)) {
                return false;
            }
        }

        return true;
    }

    /**
     * Check route files for missing authentication using AST-based visitor.
     *
     * @param  array<mixed>  $issues
     */
    private function checkRouteFile(string $file, array &$issues): void
    {
        $ast = $this->parser->parseFile($file);
        if (empty($ast)) {
            return;
        }

        // Two-pass: resolve all names first so ClassConstFetch FQCNs are available in enterNode
        $ast = $this->resolveNamesForMatching($ast);

        $visitor = $this->visitRouteFile($file, $ast);
        $base = $this->routeFileBaseMiddleware[$this->routeFileRelativeKey($file)] ?? [];

        // Check route groups (only Route::group([...], fn) static-call style)
        foreach ($visitor->getCollectedGroups() as $group) {
            if (! $group['is_static_group']) {
                continue;
            }

            $hasAuth = $this->isRouteMiddlewareAuthenticated($group['effective_middleware'], $group['removed']);

            // The group's guest middleware less what it and the groups around it exclude
            if (! $hasAuth && $this->retainedGuestMiddleware(array_values(array_diff($group['middleware'], $group['removed'])), $group['removed']) === []) {
                // Skip when every route inside this group is explicitly public (the user has
                // opted these URIs out via the public_routes config) or carries auth of its own,
                // inside its braces or in the route files it loads
                if ($this->groupLeavesNoRouteOpen($group, $visitor->getCollectedRoutes(), $base)
                    || $this->groupLoadsNoOpenRoute($group, $ast, $file)) {
                    continue;
                }

                $issues[] = $this->createIssueWithSnippet(
                    message: 'Route group without authentication middleware',
                    filePath: $file,
                    lineNumber: $group['line'],
                    severity: Severity::Critical,
                    recommendation: 'Add the auth middleware to this route group. If these routes are intentionally public, add their URIs to the public_routes config option.',
                    metadata: ['route_type' => 'group', 'file' => basename($file)]
                );
            }
        }

        // Check individual routes. A resource collected once per action is reported once, for
        // any write action left without auth; its read actions raise no route finding, and the
        // controller pass grades them as GET routes
        $reported = [];
        foreach ($visitor->getCollectedRoutes() as $route) {
            if ($route['resource_actions'] !== []
                && (isset($reported[$route['registration']]) || array_intersect($route['resource_actions'], RouteAuthVisitor::RESOURCE_WRITE_ACTIONS) === [])) {
                continue;
            }

            // Skip public URIs
            if ($this->isRoutePublic($route)) {
                continue;
            }

            // Skip if the route explicitly opted out of auth (withoutMiddleware)
            if ($this->routeOptsOutOfAuth($route, $base)) {
                continue;
            }

            // Skip guest routes (guest middleware means for unauthenticated users)
            if ($this->isGuestRoute($route, true)) {
                continue;
            }

            $httpMethod = $this->reportedMethod($route['http_methods']);
            $isMutation = $this->isMutationRoute($httpMethod);

            if ($isMutation && ! $this->isRouteMiddlewareAuthenticated($route['middleware'], $route['removed'])
                && ! $this->controllerAuthCoversRoute($route)) {
                $isClosure = $route['is_closure'];
                $reported[$route['registration']] = true;

                $issues[] = $this->createIssueWithSnippet(
                    message: $isClosure
                        ? "{$httpMethod} closure route without authentication middleware"
                        : "{$httpMethod} route without authentication middleware",
                    filePath: $file,
                    lineNumber: $route['line'],
                    severity: Severity::Critical,
                    recommendation: $isClosure
                        ? 'Apply auth middleware to this closure route or extract the logic into a controller action and protect it with auth middleware at the route or group level. If intentionally public, add the route URI to the public_routes config option.'
                        : 'Apply auth middleware to this route at the route level or inside a middleware group. If intentionally public, add the route URI to the public_routes config option.',
                    metadata: [
                        'type' => 'authentication',
                        'method' => $httpMethod,
                        'is_closure' => $isClosure,
                    ]
                );
            }
        }
    }

    /**
     * Collect a route file's routes and groups with RouteAuthVisitor, once per analysis, under
     * the prefixes and middleware the file's registrations give it. The route parser walks the tree first, so the visitor reads as route groups the group calls
     * the parser finds made on the router, and a group or a route on a variable holding a
     * registrar reads the calls that built it (see BootstrapRouteParser::routerGroupCalls() and
     * groupChain()).
     *
     * @param  array<Node>  $ast  The file's tree, with names resolved
     */
    private function visitRouteFile(string $file, array $ast): RouteAuthVisitor
    {
        if (isset($this->routeVisitors[$file])) {
            return $this->routeVisitors[$file];
        }

        // A file whose groups and routes all start at a Route facade call needs no walk. A
        // closure importing a registrar by value registers its routes with it (see
        // BootstrapRouteParser::__construct()); the walk gives the variables it reads their
        // values, which other analyzers reading the shared tree must not find, so it walks a copy
        $routeParser = $this->routeFileParser ??= new BootstrapRouteParser($this->getBasePath(), $this->parser, byValueCaptures: true);
        $routerGroups = [];
        if ($this->registersOffTheFacade($ast)) {
            $ast = (new NodeTraverser(new CloningVisitor))->traverse($ast);
            $routerGroups = $routeParser->routerGroupCalls($ast, $file);
        }
        $prefixes = $this->routeFileBasePrefixes[$this->routeFileRelativeKey($file)] ?? ['prefixes' => [''], 'required' => false];
        // The middleware a registration applies is withheld from a file that may exclude auth,
        // as an exclusion the visitor does not attach to a route, such as one on a group given
        // a closure variable, may take it out
        $base = $this->routeFileBaseMiddleware[$this->routeFileRelativeKey($file)] ?? [];
        // Each load runs its own registration's middleware, whose auth must survive on each
        $loads = $this->routeFileLoadMiddleware[$this->routeFileRelativeKey($file)] ?? [$base];
        $base = $base !== [] && $this->exclusionsSpareAuth($ast, $base, $loads) && ! $this->registersRoutesThroughOtherCalls($ast) ? $base : [];
        $visitor = new RouteAuthVisitor($routeParser, $routerGroups, $prefixes['prefixes'], $prefixes['required'], $base, $this->isLaravel11OrNewer());
        $traverser = new NodeTraverser;
        $traverser->addVisitor($visitor);
        $traverser->traverse($ast);

        // Router::resolveMiddleware() drops the auth a route excludes, compared as it compares
        // them, and excluded middleware that cannot be read may be auth
        $visitor->withholdRegistration(fn (array $removed, bool $opaque): bool => $opaque
            || ($this->removesAuthInAnyForm($removed) && ! $this->authSurvivesEveryLoad($loads, $removed)));

        return $this->routeVisitors[$file] = $visitor;
    }

    /**
     * Whether a route file's exclusions provably leave in place the authentication its
     * registrations give it ($base). Each withoutMiddleware or excluded_middleware the tree
     * names, in any case, as a method, a key or an attribute name (a comment or a string that
     * only mentions one does not), must be a withoutMiddleware() call given a literal first
     * argument or an 'excluded_middleware' key given a literal (see
     * {@see self::literalMiddleware()}), and what they exclude must leave the base's auth in
     * place on every load of the file (see self::authSurvivesEveryLoad()), as
     * Router::resolveMiddleware() compares them; name no group holding auth and nothing else
     * that authenticates on its own; and leave the base's auth aliases authenticating with
     * all of it excluded, as Router::resolveMiddleware() compares both sides by class. A name
     * read any other way, such as a variable, a config() value or a dynamic method name, may
     * be auth, except for an 'excluded_middleware' key of a resource's options array, given
     * in place or in a variable, or a withoutMiddleware() call chained on a resource, which
     * take no auth away when they cannot be read.
     *
     * @param  array<Node>  $ast
     * @param  list<string>  $base
     * @param  list<list<string>>  $loads  The middleware each registration of the file gives it
     */
    private function exclusionsSpareAuth(array $ast, array $base, array $loads): bool
    {
        $named = 0;
        foreach ([Node\Identifier::class, Node\Scalar\String_::class] as $type) {
            foreach ($this->parser->findNodes($ast, $type) as $node) {
                $name = $node instanceof Node\Identifier ? $node->name : ($node instanceof Node\Scalar\String_ ? $node->value : '');
                if (in_array(strtolower($name), ['withoutmiddleware', 'excluded_middleware'], true)) {
                    $named++;
                }
            }
        }
        if ($named === 0) {
            return true;
        }

        $read = 0;
        $excluded = [];
        $scoped = $this->routeScopedExclusions($ast);
        foreach ($this->parser->findNodes($ast, Node\Expr\CallLike::class) as $call) {
            if (! ($call instanceof Node\Expr\MethodCall || $call instanceof Node\Expr\NullsafeMethodCall || $call instanceof Node\Expr\StaticCall)
                || ! $call->name instanceof Node\Identifier || $call->name->toLowerString() !== 'withoutmiddleware') {
                continue;
            }
            // withoutMiddleware() applies its first argument alone
            $arg = $call->isFirstClassCallable() ? null : $call->getArgs()[0] ?? null;
            $names = $arg !== null && ! $arg->unpack && $arg->name === null ? $this->literalMiddleware($arg->value) : null;
            // One chained on a resource adds to its options' exclusions, which take no auth
            // away when they cannot be read; what the visitor reads of it is excluded from
            // each route the resource gives
            if ($names === null && ! $call instanceof Node\Expr\StaticCall && $this->chainedOnResource($call)) {
                $names = [];
            }
            if ($names === null) {
                return false;
            }
            $read++;
            // One the visitor attaches to the routes it covers, whose names alone withhold the
            // registration from each of them (see self::visitRouteFile()), takes the
            // registration's auth from those routes only
            if (isset($scoped[spl_object_id($call)]) && $this->removesAuthInAnyForm($names) && ($this->excludesAuth($names) || ! $this->authSurvivesEveryLoad($loads, $names))) {
                continue;
            }
            array_push($excluded, ...$names);
        }
        $resourceOptions = $this->resourceOptionItems($ast);
        foreach ($this->parser->findNodes($ast, Node\Expr\ArrayItem::class) as $item) {
            if (! $item instanceof Node\Expr\ArrayItem || ! $item->key instanceof Node\Scalar\String_ || strtolower($item->key->value) !== 'excluded_middleware') {
                continue;
            }
            $names = $this->literalMiddleware($item->value);
            // A resource's options exclusion that cannot be read takes no auth away; what the
            // visitor reads of it is excluded from each route it gives. One whose registrar
            // excludes middleware itself, which takes its place, excludes nothing
            if (isset($resourceOptions[spl_object_id($item)]) && ($names === null || $resourceOptions[spl_object_id($item)])) {
                $names = [];
            }
            if ($names === null) {
                return false;
            }
            $read++;
            // As a withoutMiddleware() call the visitor attaches to its route alone
            if (isset($scoped[spl_object_id($item)]) && $this->removesAuthInAnyForm($names) && ($this->excludesAuth($names) || ! $this->authSurvivesEveryLoad($loads, $names))) {
                continue;
            }
            array_push($excluded, ...$names);
        }
        if ($read !== $named || ($this->removesAuthInAnyForm($excluded) && ! $this->authSurvivesEveryLoad($loads, $excluded))) {
            return false;
        }
        foreach ($excluded as $name) {
            // Auth the base keeps beside the exclusions is read above; an excluded auth alias
            // must still name no group
            if ($this->isStrictAuthMiddleware($name) ? ! $this->namesNoGroup($name, false) : ! $this->namesNoGroup($name) || $this->isRouteMiddlewareAuthenticated([$name])) {
                return false;
            }
        }

        // An excluded name without parameters that names a class, or an alias of one, also
        // takes out the classes extending it (Router::resolveMiddleware()), which are read
        // for the auth aliases alone (see self::excludedAsClass())
        $classes = array_filter($excluded, fn (string $name): bool => ! str_contains($name, ':')
            && (str_contains($name, '\\') || isset($this->exclusionAliases()[$name])));
        $aliases = array_values(array_filter($base, $this->isAuthMiddleware(...)));
        if ($classes !== []) {
            // The aliases' classes must be read to the end of their chains, as one may
            // extend an excluded class through a class the analysis cannot read
            foreach ($aliases as $alias) {
                if (! str_contains($alias, ':') && ! $this->authClassChainRead($alias)) {
                    return false;
                }
            }
        }

        return $this->isRouteMiddlewareAuthenticated($base, $excluded)
            && ($classes === [] || $this->isRouteMiddlewareAuthenticated($aliases, $excluded));
    }

    /**
     * The withoutMiddleware() calls of a route file whose exclusions the visitor attaches to
     * every route they cover, and the 'excluded_middleware' items of the action arrays the
     * route registrations among them are given in place, by spl_object_id(): each in a chain
     * on the Route facade (see
     * {@see self::onRouteFacade()}) that is a statement of its own and either registers a
     * route, which the exclusion covers alone, starts at a Route::resource() or apiResource()
     * given only its name and controller and chained with no per-action middleware, options
     * or other unread calls, whose routes it covers, or ends in a group() given a closure or arrow
     * function literal, whose routes the visitor reads with the group's exclusions. One on a
     * group given its routes any other way, such as a variable or a file's path, may cover
     * routes the visitor does not attach it to, and so may one in a file declaring a function
     * or class, or holding a closure that registers routes outside a group() call (see
     * {@see self::registersRoutesThroughOtherCalls()}), which none is then.
     *
     * @param  array<Node>  $ast
     * @return array<int, true>
     */
    private function routeScopedExclusions(array $ast): array
    {
        // A function, class or closure held anywhere may register routes the visitor reads
        // outside the group that runs them
        if ($this->parser->findNodes($ast, Node\Stmt\Function_::class) !== [] || $this->parser->findNodes($ast, Node\Stmt\ClassLike::class) !== []
            || $this->registersRoutesThroughOtherCalls($ast, unpassed: true)) {
            return [];
        }
        $scoped = [];
        foreach ($this->parser->findNodes($ast, Node\Stmt\Expression::class) as $statement) {
            $expr = $statement instanceof Node\Stmt\Expression ? $statement->expr : null;
            if (! ($expr instanceof Node\Expr\MethodCall || $expr instanceof Node\Expr\StaticCall)) {
                continue;
            }
            $calls = [];
            for ($call = $expr; $call instanceof Node\Expr\MethodCall || $call instanceof Node\Expr\StaticCall; $call = $call instanceof Node\Expr\MethodCall ? $call->var : null) {
                $calls[] = $call;
            }
            $names = array_map(fn (Node\Expr\MethodCall|Node\Expr\StaticCall $call): string => $call->name instanceof Node\Identifier ? $call->name->toLowerString() : '', $calls);
            // Route::resource() or apiResource() given its name and controller alone, chained
            // only with calls that leave each action's middleware alike: its exclusions apply
            // to each route it registers
            $root = end($calls);
            if ($root instanceof Node\Expr\StaticCall && $this->isRouteFacadeCall($root) && in_array(end($names), ['resource', 'apiresource'], true)
                && ! $root->isFirstClassCallable() && count($root->args) === 2
                && array_diff(array_slice($names, 0, -1), ['withoutmiddleware', 'middleware', 'only', 'except', 'names', 'name', 'parameters', 'parameter', 'shallow', 'scoped', 'missing', 'withtrashed']) === []) {
                foreach ($calls as $index => $call) {
                    if ($names[$index] === 'withoutmiddleware') {
                        $scoped[spl_object_id($call)] = true;
                    }
                }

                continue;
            }
            if (! $this->onRouteFacade($expr)) {
                continue;
            }
            $routes = $expr->isFirstClassCallable() ? null : ($expr->getArgs()[0] ?? null)?->value;
            $groupsLiteral = $names[0] === 'group' && count($expr->getArgs()) === 1
                && ($routes instanceof Node\Expr\Closure || $routes instanceof Node\Expr\ArrowFunction);
            if (! $groupsLiteral && array_intersect($names, array_keys(self::ROUTE_ACTION_POSITIONS)) === []) {
                continue;
            }
            foreach ($calls as $index => $call) {
                if ($names[$index] === 'withoutmiddleware') {
                    $scoped[spl_object_id($call)] = true;
                }
                // The 'excluded_middleware' key of the action array a verb is given in place
                $action = isset(self::ROUTE_ACTION_POSITIONS[$names[$index]]) && ! $call->isFirstClassCallable()
                    ? ($call->getArgs()[self::ROUTE_ACTION_POSITIONS[$names[$index]]] ?? null)?->value : null;
                foreach ($action instanceof Node\Expr\Array_ ? $action->items : [] as $item) {
                    if ($item instanceof Node\Expr\ArrayItem && $item->key instanceof Node\Scalar\String_ && strtolower($item->key->value) === 'excluded_middleware') {
                        $scoped[spl_object_id($item)] = true;
                    }
                }
            }
        }

        return $scoped;
    }

    /**
     * Whether middleware, such as a registration's, still authenticates with what a route
     * excludes taken out as Router::resolveMiddleware() takes it out: a member the exclusions
     * do not take out (see self::excludedAsResolved()) that authenticates by a strict signal
     * (see self::isStrictAuthMiddleware()), or any other way beside them (see
     * self::isRouteMiddlewareAuthenticated()), such as a custom auth class.
     *
     * @param  list<string>  $middleware
     * @param  list<string>  $removed
     */
    private function authSurvivesExclusions(array $middleware, array $removed): bool
    {
        foreach (array_diff($middleware, $removed) as $mw) {
            if (! $this->excludedAsResolved($mw, $removed)
                && ($this->isStrictAuthMiddleware($mw) || $this->isRouteMiddlewareAuthenticated([$mw], $removed))) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether the auth each registration of a route file gives it survives what a route
     * excludes (see self::authSurvivesExclusions()), as each load runs only its own.
     *
     * @param  list<list<string>>  $loads
     * @param  list<string>  $removed
     */
    private function authSurvivesEveryLoad(array $loads, array $removed): bool
    {
        foreach ($loads as $load) {
            if (! $this->authSurvivesExclusions($load, $removed)) {
                return false;
            }
        }

        return $loads !== [];
    }

    /**
     * Whether the class an auth alias without parameters resolves to, through the app's alias
     * map or to the class Laravel registers it for, is read to the end of its chain of
     * parents: each an App\ class read from the file Laravel's convention places it in, up
     * to Authenticate or AuthenticateWithBasicAuth, which extend nothing, or a class that
     * extends nothing.
     */
    private function authClassChainRead(string $alias): bool
    {
        $class = $this->resolveMiddlewareAliases()[$alias] ?? [
            'auth' => 'Illuminate\\Auth\\Middleware\\Authenticate',
            'auth.basic' => 'Illuminate\\Auth\\Middleware\\AuthenticateWithBasicAuth',
        ][strtolower($alias)] ?? null;

        return $class !== null && $this->classChainRead($class);
    }

    /**
     * Whether a class is read to the end of its chain of parents, as
     * self::authClassChainRead() reads an auth alias's class.
     */
    private function classChainRead(string $class): bool
    {
        $seen = [];
        while (true) {
            $class = ltrim($class, '\\');
            if ($this->isAuthMiddlewareClass($class)) {
                return true;
            }
            if (isset($seen[strtolower($class)])) {
                return false;
            }
            $seen[strtolower($class)] = true;
            $declaration = $this->appClass($class);
            if ($declaration === null) {
                return false;
            }
            if ($declaration[0]->extends === null) {
                return true;
            }
            $class = $this->resolvedName($declaration[0]->extends);
        }
    }

    /**
     * Whether an excluded name provably names no middleware group, which may hold auth where
     * the analysis cannot read it, such as one a route file or a provider defines: a name with
     * parameters, which MiddlewareNameResolver never reads as a group, a class name, or an
     * alias of the app's alias map, or, without $alias, any name, that names no group the
     * analysis reads and none it cannot.
     */
    private function namesNoGroup(string $name, bool $alias = true): bool
    {
        if (str_contains($name, ':') || str_contains($name, '\\')) {
            return true;
        }
        $defined = $this->routerDefinedGroups();

        return (! $alias || isset($this->exclusionAliases()[$name])) && ! isset($this->resolveMiddlewareGroups()[$name])
            && ! isset($this->unreadMiddlewareGroups[$name]) && ! isset($this->unreadMiddlewareGroups['*'])
            && ! isset($defined['names'][$name]) && ! $defined['unread'];
    }

    /**
     * The aliases an exclusion may name: the app's (see self::resolveMiddlewareAliases()),
     * over, on the application builder, the framework defaults that name no authentication or
     * authorization (Middleware::defaultAliases()), which the builder registers beneath the
     * app's own. A Laravel 9 or 10 app lists its aliases in its kernel.
     *
     * @return array<string, string>
     */
    private function exclusionAliases(): array
    {
        $defaults = $this->onApplicationBuilder() ? [
            'cache.headers' => 'Illuminate\\Http\\Middleware\\SetCacheHeaders',
            'guest' => 'Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated',
            'precognitive' => 'Illuminate\\Foundation\\Http\\Middleware\\HandlePrecognitiveRequests',
            'signed' => 'Illuminate\\Routing\\Middleware\\ValidateSignature',
            'throttle' => 'Illuminate\\Routing\\Middleware\\ThrottleRequests',
            'verified' => 'Illuminate\\Auth\\Middleware\\EnsureEmailIsVerified',
        ] : [];

        return $this->resolveMiddlewareAliases() + $defaults;
    }

    /**
     * Whether bootstrap/app.php builds the app with Laravel's Application::configure().
     */
    private function onApplicationBuilder(): bool
    {
        if ($this->onApplicationBuilder === null) {
            $file = $this->buildPath('bootstrap/app.php');
            $ast = is_file($file) ? $this->resolveNamesForMatching($this->parser->parseFile($file)) : [];
            $this->onApplicationBuilder = array_filter($this->parser->findNodes($ast, Node\Expr\StaticCall::class), fn (Node $call): bool => $call instanceof Node\Expr\StaticCall && $this->configuresApplication($call)) !== [];
        }

        return $this->onApplicationBuilder;
    }

    /**
     * Whether a static call is Illuminate\Foundation\Application::configure(), its class
     * read by the name its imports resolve it to.
     */
    private function configuresApplication(Node\Expr\StaticCall $call): bool
    {
        return $call->class instanceof Node\Name && $call->name instanceof Node\Identifier && $call->name->toLowerString() === 'configure'
            && strcasecmp($this->resolvedName($call->class), 'Illuminate\\Foundation\\Application') === 0;
    }

    /**
     * The middleware groups route files and bootstrap/app.php define on the router, by
     * middlewareGroup(), pushMiddlewareToGroup() or prependMiddlewareToGroup(), on any
     * receiver: the names given as literals, and whether one is given any other way.
     *
     * @return array{names: array<string, true>, unread: bool}
     */
    private function routerDefinedGroups(): array
    {
        if ($this->routerDefinedGroups !== null) {
            return $this->routerDefinedGroups;
        }

        $names = [];
        $unread = false;
        $routeParser = new BootstrapRouteParser($this->getBasePath(), $this->parser);
        foreach ([$this->buildPath('bootstrap/app.php'), ...$routeParser->phpFilesUnder('routes')] as $file) {
            $ast = is_file($file) ? $this->parser->parseFile($file) : [];
            foreach ($this->parser->findNodes($ast, Node\Expr\CallLike::class) as $call) {
                if (! ($call instanceof Node\Expr\MethodCall || $call instanceof Node\Expr\NullsafeMethodCall || $call instanceof Node\Expr\StaticCall)
                    || ! $call->name instanceof Node\Identifier
                    || ! in_array($call->name->toLowerString(), ['middlewaregroup', 'pushmiddlewaretogroup', 'prependmiddlewaretogroup'], true)) {
                    continue;
                }
                $first = $call->isFirstClassCallable() ? null : $call->getArgs()[0] ?? null;
                if ($first !== null && $first->value instanceof Node\Scalar\String_) {
                    $names[$first->value->value] = true;
                } else {
                    $unread = true;
                }
            }
        }

        return $this->routerDefinedGroups = ['names' => $names, 'unread' => $unread];
    }

    /**
     * The middleware a literal names: a string, a ::class constant of a named class, or a
     * list of them. Null for anything else, such as a variable, a call or a concatenation.
     *
     * @return list<string>|null
     */
    private function literalMiddleware(Node\Expr $value): ?array
    {
        $items = $value instanceof Node\Expr\Array_ ? $value->items : [new Node\Expr\ArrayItem($value)];
        $names = [];
        foreach ($items as $item) {
            $name = $item instanceof Node\Expr\ArrayItem && ! $item->unpack ? $item->value : null;
            if ($name instanceof Node\Scalar\String_) {
                $names[] = $name->value;
            } elseif ($name instanceof Node\Expr\ClassConstFetch && $name->class instanceof Node\Name && ! $name->class->isSpecialClassName()
                && $name->name instanceof Node\Identifier && $name->name->toLowerString() === 'class') {
                $names[] = $this->resolvedName($name->class);
            } else {
                return null;
            }
        }

        return $names;
    }

    /**
     * Whether a route file registers routes in a closure it gives a call other than group(),
     * such as a macro or a helper, which may wrap them in a group excluding middleware the
     * file does not show: a closure or arrow function argument whose body makes a route verb
     * or group() call. A route's own handler registers none. With $unpassed, a closure or
     * arrow function given to no group() call at all, such as one held in a variable, which
     * may run anywhere or never, counts too.
     *
     * @param  array<Node>  $ast
     */
    private function registersRoutesThroughOtherCalls(array $ast, bool $unpassed = false): bool
    {
        $registering = [...RouteAuthVisitor::ROUTE_VERBS, 'group', 'options', 'any', 'match', 'redirect', 'view', 'fallback'];
        // A call on the Route facade, under any import alias, or on a $router
        $onRouter = function (Node\Expr $call): bool {
            $root = $this->chainRoot($call);
            if ($root instanceof Node\Expr\StaticCall) {
                return $this->isRouteFacadeCall($root);
            }

            return ($root instanceof Node\Expr\Variable && $root->name === 'router')
                || ($root instanceof Node\Expr\PropertyFetch && $root->name instanceof Node\Identifier && $root->name->toString() === 'router');
        };
        $registers = function (Node $closure) use ($registering, $onRouter): bool {
            foreach ($this->parser->findNodes([$closure], Node\Expr\CallLike::class) as $inner) {
                if (($inner instanceof Node\Expr\MethodCall || $inner instanceof Node\Expr\StaticCall) && $inner->name instanceof Node\Identifier
                    && in_array($inner->name->toLowerString(), $registering, true) && $onRouter($inner)) {
                    return true;
                }
            }

            return false;
        };
        $grouped = [];
        foreach ($this->parser->findNodes($ast, Node\Expr\CallLike::class) as $call) {
            $name = ($call instanceof Node\Expr\MethodCall || $call instanceof Node\Expr\StaticCall) && $call->name instanceof Node\Identifier ? $call->name->toLowerString() : null;
            if (! $call instanceof Node\Expr\CallLike || $call->isFirstClassCallable()) {
                continue;
            }
            foreach ($call->getArgs() as $arg) {
                if (! $arg->value instanceof Node\Expr\Closure && ! $arg->value instanceof Node\Expr\ArrowFunction) {
                    continue;
                }
                if ($name === 'group') {
                    $grouped[spl_object_id($arg->value)] = true;
                } elseif ($registers($arg->value)) {
                    return true;
                }
            }
        }

        foreach ($unpassed ? $this->parser->findNodes($ast, Node\Expr\Closure::class) : [] as $closure) {
            if (! isset($grouped[spl_object_id($closure)]) && $registers($closure)) {
                return true;
            }
        }
        foreach ($unpassed ? $this->parser->findNodes($ast, Node\Expr\ArrowFunction::class) : [] as $closure) {
            if (! isset($grouped[spl_object_id($closure)]) && $registers($closure)) {
                return true;
            }
        }

        return false;
    }

    /**
     * The items of the options arrays the tree's resource() and apiResource() calls are given,
     * by spl_object_id(): in place, or in a variable the visitor follows to its array literal,
     * when the scope of the call writes it once, by that literal, and reads it only as a
     * resource's options. A variable read any other way, such as a group's attributes, in
     * the scope or an arrow function it declares, which captures the scope's variables, or
     * written again, keeps its literal's exclusions read as any other; so does every variable
     * of a scope that may read variables it does not name, through a variable variable,
     * compact(), extract(), get_defined_vars(), parse_str(), eval() or an include. Each item
     * maps to whether the registrar the resource is called on excludes middleware itself,
     * which takes the place of the options' (RouteRegistrar::resource()), for every resource
     * given it.
     *
     * @param  array<Node>  $ast
     * @return array<int, bool>
     */
    private function resourceOptionItems(array $ast): array
    {
        $items = [];
        $mark = function (Node\Expr\Array_ $options, bool $overridden) use (&$items): void {
            foreach ($options->items as $item) {
                if ($item instanceof Node\Expr\ArrayItem) {
                    $items[spl_object_id($item)] = ($items[spl_object_id($item)] ?? true) && $overridden;
                }
            }
        };

        $scopes = [$ast];
        foreach ($this->parser->findNodes($ast, Node\FunctionLike::class) as $function) {
            if ($function instanceof Node\FunctionLike) {
                $scopes[] = $function->getStmts() ?? [];
            }
        }

        foreach ($scopes as $statements) {
            $nodes = RouteAuthVisitor::scopeNodes($statements);
            // The variables given as options here, the nodes reading them so, and whether
            // every resource given one is on a registrar that excludes middleware
            $optionReads = [];
            $overrides = [];
            // Each variable's array literal assignments, and every other node reading it
            $literals = [];
            $variables = [];
            $dynamic = false;
            foreach ($nodes as $node) {
                if ($node instanceof Node\Expr\ArrowFunction) {
                    // An arrow function reads the scope's variables, but those its parameters name
                    foreach (self::arrowFunctionReads($node, []) as $inner) {
                        if (! $inner instanceof Node\Expr\Variable || ! is_string($inner->name)) {
                            $dynamic = true;
                        } else {
                            $variables[$inner->name][] = $inner;
                        }
                    }
                } elseif (self::readsUnnamedVariables($node)) {
                    $dynamic = true;
                } elseif ($node instanceof Node\Expr\Assign && $node->var instanceof Node\Expr\Variable && is_string($node->var->name) && $node->expr instanceof Node\Expr\Array_) {
                    $literals[$node->var->name][] = [$node->var, $node->expr];
                } elseif ($node instanceof Node\Expr\Variable && is_string($node->name)) {
                    $variables[$node->name][] = $node;
                }

                if (! ($node instanceof Node\Expr\MethodCall || $node instanceof Node\Expr\StaticCall)
                    || ! $node->name instanceof Node\Identifier || ! in_array($node->name->toLowerString(), ['resource', 'apiresource'], true)) {
                    continue;
                }
                $overridden = $node instanceof Node\Expr\MethodCall && $this->registrarExcludes($node);
                foreach ($node->args as $index => $arg) {
                    if (! $arg instanceof Node\Arg || ($arg->name !== null ? $arg->name->toLowerString() !== 'options' : $index !== 2)) {
                        continue;
                    }
                    if ($arg->value instanceof Node\Expr\Variable && is_string($arg->value->name)) {
                        $optionReads[$arg->value->name][spl_object_id($arg->value)] = true;
                        $overrides[$arg->value->name] = ($overrides[$arg->value->name] ?? true) && $overridden;
                    }
                    if ($arg->value instanceof Node\Expr\Array_) {
                        $mark($arg->value, $overridden);
                    }
                }
            }
            if ($optionReads === [] || $dynamic) {
                continue;
            }

            $writes = RouteAuthVisitor::scopeWrites($statements);
            foreach ($optionReads as $name => $reads) {
                if (($writes[$name] ?? 0) !== 1 || count($literals[$name] ?? []) !== 1) {
                    continue;
                }
                [$assigned, $literal] = $literals[$name][0];
                $followed = true;
                foreach ($variables[$name] ?? [] as $variable) {
                    if ($variable !== $assigned && ! isset($reads[spl_object_id($variable)])) {
                        $followed = false;
                    }
                }
                if ($followed) {
                    $mark($literal, $overrides[$name] ?? false);
                }
            }
        }

        return $items;
    }

    /**
     * The variables an arrow function's body reads from the scope it captures, with each
     * node that may read variables it does not name (see self::readsUnnamedVariables()). The
     * parameters of the arrow function, and of each arrow function nested in it within that
     * one's body, shadow the scope's variables. A closure in the body reads only what it
     * imports; a class declared there has scopes of its own.
     *
     * @param  array<string, true>  $shadowed  The names enclosing arrow functions' parameters shadow
     * @return list<Node>
     */
    private static function arrowFunctionReads(Node $node, array $shadowed): array
    {
        if ($node instanceof Node\Expr\ArrowFunction) {
            foreach ($node->params as $param) {
                if ($param->var instanceof Node\Expr\Variable && is_string($param->var->name)) {
                    $shadowed[$param->var->name] = true;
                }
            }

            return self::arrowFunctionReads($node->expr, $shadowed);
        }
        if ($node instanceof Node\Expr\Variable) {
            return is_string($node->name) && isset($shadowed[$node->name]) ? [] : [$node];
        }

        $reads = self::readsUnnamedVariables($node) ? [$node] : [];
        if ($node instanceof Node\Stmt\ClassLike) {
            return $reads;
        }
        $children = $node instanceof Node\Expr\Closure ? $node->uses : [];
        if (! $node instanceof Node\Expr\Closure) {
            foreach ($node->getSubNodeNames() as $name) {
                foreach (is_array($node->{$name}) ? $node->{$name} : [$node->{$name}] as $child) {
                    if ($child instanceof Node) {
                        $children[] = $child;
                    }
                }
            }
        }
        foreach ($children as $child) {
            $reads = [...$reads, ...self::arrowFunctionReads($child, $shadowed)];
        }

        return $reads;
    }

    /**
     * Whether a node may read variables it does not name: a variable variable, compact(),
     * extract(), get_defined_vars(), parse_str(), eval() or an include.
     */
    private static function readsUnnamedVariables(Node $node): bool
    {
        return ($node instanceof Node\Expr\Variable && ! is_string($node->name))
            || $node instanceof Node\Expr\Eval_ || $node instanceof Node\Expr\Include_
            || ($node instanceof Node\Expr\FuncCall && $node->name instanceof Node\Name
                && in_array($node->name->toLowerString(), ['compact', 'extract', 'get_defined_vars', 'parse_str'], true));
    }

    /**
     * Whether the registrar a resource() or apiResource() call is chained on excludes
     * middleware through withoutMiddleware().
     */
    private function registrarExcludes(Node\Expr\MethodCall $resource): bool
    {
        $current = $resource->var;
        while ($current instanceof Node\Expr\MethodCall || $current instanceof Node\Expr\StaticCall) {
            if ($current->name instanceof Node\Identifier && $current->name->toLowerString() === 'withoutmiddleware') {
                return true;
            }
            if ($current instanceof Node\Expr\StaticCall) {
                return false;
            }
            $current = $current->var;
        }

        return false;
    }

    /**
     * Whether a method call is chained on a resource() or apiResource() registration, on the
     * PendingResourceRegistration it returns.
     */
    private function chainedOnResource(Node\Expr\MethodCall|Node\Expr\NullsafeMethodCall $call): bool
    {
        $current = $call->var;
        while ($current instanceof Node\Expr\MethodCall || $current instanceof Node\Expr\StaticCall) {
            if ($current->name instanceof Node\Identifier && in_array($current->name->toLowerString(), ['resource', 'apiresource'], true)) {
                return true;
            }
            if ($current instanceof Node\Expr\StaticCall) {
                return false;
            }
            $current = $current->var;
        }

        return false;
    }

    /**
     * Whether a tree needs the route parser's walk: it makes a ->group() call, by any case,
     * on a chain that does not start at a Route facade call that builds a registrar, such as
     * one on a variable, app('router') or Route::getFacadeRoot(), as only the walk tells
     * whether its receiver is the router; or it reads a variable only the walk resolves: the
     * receiver of a route verb call, assigned a chain the Route facade starts (directly or
     * through another such variable), a ->middleware() / ->withoutMiddleware() argument, a
     * resource's ->middlewareFor() / ->withoutMiddlewareFor() argument, its options array or
     * a value under a key of it the visitor reads (see self::hasVariableResourceOptions()),
     * a group's attribute array or its 'middleware' or 'excluded_middleware' value, each
     * alone or as an item of a list, or the action of a route verb or the class of a
     * controller() call on a chain the Route facade starts (see
     * {@see self::hasVariableAction()}).
     * A verb on anything else, such as $request->get(...), needs no walk.
     *
     * @param  array<Node>  $ast
     */
    private function registersOffTheFacade(array $ast): bool
    {
        $registrars = null;
        foreach ($this->parser->findNodes($ast, Node\Expr\MethodCall::class) as $call) {
            if (! $call instanceof Node\Expr\MethodCall || ! $call->name instanceof Node\Identifier) {
                continue;
            }
            $name = $call->name->toLowerString();
            if ((in_array($name, ['middleware', 'withoutmiddleware', 'middlewarefor', 'withoutmiddlewarefor'], true) && $this->hasVariableArgument($call))
                || ($name === 'group' && $this->hasVariableMiddlewareAttribute($call))
                || ($this->hasVariableAction($call) && $this->isRouteFacadeCall($this->chainRoot($call)))) {
                return true;
            }
            if ($this->hasVariableResourceOptions($call)) {
                return true;
            }
            if (! in_array($name, ['group', ...RouteAuthVisitor::ROUTE_VERBS], true)) {
                continue;
            }
            $root = $this->chainRoot($call);
            if ($name !== 'group') {
                $registrars ??= $this->registrarVariables($ast);
                if ($root instanceof Node\Expr\Variable && is_string($root->name) && isset($registrars[$root->name])) {
                    return true;
                }

                continue;
            }
            if (! $root instanceof Node\Expr\StaticCall || ! $root->class instanceof Node\Name || ! $root->name instanceof Node\Identifier
                || strcasecmp($root->class->getLast(), 'Route') !== 0 || $root->name->toLowerString() === 'getfacaderoot') {
                return true;
            }
        }

        foreach ($this->parser->findNodes($ast, Node\Expr\StaticCall::class) as $call) {
            if ($call instanceof Node\Expr\StaticCall && $call->name instanceof Node\Identifier
                && ((in_array($call->name->toLowerString(), ['middleware', 'withoutmiddleware'], true) && $this->hasVariableArgument($call))
                    || ($call->name->toLowerString() === 'group' && $this->hasVariableMiddlewareAttribute($call))
                    || ($this->hasVariableAction($call) && $this->isRouteFacadeCall($call))
                    || $this->hasVariableResourceOptions($call))) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether a call is given in a variable what only the walk resolves: the class of a
     * controller() call, or a route verb's action, such as an action array or a handler,
     * or an item of an inline one, such as its 'uses' or 'middleware' value or a tuple's
     * class, or the verbs of match() (see {@see self::holdsVariable()}).
     */
    private function hasVariableAction(Node\Expr\MethodCall|Node\Expr\StaticCall $call): bool
    {
        if (! $call->name instanceof Node\Identifier) {
            return false;
        }
        $name = $call->name->toLowerString();
        if ($name === 'controller') {
            $argument = $call->args[0] ?? null;

            return $argument instanceof Node\Arg && $argument->value instanceof Node\Expr\Variable;
        }
        if (! in_array($name, RouteAuthVisitor::ROUTE_VERBS, true)) {
            return false;
        }
        $verbs = $call->args[0] ?? null;
        if ($name === 'match' && $verbs instanceof Node\Arg && $this->holdsVariable($verbs->value)) {
            return true;
        }
        $action = $call->args[RouteAuthVisitor::actionPosition($call)] ?? null;

        return $action instanceof Node\Arg && $this->holdsVariable($action->value);
    }

    /**
     * Whether an expression is a static call on the Route facade, under any import alias.
     */
    private function isRouteFacadeCall(Node\Expr $expr): bool
    {
        return $expr instanceof Node\Expr\StaticCall && $expr->class instanceof Node\Name
            && strcasecmp(basename(str_replace('\\', '/', $this->resolvedName($expr->class))), 'Route') === 0;
    }

    /**
     * Whether a resource() or apiResource() call is given its options array in a variable,
     * or an options array with a variable anywhere under a key resourceMiddleware() reads:
     * 'middleware', 'excluded_middleware' or 'middleware_for'.
     */
    private function hasVariableResourceOptions(Node\Expr\MethodCall|Node\Expr\StaticCall $call): bool
    {
        if (! $call->name instanceof Node\Identifier || ! in_array($call->name->toLowerString(), ['resource', 'apiresource'], true)) {
            return false;
        }

        foreach ($call->args as $index => $arg) {
            if (! $arg instanceof Node\Arg || ($arg->name !== null ? $arg->name->toLowerString() !== 'options' : $index !== 2)) {
                continue;
            }
            if ($arg->value instanceof Node\Expr\Variable) {
                return true;
            }
            // Only the keys resourceMiddleware() reads, at any depth
            foreach ($arg->value instanceof Node\Expr\Array_ ? $arg->value->items : [] as $item) {
                if ($item instanceof Node\Expr\ArrayItem && $item->key instanceof Node\Scalar\String_
                    && in_array($item->key->value, ['middleware', 'excluded_middleware', 'middleware_for'], true)
                    && $this->parser->findNodes([$item->value], Node\Expr\Variable::class) !== []) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Whether a call is given a variable as an argument.
     */
    private function hasVariableArgument(Node\Expr\MethodCall|Node\Expr\StaticCall $call): bool
    {
        foreach ($call->args as $arg) {
            if ($arg instanceof Node\Arg && $this->holdsVariable($arg->value)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether a value is a variable, or a list or a concatenation with a variable among its
     * items or operands, at any depth.
     */
    private function holdsVariable(Node\Expr $value): bool
    {
        if ($value instanceof Node\Expr\Array_) {
            foreach ($value->items as $item) {
                if ($item instanceof Node\Expr\ArrayItem && $this->holdsVariable($item->value)) {
                    return true;
                }
            }
        }
        if ($value instanceof Node\Expr\BinaryOp\Concat) {
            return $this->holdsVariable($value->left) || $this->holdsVariable($value->right);
        }

        return $value instanceof Node\Expr\Variable;
    }

    /**
     * Whether a group call is given its attribute array in a variable, or one whose
     * 'middleware', 'excluded_middleware', 'can' or 'controller' key holds a variable (see
     * {@see self::holdsVariable()}).
     */
    private function hasVariableMiddlewareAttribute(Node\Expr\MethodCall|Node\Expr\StaticCall $call): bool
    {
        $attributes = $call->args[0] ?? null;
        if (! $attributes instanceof Node\Arg || count($call->args) < 2) {
            return false;
        }
        if ($attributes->value instanceof Node\Expr\Variable) {
            return true;
        }

        foreach ($attributes->value instanceof Node\Expr\Array_ ? $attributes->value->items : [] as $item) {
            if ($item instanceof Node\Expr\ArrayItem && $item->key instanceof Node\Scalar\String_
                && in_array($item->key->value, ['middleware', 'excluded_middleware', 'can', 'controller'], true) && $this->holdsVariable($item->value)) {
                return true;
            }
        }

        return false;
    }

    /**
     * The node a method call chain starts at.
     */
    private function chainRoot(Node\Expr $expr): Node\Expr
    {
        while ($expr instanceof Node\Expr\MethodCall) {
            $expr = $expr->var;
        }

        return $expr;
    }

    /**
     * The names of the variables a tree assigns, at any depth, a chain that starts at a
     * Route static call, or at a variable an earlier assignment in the tree so assigned.
     *
     * @param  array<Node>  $ast
     * @return array<string, true>
     */
    private function registrarVariables(array $ast): array
    {
        $names = [];
        foreach ($this->parser->findNodes($ast, Node\Expr\Assign::class) as $assign) {
            if (! $assign instanceof Node\Expr\Assign || ! $assign->var instanceof Node\Expr\Variable || ! is_string($assign->var->name)) {
                continue;
            }
            $root = $this->chainRoot($assign->expr);
            if (($root instanceof Node\Expr\StaticCall && $root->class instanceof Node\Name && strcasecmp($root->class->getLast(), 'Route') === 0)
                || ($root instanceof Node\Expr\Variable && is_string($root->name) && isset($names[$root->name]))) {
                $names[$assign->var->name] = true;
            }
        }

        return $names;
    }

    /**
     * Determine whether every route physically nested within a group's line
     * range is explicitly public (whitelisted URI, guest, or auth removed) or
     * authenticated by middleware of its own, as the group's has none.
     *
     * Returns false when the group contains no routes, so genuinely empty or
     * non-whitelisted groups continue to be flagged.
     *
     * @param  array{middleware: list<string>, effective_middleware: list<string>, unregistered_middleware: list<string>, removed: list<string>, opaque_removals: bool, line: int, end_line: int, is_static_group: bool}  $group
     * @param  list<array{uri: string, match_uris: list<list<string>>, http_methods: list<string>, controller: string|null, action: string|null, is_closure: bool, middleware: list<string>, unregistered_middleware: list<string>, direct_remove: list<string>, action_remove: list<string>, removed: list<string>, middleware_before_direct: list<string>, removed_before_direct: list<string>, opaque_removals: bool, line: int, every_url: bool, resource_actions: list<string>, registration: int}>  $routes
     * @param  list<string>  $base  The middleware the file's registrations give it (see self::resolveRouteFileBaseMiddleware())
     */
    private function groupLeavesNoRouteOpen(array $group, array $routes, array $base): bool
    {
        $found = false;

        foreach ($routes as $route) {
            // Only consider routes that physically sit inside this group's braces.
            if ($route['line'] < $group['line'] || $route['line'] > $group['end_line']) {
                continue;
            }

            $found = true;

            $isClosed = $this->isRoutePublic($route)
                || $this->routeOptsOutOfAuth($route, $base)
                || $this->isGuestRoute($route)
                || $this->isRouteMiddlewareAuthenticated($route['middleware'], $route['removed'])
                || $this->controllerAuthCoversRoute($route);

            if (! $isClosed) {
                return false;
            }
        }

        return $found;
    }

    /**
     * Whether a static group, Route::group($attributes, $routes), loads its routes only from
     * route files and every route those files register is closed as
     * {@see self::groupLeavesNoRouteOpen()} reads one inside the group: given the path of
     * each, as base_path('routes/x.php') or __DIR__.'/x.php', or a closure or arrow function
     * whose body only requires or includes them. A route counts as authenticated by its own
     * middleware and the groups of its file alone, without what the file's registrations
     * give it, as this group gives it none. False when the group cannot be told apart from
     * another on its line, it or a group around it excludes middleware, its attributes are
     * not an array literal of literal keys, or a file cannot be read, registers no route, or
     * holds a statement that is not a route registration the visitor reads (see
     * {@see self::onlyReadRouteStatements()}).
     *
     * @param  array{line: int, removed: list<string>, opaque_removals: bool}  $group
     * @param  array<Node>  $ast  The tree of the file declaring the group
     */
    private function groupLoadsNoOpenRoute(array $group, array $ast, string $file): bool
    {
        $calls = array_values(array_filter($this->parser->findNodes($ast, Node\Expr\StaticCall::class), fn (Node $call): bool => $call instanceof Node\Expr\StaticCall
            && $call->getStartLine() === $group['line'] && $call->name instanceof Node\Identifier && $call->name->toLowerString() === 'group'
            && $this->isRouteFacadeCall($call)));
        if (count($calls) !== 1 || $calls[0]->isFirstClassCallable() || $group['removed'] !== [] || $group['opaque_removals']) {
            return false;
        }

        $routeParser = new BootstrapRouteParser($this->getBasePath(), $this->parser);
        $dir = dirname($file);
        $loaded = [];
        // Router::group() takes its attribute array first, which groupRoutes() hands back too:
        // one excluding middleware, or setting attributes by keys it cannot read, keeps the finding
        $attributes = count($calls[0]->args) > 1 && $calls[0]->args[0] instanceof Node\Arg ? $calls[0]->args[0]->value : null;
        if (! $attributes instanceof Node\Expr\Array_ || $calls[0]->args[0]->name !== null) {
            return false;
        }
        foreach ($attributes->items as $item) {
            if (! $item instanceof Node\Expr\ArrayItem || $item->unpack || ! $item->key instanceof Node\Scalar\String_
                || strtolower($item->key->value) === 'excluded_middleware') {
                return false;
            }
        }
        foreach ($routeParser->groupRoutes($calls[0]->args) as $entry) {
            if ($entry === $attributes) {
                continue;
            }
            $body = match (true) {
                $entry instanceof Node\Expr\Closure => $entry->stmts,
                $entry instanceof Node\Expr\ArrowFunction => [new Node\Stmt\Expression($entry->expr)],
                default => null,
            };
            $files = [];
            foreach ($body ?? [] as $statement) {
                $include = $statement instanceof Node\Stmt\Expression ? $statement->expr : null;
                $files[] = $include instanceof Node\Expr\Include_ ? $routeParser->includedFile($include, $dir) : null;
            }
            if ($body === null) {
                $files[] = $routeParser->groupRouteFile($entry, $dir);
            }
            if ($files === [] || in_array(null, $files, true)) {
                return false;
            }
            array_push($loaded, ...$files);
        }

        foreach ($loaded as $path) {
            $tree = (string) realpath($path) !== (string) realpath($file) ? $this->parser->parseFile($path) : [];
            if ($tree === [] || $this->parser->hasFailure($path)) {
                return false;
            }
            $tree = $this->resolveNamesForMatching($tree);
            if (! $this->onlyReadRouteStatements($tree) || $this->registersRoutesThroughOtherCalls($tree, unpassed: true)) {
                return false;
            }
            $routes = $this->visitRouteFile($path, $tree)->getCollectedRoutes();
            if ($routes === []) {
                return false;
            }
            foreach ($routes as $route) {
                if (! $this->isRoutePublic($route) && ! $this->routeOptsOutOfAuth($route, []) && ! $this->isGuestRoute($route)
                    && ! $this->isRouteMiddlewareAuthenticated($route['unregistered_middleware'], $route['removed'])
                    && ! $this->controllerAuthCoversRoute($route)) {
                    return false;
                }
            }
        }

        return $loaded !== [];
    }

    /**
     * Whether statements, such as a route file's, are only imports, declare() and empty
     * statements, a namespace block of such statements, and route registrations the visitor
     * collects: each a statement of its own, a chain on the Route facade (see
     * {@see self::onRouteFacade()}) that registers a route by a verb the visitor reads, or
     * ends in a group() given, last, a closure or arrow function whose body is read the same
     * way, after nothing but attribute arrays. Anything else, such as a call on $router, a
     * variable, a require or a Route::fallback(), may register routes the visitor does not
     * collect.
     *
     * @param  array<Node>  $statements
     */
    private function onlyReadRouteStatements(array $statements): bool
    {
        foreach ($statements as $statement) {
            if ($statement instanceof Node\Stmt\Use_ || $statement instanceof Node\Stmt\GroupUse || $statement instanceof Node\Stmt\Nop || $statement instanceof Node\Stmt\Declare_) {
                continue;
            }
            if ($statement instanceof Node\Stmt\Namespace_) {
                if (! $this->onlyReadRouteStatements($statement->stmts)) {
                    return false;
                }

                continue;
            }
            $expr = $statement instanceof Node\Stmt\Expression ? $statement->expr : null;
            if (! ($expr instanceof Node\Expr\MethodCall || $expr instanceof Node\Expr\StaticCall) || ! $this->onRouteFacade($expr)
                || ! $expr->name instanceof Node\Identifier || $expr->isFirstClassCallable()) {
                return false;
            }
            $name = $expr->name->toLowerString();
            if ($name === 'group') {
                $args = $expr->getArgs();
                $routes = array_pop($args)?->value;
                $body = match (true) {
                    $routes instanceof Node\Expr\Closure => $routes->stmts,
                    $routes instanceof Node\Expr\ArrowFunction => [new Node\Stmt\Expression($routes->expr)],
                    default => null,
                };
                if ($body === null || array_filter($args, fn (Node\Arg $arg): bool => ! $arg->value instanceof Node\Expr\Array_) !== [] || ! $this->onlyReadRouteStatements($body)) {
                    return false;
                }

                continue;
            }
            // The verbs the visitor collects; a chain's last call may be a route attribute
            $verbs = [];
            for ($call = $expr; $call instanceof Node\Expr\MethodCall || $call instanceof Node\Expr\StaticCall; $call = $call instanceof Node\Expr\MethodCall ? $call->var : null) {
                if ($call->name instanceof Node\Identifier && isset(self::ROUTE_ACTION_POSITIONS[$call->name->toLowerString()])) {
                    $verbs[] = $call->name->toLowerString();
                }
            }
            if (count($verbs) !== 1 || ! in_array($verbs[0], RouteAuthVisitor::ROUTE_VERBS, true)) {
                return false;
            }
        }

        return true;
    }

    /**
     * Check controller for missing authentication.
     *
     * @param  array<mixed>  $issues
     */
    private function checkController(string $file, array &$issues): void
    {
        $ast = $this->parser->parseFile($file);
        if (empty($ast)) {
            return;
        }

        // Extract namespace once per file for FQCN key construction
        $namespaceNodes = $this->parser->findNodes($ast, Node\Stmt\Namespace_::class);
        $namespace = '';
        if (! empty($namespaceNodes) && $namespaceNodes[0] instanceof Node\Stmt\Namespace_ && $namespaceNodes[0]->name !== null) {
            $namespace = $namespaceNodes[0]->name->toString();
        }

        // Resolve names so a middleware() list's ::class constants and new Middleware(...)
        // read as the classes they name
        $classes = $this->parser->findClasses($this->resolveNamesForMatching($ast));

        foreach ($classes as $class) {
            $className = $class->name ? $class->name->toString() : 'Unknown';

            // Check if controller has middleware in constructor
            $constructorMiddlewareInfo = $this->getConstructorMiddlewareInfo($class);

            // Check if controller has middleware() method
            $middlewareMethodInfo = $this->getMiddlewareMethodInfo($class);

            // Check public methods
            foreach ($class->stmts as $stmt) {
                if ($stmt instanceof Node\Stmt\ClassMethod) {
                    $methodName = $stmt->name->toString();

                    // Skip constructors and special methods
                    if (in_array($methodName, ['__construct', 'middleware'])) {
                        continue;
                    }

                    // Skip if method is not public
                    if (! $stmt->isPublic()) {
                        continue;
                    }

                    // Check sensitive methods (including invokable controllers)
                    if (in_array($methodName, $this->sensitiveControllerMethods) || $methodName === '__invoke') {
                        // Build both short-name and FQCN keys for lookup
                        $controllerMethodKey = "{$className}::{$methodName}";
                        $fqcnKey = $namespace !== '' ? "{$namespace}\\{$className}::{$methodName}" : $controllerMethodKey;

                        // Skip if this controller method is intentionally public (check both key forms)
                        if (isset($this->publicControllerMethods[$fqcnKey]) || isset($this->publicControllerMethods[$controllerMethodKey])) {
                            continue; // Method is intentionally public via route-level decision
                        }

                        // Check if method has controller-level auth middleware
                        $hasAuthMiddleware = $this->isControllerMethodAuthenticated($methodName, $constructorMiddlewareInfo, $this->controllerMiddlewareInfoFor($class, $middlewareMethodInfo, $fqcnKey, $controllerMethodKey), $this->controllerMiddlewareInfoFor($class, $this->getMiddlewareMethodInfo($class, true, true, false), $fqcnKey, $controllerMethodKey));

                        // Also consider method authenticated if protected at route level (check both key forms)
                        $stats = $this->routeAuthStats[$fqcnKey] ?? $this->routeAuthStats[$controllerMethodKey] ?? null;

                        $isRouteProtected = $stats !== null && $stats['total'] > 0 && $stats['authenticated'] === $stats['total'];

                        if (! $hasAuthMiddleware && ! $isRouteProtected) {
                            $issues[] = $this->createIssueWithSnippet(
                                message: "Sensitive method {$className}::{$methodName}() without authentication check",
                                filePath: $file,
                                lineNumber: $stmt->getLine(),
                                severity: Severity::High,
                                recommendation: $this->isLaravel11OrNewer()
                                    ? 'Apply the auth middleware at the route or route group level that reaches this method. Constructor-based middleware was removed in Laravel 11. If intentionally public, add route URIs to the public_routes config option.'
                                    : 'Apply the auth middleware in the controller constructor or on all routes that reach this method. If intentionally public, add route URIs to the public_routes config option.',
                            );

                            continue;
                        }
                    }
                }
            }
        }
    }

    /**
     * Check FormRequest for missing or weak authorization.
     *
     * @param  array<mixed>  $issues
     */
    private function checkFormRequest(string $file, array &$issues): void
    {
        $ast = $this->parser->parseFile($file);
        if (empty($ast)) {
            return;
        }

        $classes = $this->parser->findClasses($this->resolveNamesForMatching($ast));

        foreach ($classes as $class) {
            $className = $class->name ? $class->name->toString() : 'Unknown';

            // Check if it extends FormRequest
            if (! $this->extendsFormRequest($class)) {
                continue;
            }

            // Extract namespace for FQCN construction
            $namespaceNodes = $this->parser->findNodes($ast, Node\Stmt\Namespace_::class);
            $namespace = '';
            if (! empty($namespaceNodes) && $namespaceNodes[0] instanceof Node\Stmt\Namespace_
                    && $namespaceNodes[0]->name !== null) {
                $namespace = $namespaceNodes[0]->name->toString();
            }

            // Build FQCN from namespace + short name
            $fqcn = $namespace !== '' ? "{$namespace}\\{$className}" : $className;

            // Find authorize() method
            $authorizeMethod = null;
            foreach ($class->stmts as $stmt) {
                if ($stmt instanceof Node\Stmt\ClassMethod && $stmt->name->toLowerString() === 'authorize') {
                    $authorizeMethod = $stmt;
                    break;
                }
            }

            // FormRequest::passesAuthorization() authorizes every request when the class
            // declares no authorize() method, as when it returns true. Read only for a class
            // extending FormRequest itself and using no trait: another parent or a trait may
            // declare one
            if ($authorizeMethod === null) {
                if ($this->extendsFrameworkFormRequest($class) && $class->getTraitUses() === []
                    && $this->isFormRequestUsedInUnprotectedSensitiveAction($fqcn)) {
                    $issues[] = $this->createIssueWithSnippet(
                        message: "{$className} has no authorize() method, so every request is authorized",
                        filePath: $file,
                        lineNumber: $class->getStartLine(),
                        severity: Severity::High,
                        recommendation: 'Add an authorize() method with real authorization logic using a Gate or Policy check against the authenticated user, or apply auth middleware at the route or controller level.',
                        metadata: [
                            'type' => 'form_request_authorization',
                            'class' => $className,
                        ]
                    );
                }

                continue;
            }

            // Check if authorize() returns true without any checks
            if ($this->authorizesWithoutChecks($authorizeMethod)) {
                // Only flag if actually used in a sensitive, unprotected action.
                // Without usage context, authorize() => true is ambiguous.
                if ($this->isFormRequestUsedInUnprotectedSensitiveAction($fqcn)) {
                    $issues[] = $this->createIssueWithSnippet(
                        message: "{$className}::authorize() returns true without authorization checks",
                        filePath: $file,
                        lineNumber: $authorizeMethod->getLine(),
                        severity: Severity::High,
                        recommendation: 'Add real authorization logic in the authorize() method using a Gate or Policy check against the authenticated user, or apply auth middleware at the route or controller level.',
                        metadata: [
                            'type' => 'form_request_authorization',
                            'class' => $className,
                        ]
                    );
                }
            }
        }
    }

    /**
     * Check if a class extends FormRequest.
     */
    private function extendsFormRequest(Node\Stmt\Class_ $class): bool
    {
        if ($class->extends === null) {
            return false;
        }

        $extends = $class->extends->toString();

        return str_contains($extends, 'FormRequest');
    }

    /**
     * Whether a class extends Illuminate\Foundation\Http\FormRequest directly, as its
     * imports resolve the parent's name.
     */
    private function extendsFrameworkFormRequest(Node\Stmt\Class_ $class): bool
    {
        return $class->extends !== null
            && strcasecmp($this->resolvedName($class->extends), 'Illuminate\\Foundation\\Http\\FormRequest') === 0;
    }

    /**
     * Check if authorize() method returns true without any checks.
     */
    private function authorizesWithoutChecks(Node\Stmt\ClassMethod $method): bool
    {
        if ($method->stmts === null || empty($method->stmts)) {
            return false;
        }

        // Look for immediate "return true;"
        foreach ($method->stmts as $stmt) {
            if ($stmt instanceof Node\Stmt\Return_) {
                $returnValue = $stmt->expr;

                // Check for "return true;"
                if ($returnValue instanceof Node\Expr\ConstFetch) {
                    $constName = $returnValue->name->toString();
                    if (strcasecmp($constName, 'true') === 0) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /**
     * Get FormRequest files.
     *
     * @return array<string>
     */
    private function getFormRequestFiles(): array
    {
        $files = [];

        foreach ($this->getPhpFiles() as $file) {
            if (str_contains($this->projectPath($file), '/Requests/') || str_ends_with($file, 'Request.php')) {
                $files[] = $file;
            }
        }

        return $files;
    }

    /**
     * Find all controller methods that type-hint the given FormRequest, read from the index
     * {@see self::controllerParameterTypes()} builds once per analysis.
     *
     * @return list<array{controllerClass: string, namespace: string, methodName: string, classNode: Node\Stmt\Class_}>
     */
    private function findFormRequestUsagesInControllers(string $fqcn): array
    {
        $this->controllerParameterTypes ??= $this->controllerParameterTypes();

        return $this->controllerParameterTypes[strtolower($fqcn)] ?? [];
    }

    /**
     * The public controller methods each class is the type of a parameter of, keyed by the
     * class name, lowercase. Parameter type names are resolved through each file's namespace
     * and use imports, so only the FQCN matches: a type that cannot be resolved, or names
     * another class of the same short name, is no usage.
     *
     * @return array<string, list<array{controllerClass: string, namespace: string, methodName: string, classNode: Node\Stmt\Class_}>>
     */
    private function controllerParameterTypes(): array
    {
        $index = [];

        foreach ($this->getControllerFiles() as $file) {
            $ast = $this->parser->parseFile($file);
            if (empty($ast)) {
                continue;
            }

            // Resolve names through the file's namespace and imports
            $ast = $this->resolveNamesForMatching($ast);

            // Extract namespace
            $namespaceNodes = $this->parser->findNodes($ast, Node\Stmt\Namespace_::class);
            $ns = '';
            if (! empty($namespaceNodes) && $namespaceNodes[0] instanceof Node\Stmt\Namespace_
                    && $namespaceNodes[0]->name !== null) {
                $ns = $namespaceNodes[0]->name->toString();
            }

            foreach ($this->parser->findClasses($ast) as $class) {
                $controllerClass = $class->name ? $class->name->toString() : 'Unknown';

                foreach ($class->stmts as $stmt) {
                    if (! ($stmt instanceof Node\Stmt\ClassMethod) || ! $stmt->isPublic()) {
                        continue;
                    }

                    // Each class the method takes, once
                    $types = [];
                    foreach ($stmt->getParams() as $param) {
                        $resolvedType = $param->type instanceof Node\Name ? $param->type->getAttribute('resolvedName') : null;
                        if ($resolvedType instanceof Node\Name\FullyQualified) {
                            $types[$resolvedType->toLowerString()] = true;
                        }
                    }

                    foreach (array_keys($types) as $type) {
                        $index[$type][] = [
                            'controllerClass' => $controllerClass,
                            'namespace' => $ns,
                            'methodName' => $stmt->name->toString(),
                            'classNode' => $class,
                        ];
                    }
                }
            }
        }

        return $index;
    }

    /**
     * Return true only when the FormRequest, one whose authorize() returns true or which
     * declares none, is injected into a sensitive controller action that is not protected
     * by any auth signal.
     */
    private function isFormRequestUsedInUnprotectedSensitiveAction(string $fqcn): bool
    {
        $usages = $this->findFormRequestUsagesInControllers($fqcn);

        if (empty($usages)) {
            return false; // No usage found — cannot determine risk
        }

        foreach ($usages as $usage) {
            $method = $usage['methodName'];
            $controllerClass = $usage['controllerClass'];
            $ns = $usage['namespace'];
            $classNode = $usage['classNode'];

            // Only flag if method is sensitive
            if (! in_array($method, $this->sensitiveControllerMethods, true)
                    && $method !== '__invoke') {
                continue;
            }

            // Build lookup keys (same pattern as checkController())
            $shortKey = "{$controllerClass}::{$method}";
            $fqcnKey = $ns !== '' ? "{$ns}\\{$controllerClass}::{$method}" : $shortKey;

            // 1. Intentionally public via route analysis
            //    (covers guest groups, GET routes, explicit ->withoutMiddleware(['auth']))
            if (isset($this->publicControllerMethods[$fqcnKey])
                    || isset($this->publicControllerMethods[$shortKey])) {
                continue;
            }

            // 2. Route-level auth/authorization middleware
            $stats = $this->routeAuthStats[$fqcnKey] ?? $this->routeAuthStats[$shortKey] ?? null;
            if ($stats !== null && $stats['total'] > 0
                    && $stats['authenticated'] === $stats['total']) {
                continue;
            }

            // 3. Controller constructor or middleware() method protection
            $constructorInfo = $this->getConstructorMiddlewareInfo($classNode);
            $middlewareMethodInfo = $this->controllerMiddlewareInfoFor($classNode, $this->getMiddlewareMethodInfo($classNode), $fqcnKey, $shortKey);
            $masterMethodInfo = $this->controllerMiddlewareInfoFor($classNode, $this->getMiddlewareMethodInfo($classNode, true, true, false), $fqcnKey, $shortKey);
            if ($this->isControllerMethodAuthenticated($method, $constructorInfo, $middlewareMethodInfo, $masterMethodInfo)) {
                continue;
            }

            // Sensitive + unprotected across all signals → real risk
            return true;
        }

        return false; // All usages are either non-sensitive or already protected
    }

    /**
     * Get middleware information from controller's constructor.
     *
     * Returns one entry per $this->middleware() call, as Controller::middleware() records
     * each call with its own options: the auth or authorization middleware the call names
     * with the 'only' or 'except' methods it is limited to, or null if none does. The first
     * call master read is read as master read it; each other one, and any naming auth in a
     * form master did not read (see self::extractMiddlewareFromExpression()), only when made
     * on $this.
     *
     * @return list<array{string, array<string, array<string>>}>|null
     */
    private function getConstructorMiddlewareInfo(Node\Stmt\Class_ $class): ?array
    {
        $entries = [];
        $masterRead = false;
        foreach ($class->getMethod('__construct')->stmts ?? [] as $statement) {
            if (! $statement instanceof Node\Stmt\Expression) {
                continue;
            }
            $master = $masterRead ? null : $this->extractMiddlewareFromExpression($statement->expr);
            if ($master !== null) {
                $entries[] = $master;
                $masterRead = true;

                continue;
            }
            $entry = $this->extractMiddlewareFromExpression($statement->expr, true);
            if ($entry !== null) {
                $entries[] = $entry;
            }
        }

        return $entries !== [] ? $entries : null;
    }

    /**
     * Extract middleware information from an expression, including chained methods.
     *
     * Handles:
     * - $this->middleware('auth')
     * - $this->middleware('auth')->only(['destroy'])
     * - $this->middleware('auth')->except(['index'])
     *
     * Given $normalize, the call must be made on $this, and a first argument naming auth in a
     * form master did not read, such as Authenticate::class, Authenticate::class.':web', an
     * App\ subclass of it or its alias, or a group holding auth, is read as its normalized
     * name (see self::normalizedAuthName()), so every check credits it exactly as it credits
     * the 'auth' it stands for.
     *
     * @return array{string, array<string, array<string>>}|null
     */
    private function extractMiddlewareFromExpression(Node\Expr $expr, bool $normalize = false): ?array
    {
        // Track chained method calls
        $middlewareName = null;
        $constraints = [];
        $currentExpr = $expr;

        // Walk through chained method calls (e.g., middleware()->only())
        while ($currentExpr instanceof Node\Expr\MethodCall) {
            $methodName = $currentExpr->name instanceof Node\Identifier ? $currentExpr->name->toLowerString() : null;

            if ($methodName === 'middleware') {
                // The options array of Controller::middleware($middleware, $options), its only
                // and except lists recorded apart, as only controllerAuthCovers() reads them
                $options = $currentExpr->args[1] ?? null;
                if ($options instanceof Node\Arg) {
                    foreach ($options->value instanceof Node\Expr\Array_ ? $options->value->items : [null] as $option) {
                        if (! $option instanceof Node\Expr\ArrayItem) {
                            $constraints['unread'] = [];

                            continue;
                        }
                        $key = $option->key instanceof Node\Scalar\String_ ? $option->key->value : null;
                        if ($key === 'only' || $key === 'except') {
                            $methods = $this->stringList($option->value);
                            if ($methods === null) {
                                $constraints['unread'] = [];
                            } else {
                                $constraints['option_'.$key] = $methods;
                            }
                        }
                    }
                }

                // Extract middleware name from arguments
                foreach ($currentExpr->args as $arg) {
                    // A first-class callable yields a VariadicPlaceholder, which has no value.
                    $value = $arg instanceof Node\Arg ? $arg->value : null;
                    if ($value instanceof Node\Scalar\String_) {
                        // Check for auth or authorization middleware, or a group running either
                        if ($this->isAuthMiddleware($value->value) || $this->isAuthorizationMiddleware($value->value) || $this->namesAuthenticatingGroup($value->value)) {
                            $middlewareName = $value->value;
                        }
                    }
                    // Also check array arguments like ['auth', 'can:update,post']
                    if ($value instanceof Node\Expr\Array_) {
                        foreach ($value->items as $item) {
                            if ($item instanceof Node\Expr\ArrayItem && $item->value instanceof Node\Scalar\String_) {
                                if ($this->isAuthMiddleware($item->value->value) || $this->isAuthorizationMiddleware($item->value->value)
                                    || $this->namesAuthenticatingGroup($item->value->value)) {
                                    $middlewareName = $item->value->value;
                                    break;
                                }
                            }
                        }
                    }
                }

                // Only $this->middleware() registers controller middleware (Controller::middleware())
                if ($normalize && ! ($currentExpr->var instanceof Node\Expr\Variable && $currentExpr->var->name === 'this')) {
                    return null;
                }
                $first = $currentExpr->args[0] ?? null;
                foreach ($normalize && $middlewareName === null && $first instanceof Node\Arg ? $this->controllerMiddlewareNames($first->value) : [] as $name) {
                    $middlewareName = $this->normalizedAuthName($name);
                    if ($middlewareName !== null) {
                        break;
                    }
                }
            } elseif ($methodName === 'only' || $methodName === 'except') {
                // Extract method names from only/except
                $methods = [];
                foreach ($currentExpr->args as $arg) {
                    // A first-class callable yields a VariadicPlaceholder, which has no value.
                    $value = $arg instanceof Node\Arg ? $arg->value : null;
                    if ($value instanceof Node\Expr\Array_) {
                        foreach ($value->items as $item) {
                            if ($item instanceof Node\Expr\ArrayItem && $item->value instanceof Node\Scalar\String_) {
                                $methods[] = $item->value->value;
                            }
                        }
                    } elseif ($value instanceof Node\Scalar\String_) {
                        $methods[] = $value->value;
                    }
                    // A list that cannot be read, or an empty only list, is recorded under
                    // 'unread': it covers no method where controller auth credits a route
                    // or the Auth::user() check (see self::controllerAuthCovers())
                    if (! $value instanceof Node\Scalar\String_
                        && ($value === null || $this->stringList($value) === null)) {
                        $constraints['unread'] = [];
                    }
                }
                if (! empty($methods)) {
                    $constraints[$methodName] = $methods;
                } elseif ($methodName === 'only') {
                    $constraints['unread'] = [];
                }
            }

            // Move to the next expression in the chain (if any)
            $currentExpr = $currentExpr->var;
        }

        // If we found auth middleware, return the info
        if ($middlewareName !== null) {
            return [$middlewareName, $constraints];
        }

        return null;
    }

    /**
     * Get middleware information from controller's middleware() method.
     *
     * Returns each auth or authorization middleware, or group running either (see
     * {@see self::namesAuthenticatingGroup()}), the method's returned array lists, with
     * the 'only' or 'except' methods it is limited to, or null if it lists none. An entry is
     * a keyed 'auth' => ['only' => [...]] pair, or, as a HasMiddleware controller lists it, a
     * middleware string or ::class constant, or a new Middleware(...) definition (see
     * {@see self::controllerMiddlewareDefinition()}). The list form is read only from a
     * class that implements HasMiddleware, the only one Route::controllerMiddleware() reads
     * it from; the keyed form, read as master read it, is left out when $keyed is false.
     * Given $normalize, a list entry names its middleware as self::controllerMiddlewareNames()
     * reads it and is read as its normalized name (see self::normalizedAuthName()); master's
     * own reading is credited beside it.
     *
     * @return list<array{string, array{only?: array<string>, except?: array<string>}, bool}>|null
     */
    private function getMiddlewareMethodInfo(Node\Stmt\Class_ $class, bool $keyed = true, bool $listed = true, bool $normalize = true): ?array
    {
        $hasMiddleware = null;
        foreach ($class->stmts as $stmt) {
            if ($stmt instanceof Node\Stmt\ClassMethod && $stmt->name->toLowerString() === 'middleware') {
                // Check if method returns an array
                foreach ($stmt->stmts ?? [] as $methodStmt) {
                    if ($methodStmt instanceof Node\Stmt\Return_ && $methodStmt->expr instanceof Node\Expr\Array_) {
                        $middlewareInfo = [];

                        foreach ($methodStmt->expr->items as $item) {
                            if (! ($item instanceof Node\Expr\ArrayItem)) {
                                continue;
                            }

                            if ($item->key === null) {
                                $hasMiddleware ??= $listed && $this->implementsHasMiddleware($class);
                                $entries = $hasMiddleware ? $this->controllerMiddlewareDefinition($item->value, $normalize) : [];
                            } else {
                                $entries = $keyed ? $this->keyedControllerMiddleware($item) : [];
                            }

                            foreach ($entries as [$name, $constraints, $isListed]) {
                                // A list entry is read as its normalized name (see
                                // self::normalizedAuthName()); master's own reading is credited apart
                                if ($normalize && $isListed) {
                                    $normalized = $this->normalizedAuthName($name);
                                    if ($normalized !== null) {
                                        $middlewareInfo[] = [$normalized, $constraints, $isListed];
                                    }
                                } elseif ($this->isAuthMiddleware($name) || $this->isAuthorizationMiddleware($name) || $this->isAuthMiddlewareClass($name)
                                    || $this->namesAuthenticatingGroup($name)) {
                                    $middlewareInfo[] = [$name, $constraints, $isListed];
                                }
                            }
                        }

                        if (! empty($middlewareInfo)) {
                            return $middlewareInfo;
                        }
                    }
                }
            }
        }

        return null;
    }

    /**
     * The middleware a keyed middleware() entry names: its key, such as 'auth', 'auth:api'
     * or 'can:update,post', limited by the 'only' or 'except' list its array value gives,
     * or applying to every method for any other value.
     *
     * @return list<array{string, array{only?: array<string>, except?: array<string>}, bool}>
     */
    private function keyedControllerMiddleware(Node\Expr\ArrayItem $item): array
    {
        $key = $this->extractArrayKeyValue($item->key);
        if ($key === null) {
            return [];
        }

        $constraints = [];
        if ($item->value instanceof Node\Expr\Array_) {
            foreach ($item->value->items as $constraintItem) {
                if (! ($constraintItem instanceof Node\Expr\ArrayItem)) {
                    continue;
                }

                $constraintKey = $this->extractArrayKeyValue($constraintItem->key);

                if ($constraintKey === 'only' || $constraintKey === 'except') {
                    $methods = [];
                    if ($constraintItem->value instanceof Node\Expr\Array_) {
                        foreach ($constraintItem->value->items as $methodItem) {
                            if ($methodItem instanceof Node\Expr\ArrayItem && $methodItem->value instanceof Node\Scalar\String_) {
                                $methods[] = $methodItem->value->value;
                            }
                        }
                    }
                    $constraints[$constraintKey] = $methods;
                }
            }
        }

        return [[$key, $constraints, false]];
    }

    /**
     * The middleware a HasMiddleware controller's middleware() list entry defines, each with
     * the methods it is limited to, as Route::staticallyProvidedControllerMiddleware() reads
     * the entry: a middleware string or ::class constant applies to every method, and a
     * new Middleware(...) applies its middleware, one or a list, to the methods its only
     * and except arguments, by name or position, leave in, or those its chained ->only() and
     * ->except() calls set in their place.
     *
     * @return list<array{string, array{only?: array<string>, except?: array<string>}, bool}>
     */
    private function controllerMiddlewareDefinition(Node\Expr $value, bool $normalize = false): array
    {
        $names = fn (Node\Expr $value): array => $normalize ? $this->controllerMiddlewareNames($value) : $this->middlewareNames($value);
        $constraints = [];
        while ($value instanceof Node\Expr\MethodCall && $value->name instanceof Node\Identifier
            && in_array($value->name->toLowerString(), ['only', 'except'], true)) {
            $argument = $value->args[0] ?? null;
            $constraints[$value->name->toLowerString()] ??= $argument instanceof Node\Arg ? $this->stringList($argument->value) : null;
            $value = $value->var;
        }

        if (! $value instanceof Node\Expr\New_) {
            return $constraints === [] ? array_map(fn (string $name): array => [$name, [], true], $names($value)) : [];
        }
        // The class as resolved, or, in a tree whose names were not resolved, as written
        $class = $value->class;
        if (! $class instanceof Node\Name
            || ($class->getAttribute('resolvedName') !== null || $class->isFullyQualified()
                ? strcasecmp($this->resolvedName($class), 'Illuminate\\Routing\\Controllers\\Middleware') !== 0
                : strcasecmp($class->toString(), 'Middleware') !== 0)) {
            return [];
        }

        $arguments = [];
        foreach ($value->args as $position => $arg) {
            if ($arg instanceof Node\Arg && ! $arg->unpack) {
                $arguments[$arg->name !== null ? $arg->name->toString() : ['middleware', 'only', 'except'][$position] ?? ''] = $arg->value;
            }
        }
        foreach (['only', 'except'] as $option) {
            if (! array_key_exists($option, $constraints) && isset($arguments[$option]) && ! $this->isNullLiteral($arguments[$option])) {
                $constraints[$option] = $this->stringList($arguments[$option]);
            }
        }

        // An except list that cannot be read may leave out any method, so the definition
        // covers none; an only list that cannot be read covers none as it is
        if (array_key_exists('except', $constraints) && $constraints['except'] === null) {
            return [];
        }
        $limits = [];
        foreach ($constraints as $option => $methods) {
            $limits[$option] = $methods ?? [];
        }

        return array_map(fn (string $name): array => [$name, $limits, true], isset($arguments['middleware']) ? $names($arguments['middleware']) : []);
    }

    /**
     * The middleware a controller's middleware argument or middleware() list entry names, as
     * self::middlewareNames() reads it, and a ::class constant given parameters, such as
     * Authenticate::class.':web', as the class with them, which is how
     * Router::gatherRouteMiddleware() reads the string it makes.
     *
     * @return list<string>
     */
    private function controllerMiddlewareNames(Node\Expr $value): array
    {
        if ($value instanceof Node\Expr\Array_) {
            $names = [];
            foreach ($value->items as $item) {
                if ($item instanceof Node\Expr\ArrayItem) {
                    $names = [...$names, ...$this->controllerMiddlewareNames($item->value)];
                }
            }

            return $names;
        }

        if ($value instanceof Node\Expr\BinaryOp\Concat && $value->left instanceof Node\Expr\ClassConstFetch
            && $value->right instanceof Node\Scalar\String_ && str_starts_with($value->right->value, ':')) {
            $parameters = $value->right->value;

            return array_map(fn (string $class): string => $class.$parameters, $this->middlewareNames($value->left));
        }

        return $this->middlewareNames($value);
    }

    /**
     * The strings a value lists, or the one string it is. Null when it cannot be read: any
     * other value, or a list with an entry that is not a literal string.
     *
     * @return list<string>|null
     */
    private function stringList(Node\Expr $value): ?array
    {
        if ($value instanceof Node\Scalar\String_) {
            return [$value->value];
        }
        if (! $value instanceof Node\Expr\Array_) {
            return null;
        }

        $strings = [];
        foreach ($value->items as $item) {
            if (! $item instanceof Node\Expr\ArrayItem || $item->unpack || ! $item->value instanceof Node\Scalar\String_) {
                return null;
            }
            $strings[] = $item->value->value;
        }

        return $strings;
    }

    /**
     * Whether a controller implements Illuminate\Routing\Controllers\HasMiddleware, itself or
     * through an App\ parent read from the file Laravel's convention places it in. A name
     * not resolved is read as written, the short name standing for the import.
     *
     * @param  array<string, true>  $seen  The parents already read, lowercase
     */
    private function implementsHasMiddleware(Node\Stmt\Class_ $class, array $seen = []): bool
    {
        return $this->hasMiddlewareMemo[spl_object_id($class)] ??= $this->readsHasMiddleware($class, $seen);
    }

    /**
     * Read what {@see self::implementsHasMiddleware()} returns.
     *
     * @param  array<string, true>  $seen
     */
    private function readsHasMiddleware(Node\Stmt\Class_ $class, array $seen): bool
    {
        foreach ($class->implements as $interface) {
            if ($interface->getAttribute('resolvedName') !== null || $interface->isFullyQualified()
                ? strcasecmp($this->resolvedName($interface), 'Illuminate\\Routing\\Controllers\\HasMiddleware') === 0
                : strcasecmp($interface->toString(), 'HasMiddleware') === 0) {
                return true;
            }
        }

        $parent = $class->extends !== null ? $this->resolvedName($class->extends) : null;
        if ($parent === null || isset($seen[strtolower($parent)])) {
            return false;
        }
        $declaration = $this->appClass($parent);

        return $declaration !== null && $this->implementsHasMiddleware($declaration[0], $seen + [strtolower($parent) => true]);
    }

    /**
     * Whether controller-level auth that Laravel applies covers a method, read only as far as
     * it can be: the constructor's auth middleware, less any whose method list cannot be
     * read, and a HasMiddleware controller's middleware() list. The keyed middleware() form
     * is left out, as Laravel never reads it. Given $removed, the middleware a route excludes,
     * the method must also be covered by a middleware the controller applies as it names it,
     * as self::controllerMiddlewareEntries() reads it, that they leave in place (see
     * self::excludedAsResolved()), a group among them only while its members still
     * authenticate; none covers any once they name the Authenticate class with parameters,
     * read as excluding the auth alias.
     *
     * @param  list<string>  $removed
     */
    private function controllerAuthCovers(string $methodName, Node\Stmt\Class_ $class, array $removed = []): bool
    {
        $id = spl_object_id($class);
        if (! isset($this->controllerAuthEntriesMemo[$id])) {
            // The constructor's method lists: a chained ->only() or ->except() in place of
            // the one its options array gives (ControllerMiddlewareOptions), both applied
            $entries = [];
            foreach ($this->getConstructorMiddlewareInfo($class) ?? [] as [$name, $constraints]) {
                if (isset($constraints['unread'])) {
                    continue;
                }
                $limits = [];
                foreach (['only', 'except'] as $option) {
                    $methods = $constraints[$option] ?? $constraints['option_'.$option] ?? null;
                    if ($methods !== null) {
                        $limits[$option] = $methods;
                    }
                }
                $entries[] = [$name, $limits, true];
            }
            // List entries, any one covering the method being enough, from both readings
            $this->controllerAuthEntriesMemo[$id] = [...$entries, ...$this->getMiddlewareMethodInfo($class, false) ?? [], ...$this->getMiddlewareMethodInfo($class, false, true, false) ?? []];
        }

        $entries = $this->controllerAuthEntriesMemo[$id];
        // The Authenticate class with parameters excluded is read as excluding the auth alias,
        // as a route's own withoutMiddleware() of it is (see self::routeOptsOutOfAuth())
        if (array_filter($removed, fn (string $excluded): bool => str_contains($excluded, ':') && $this->isAuthMiddlewareClass($excluded)) !== []) {
            return false;
        }
        if (! $this->middlewareMethodProvidesAuthentication($methodName, $entries)) {
            return false;
        }
        if ($removed === []) {
            return true;
        }

        // What the route excludes is compared with the middleware as the controller names it,
        // not as the entries above read it, such as an Authenticate subclass read as auth
        foreach ($this->controllerMiddlewareEntries($class, $this->isControllerAuthMiddleware(...)) as [$name, $limits]) {
            if ((! isset($limits['only']) || in_array($methodName, $limits['only'], true))
                && (! isset($limits['except']) || ! in_array($methodName, $limits['except'], true))
                && ! $this->excludedAsResolved($name, $removed)
                && (! isset($this->resolveMiddlewareGroups()[$name]) || $this->isRouteMiddlewareAuthenticated([$name], $removed))) {
                return true;
            }
        }

        return false;
    }

    /**
     * The middleware() entries the sensitive-method and Auth::user() checks credit a method
     * with: those given, less a HasMiddleware list when a route reaching the method removes
     * auth, which strips the controller's middleware too, unless controller auth still
     * covers the method beside what each such route excludes (see
     * self::controllerAuthSurvivesRoutes()). The keyed form is read as master read it.
     *
     * @param  list<array{string, array{only?: array<string>, except?: array<string>}, bool}>|null  $middlewareMethodInfo
     * @return list<array{string, array{only?: array<string>, except?: array<string>}, bool}>|null
     */
    private function controllerMiddlewareInfoFor(Node\Stmt\Class_ $class, ?array $middlewareMethodInfo, string $fqcnKey, string $shortKey): ?array
    {
        $parts = explode('::', $shortKey);

        return (isset($this->routeAuthRemovedMethods[$fqcnKey]) || isset($this->routeAuthRemovedMethods[$shortKey]))
            && ! $this->controllerAuthSurvivesRoutes($parts[count($parts) - 1], $class, $fqcnKey, $shortKey)
            ? $this->getMiddlewareMethodInfo($class, true, false)
            : $middlewareMethodInfo;
    }

    /**
     * Whether controller-level auth covers a method (see self::controllerAuthCovers()) on
     * every route reaching it that removes auth in any form, less what each excludes; never
     * beside one that also excludes middleware the analysis cannot read.
     */
    private function controllerAuthSurvivesRoutes(string $methodName, Node\Stmt\Class_ $class, string $fqcnKey, string $shortKey): bool
    {
        $removals = [...$this->routeAuthRemovedMethods[$fqcnKey] ?? [], ...$fqcnKey !== $shortKey ? $this->routeAuthRemovedMethods[$shortKey] ?? [] : []];
        foreach ($removals === [] ? [[]] : $removals as $removed) {
            // Excluded middleware that cannot be read may be the controller's own auth
            if ($removed === null || ! $this->controllerAuthCovers($methodName, $class, $removed)) {
                return false;
            }
        }

        return true;
    }

    /**
     * Extract array key value from a PHP-Parser node.
     *
     * @param  Node\Expr|Node\Identifier|Node\Scalar\String_|Node\Scalar\LNumber|Node\Scalar\DNumber|null  $keyNode
     */
    private function extractArrayKeyValue($keyNode): ?string
    {
        if ($keyNode === null) {
            return null;
        }

        if ($keyNode instanceof Node\Identifier) {
            return $keyNode->toString();
        }

        if ($keyNode instanceof Node\Scalar\String_) {
            return $keyNode->value;
        }

        // For other types (numbers, expressions), return null
        return null;
    }

    /**
     * Check if controller method is authenticated: by any one of the constructor's
     * $this->middleware() calls, each read as master read its one call, or by the
     * middleware() method, as either reading of it credits it.
     *
     * @param  list<array{string, array<string, array<string>>}>|null  $constructorMiddlewareInfo
     * @param  list<array{string, array{only?: array<string>, except?: array<string>}, bool}>|null  $middlewareMethodInfo
     * @param  list<array{string, array{only?: array<string>, except?: array<string>}, bool}>|null  $masterMiddlewareMethodInfo  The middleware() entries master read
     */
    private function isControllerMethodAuthenticated(string $methodName, ?array $constructorMiddlewareInfo, ?array $middlewareMethodInfo, ?array $masterMiddlewareMethodInfo = null): bool
    {
        // Check constructor middleware with constraints
        foreach ($constructorMiddlewareInfo ?? [] as [$name, $constraints]) {
            if ($this->middlewareMethodProvidesAuthentication($methodName, [[$name, $constraints, false]])) {
                return true;
            }
        }

        // Check middleware() method
        return $this->middlewareMethodProvidesAuthentication($methodName, $middlewareMethodInfo)
            || $this->middlewareMethodProvidesAuthentication($methodName, $masterMiddlewareMethodInfo);
    }

    /**
     * Check if middleware method provides authentication or authorization. A HasMiddleware
     * list entry, or one controllerAuthCovers() reads, covers the method when it is in its
     * only list, if any, and not in its except list, as Route::methodExcludedByOptions()
     * reads both, and any such entry covering it is enough; a constructor or keyed entry is
     * read as master read it, the first auth entry deciding.
     *
     * @param  list<array{string, array{only?: array<string>, except?: array<string>, unread?: array<string>}, bool}>|null  $middlewareInfo
     */
    private function middlewareMethodProvidesAuthentication(string $methodName, ?array $middlewareInfo): bool
    {
        if ($middlewareInfo === null) {
            return false;
        }

        foreach ($middlewareInfo as [$middlewareName, $constraints, $listed]) {
            // Check for both auth and authorization middleware (can:, role:, permission:), and
            // a group running either
            if (! $this->isAuthMiddleware($middlewareName) && ! $this->isAuthorizationMiddleware($middlewareName) && ! $this->isAuthMiddlewareClass($middlewareName)
                && ! $this->namesAuthenticatingGroup($middlewareName)) {
                continue;
            }

            // A listed entry applies when both its lists let the method in, and any one
            // applying covers it
            if ($listed) {
                if ((! isset($constraints['only']) || in_array($methodName, $constraints['only'], true))
                    && (! isset($constraints['except']) || ! in_array($methodName, $constraints['except'], true))) {
                    return true;
                }

                continue;
            }

            // A constructor or keyed entry: the first one decides, its only list over its
            // except list
            if (isset($constraints['only'])) {
                return in_array($methodName, $constraints['only'], true);
            }

            return ! isset($constraints['except']) || ! in_array($methodName, $constraints['except'], true);
        }

        return false;
    }

    /**
     * Check for unsafe Auth::user() usage without null checks.
     *
     * @param  array<mixed>  $issues
     */
    private function checkUnsafeAuthUsage(string $file, array &$issues): void
    {
        $lines = FileParser::getLines($file);

        $ast = $this->parser->parseFile($file);

        $namespaceNodes = $this->parser->findNodes($ast, Node\Stmt\Namespace_::class);
        $namespace = '';
        if (! empty($namespaceNodes) && $namespaceNodes[0] instanceof Node\Stmt\Namespace_
                && $namespaceNodes[0]->name !== null) {
            $namespace = $namespaceNodes[0]->name->toString();
        }

        // Each line with its comments blanked, so an access a comment only mentions neither
        // raises a finding nor guards one. Blanking keeps every newline, so the lines stay in
        // step with $lines. A Blade view is not PHP: it is read as written, its Blade comments
        // blanked, and so is a file without a PHP open tag, which holds no PHP comment
        $contents = FileParser::readFile($file) ?? '';
        $code = explode("\n", match (true) {
            str_ends_with(strtolower($file), '.blade.php') => (string) preg_replace_callback('/\{\{--.*?--\}\}/s', fn (array $comment): string => str_repeat("\n", substr_count($comment[0], "\n")), $contents),
            str_contains($contents, '<?php') || str_contains($contents, '<?=') => FileParser::stripAllComments($contents),
            default => $contents,
        });
        $stringLines = $this->parser->collectStringLines($ast);

        foreach (array_keys($lines) as $lineNumber) {
            // $lines is 0-indexed (FileParser::getLines); $stringLines keys are 1-indexed (AST lines)
            if (isset($stringLines[$lineNumber + 1])) {
                continue;
            }
            $line = $code[$lineNumber] ?? '';

            // Check for Auth::user()-> (but NOT Auth::user()?-> which is safe)
            if (preg_match('/Auth::user\(\)\s*->/i', $line) && ! preg_match('/Auth::user\(\)\s*\?->/i', $line)) {
                $this->checkAuthUsageWithNullSafety(
                    file: $file,
                    lines: $code,
                    lineNumber: $lineNumber,
                    method: 'Auth::user()',
                    checkMethod: 'Auth::check()',
                    issues: $issues,
                    ast: $ast,
                    namespace: $namespace
                );
            }

            // Check for auth()->user()-> (but NOT auth()->user()?-> which is safe)
            if (preg_match('/auth\(\)->user\(\)\s*->/i', $line) && ! preg_match('/auth\(\)->user\(\)\s*\?->/i', $line)) {
                $this->checkAuthUsageWithNullSafety(
                    file: $file,
                    lines: $code,
                    lineNumber: $lineNumber,
                    method: 'auth()->user()',
                    checkMethod: 'auth()->check()',
                    issues: $issues,
                    ast: $ast,
                    namespace: $namespace
                );
            }

            // Check for $request->user()-> (but NOT $request->user()?-> which is safe)
            if (preg_match('/\$request->user\(\)\s*->/i', $line) && ! preg_match('/\$request->user\(\)\s*\?->/i', $line)) {
                $this->checkAuthUsageWithNullSafety(
                    file: $file,
                    lines: $code,
                    lineNumber: $lineNumber,
                    method: '$request->user()',
                    checkMethod: '$request->user()',
                    issues: $issues,
                    ast: $ast,
                    namespace: $namespace
                );
            }
        }
    }

    /**
     * Check if auth method is used with proper null safety.
     *
     * @param  array<int, string>  $lines
     * @param  array<Node>  $ast
     * @param  array<mixed>  $issues
     */
    private function checkAuthUsageWithNullSafety(
        string $file,
        array $lines,
        int $lineNumber,
        string $method,
        string $checkMethod,
        array &$issues,
        array $ast = [],
        string $namespace = '',
    ): void {
        // Look for null checks in surrounding lines
        $searchRange = max(0, $lineNumber - 3);
        $hasNullCheck = false;

        for ($i = $searchRange; $i <= $lineNumber; $i++) {
            if (isset($lines[$i]) && $this->hasAuthNullCheck($lines[$i])) {
                $hasNullCheck = true;
                break;
            }
        }

        if (! $hasNullCheck) {
            // Suppress when the enclosing method is guaranteed non-null by auth middleware
            if (! empty($ast) && $this->isLineInAuthProtectedMethod($ast, $namespace, $lineNumber)) {
                return;
            }

            $issues[] = $this->createIssueWithSnippet(
                message: "Unsafe {$method} usage without null check",
                filePath: $file,
                lineNumber: $lineNumber + 1,
                severity: Severity::Medium,
                recommendation: 'Verify that the user is authenticated before accessing their properties. Guard the access with an authentication check condition, or switch to the nullsafe property access operator to safely handle unauthenticated users.',
                metadata: [
                    'method' => $method,
                    'check_method' => $checkMethod,
                    'file' => basename($file),
                ]
            );
        }
    }

    /**
     * Return true when the method enclosing $lineNumber is guaranteed to receive
     * only authenticated requests, making Auth::user() / $request->user() non-null.
     *
     * @param  array<Node>  $ast
     */
    private function isLineInAuthProtectedMethod(array $ast, string $namespace, int $lineNumber): bool
    {
        $enclosing = $this->findEnclosingClassMethod($ast, $lineNumber);
        if ($enclosing === null) {
            return false;
        }

        $className = $enclosing['className'];
        $methodName = $enclosing['methodName'];
        $classNode = $enclosing['classNode'];

        $shortKey = "{$className}::{$methodName}";
        $fqcnKey = $namespace !== '' ? "{$namespace}\\{$className}::{$methodName}" : $shortKey;

        // Every route to this class's method carries auth middleware, whether or not its URI
        // is listed as public, so the user is never null here. Read only when routes name the
        // class itself: a short name alone may be another class, which master's route-level
        // test below already reads as it reads it. Routes under the short name must carry
        // auth too, as they may reach this method.
        $carried = isset($this->routeAuthStats[$fqcnKey]);
        foreach (array_unique([$fqcnKey, $shortKey]) as $key) {
            if (isset($this->routeAuthStats[$key])) {
                $carried = $carried && ($this->routeAuthCarried[$key] ?? 0) === $this->routeAuthStats[$key]['total'];
            }
        }
        if ($carried) {
            return true;
        }

        // Controller-level auth covering the method runs on every route that reaches it,
        // open or not, less what a route removing auth excludes
        if ($this->controllerAuthSurvivesRoutes($methodName, $classNode, $fqcnKey, $shortKey)) {
            return true;
        }

        // Reached without auth on purpose (guest route, auth removed, unauthenticated GET) → do not suppress
        if (isset($this->routeOpenControllerMethods[$fqcnKey])
                || isset($this->routeOpenControllerMethods[$shortKey])) {
            return false;
        }

        // Route-level: every known route to this method is authenticated. A method public
        // only through public_routes skips this, as such a route never counts as authenticated
        // here, and falls through to the controller's own auth
        $isPublic = isset($this->publicControllerMethods[$fqcnKey]) || isset($this->publicControllerMethods[$shortKey]);
        $stats = $this->routeAuthStats[$fqcnKey] ?? $this->routeAuthStats[$shortKey] ?? null;
        if (! $isPublic && $stats !== null && $stats['total'] > 0
                && $stats['authenticated'] === $stats['total']) {
            return true;
        }

        // Controller-level: constructor $this->middleware('auth') or middleware() method
        $constructorInfo = $this->getConstructorMiddlewareInfo($classNode);
        $middlewareMethodInfo = $this->controllerMiddlewareInfoFor($classNode, $this->getMiddlewareMethodInfo($classNode), $fqcnKey, $shortKey);

        $masterMethodInfo = $this->controllerMiddlewareInfoFor($classNode, $this->getMiddlewareMethodInfo($classNode, true, true, false), $fqcnKey, $shortKey);

        return $this->isControllerMethodAuthenticated($methodName, $constructorInfo, $middlewareMethodInfo, $masterMethodInfo);
    }

    /**
     * Find the class and method that encloses the given (0-indexed) line number.
     *
     * @param  array<Node>  $ast
     * @return array{className: string, methodName: string, classNode: Node\Stmt\Class_}|null
     */
    private function findEnclosingClassMethod(array $ast, int $lineNumber): ?array
    {
        // FileParser lines are 0-indexed; AST line numbers are 1-indexed
        $oneBased = $lineNumber + 1;

        foreach ($this->parser->findClasses($ast) as $class) {
            $className = $class->name ? $class->name->toString() : 'Unknown';

            foreach ($class->stmts as $stmt) {
                if (! ($stmt instanceof Node\Stmt\ClassMethod)) {
                    continue;
                }

                if ($oneBased >= $stmt->getStartLine() && $oneBased <= $stmt->getEndLine()) {
                    return [
                        'className' => $className,
                        'methodName' => $stmt->name->toString(),
                        'classNode' => $class,
                    ];
                }
            }
        }

        return null;
    }

    /**
     * Check if a middleware name represents authentication middleware.
     * Supports: auth, auth:api, auth:sanctum, auth:web, and the built-in
     * HTTP Basic auth alias auth.basic (optionally auth.basic:guard,field).
     */
    private function isAuthMiddleware(string $middleware): bool
    {
        $middleware = trim($middleware);

        // Match 'auth' optionally followed by a colon and guard name
        // Examples: 'auth', 'auth:api', 'auth:sanctum', 'auth:web'
        // The built-in 'auth.basic' alias challenges and rejects unauthenticated
        // requests, so it counts as authentication too.
        return (bool) preg_match('/^auth(?::[a-zA-Z0-9_-]+)?$/i', $middleware)
            || (bool) preg_match('/^auth\.basic(?::.+)?$/i', $middleware);
    }

    /**
     * The name controller middleware is read as, so it is credited exactly where master
     * credits the 'auth' it stands for, or null when master would credit no such entry. The
     * auth alias, bare or with parameters, and an authorization alias are read as master
     * reads them. Another form naming auth (see self::isControllerAuthMiddleware()), such as
     * Authenticate::class.':web' or an alias of an App Authenticate subclass, is read as the
     * alias it stands for with the same parameters: 'auth.basic' for a form resolving to
     * AuthenticateWithBasicAuth or a class extending it, 'auth' for any other. It counts only
     * where master's isAuthMiddleware() accepts that string: 'auth:web' and
     * 'auth.basic:web,email' do, 'auth:web,api' does not.
     */
    private function normalizedAuthName(string $middleware): ?string
    {
        $alias = strtolower(trim(explode(':', $middleware, 2)[0]));
        if ($alias === 'auth' || $alias === 'auth.basic') {
            return $this->isAuthMiddleware($middleware) ? $middleware : null;
        }
        if ($this->isAuthorizationMiddleware($middleware)) {
            return $middleware;
        }
        if (! $this->isControllerAuthMiddleware($middleware)) {
            return null;
        }
        // A form resolving to AuthenticateWithBasicAuth stands for auth.basic, any other for auth
        $parts = explode(':', $middleware, 2);
        $name = $parts[0];
        $parameters = $parts[1] ?? null;
        $class = str_contains($name, '\\') ? ltrim($name, '\\') : ($this->resolveMiddlewareAliases()[$name] ?? '');
        $alias = ! isset($this->resolveMiddlewareGroups()[$middleware]) && $class !== ''
            && $this->isClassOrSubclassOf($class, 'Illuminate\\Auth\\Middleware\\AuthenticateWithBasicAuth') ? 'auth.basic' : 'auth';
        $rewritten = $parameters !== null ? $alias.':'.$parameters : $alias;

        return $this->isAuthMiddleware($rewritten) ? $rewritten : null;
    }

    /**
     * Whether controller middleware authenticates or authorizes: an auth or authorization
     * alias or the Authenticate class, a middleware group running either (see
     * self::namesAuthenticatingGroup()), or auth by a strict signal (see
     * self::isStrictAuthMiddleware()), such as the App\Http\Middleware\Authenticate the
     * Laravel 9 and 10 skeletons alias auth to, named or through the app's alias map, that
     * takes no handle() from a trait (see self::authenticatesWithoutTraitHandle()).
     */
    private function isControllerAuthMiddleware(string $middleware): bool
    {
        if ($this->isAuthMiddleware($middleware) || $this->isAuthMiddlewareClass($middleware) || $this->isAuthorizationMiddleware($middleware)) {
            return true;
        }
        // MiddlewareNameResolver expands a group before it reads the alias map, as
        // self::isRouteMiddlewareAuthenticated() reads a route's
        if (isset($this->resolveMiddlewareGroups()[$middleware])) {
            return $this->namesAuthenticatingGroup($middleware) && $this->groupAuthenticatesWithoutTraitHandle($middleware, []);
        }

        return $this->isStrictAuthMiddleware($middleware) && $this->authenticatesWithoutTraitHandle($middleware);
    }

    /**
     * Whether the Authenticate subclass a controller middleware names, or one its alias
     * resolves to, takes none of handle(), authenticate() or unauthenticated() from a trait,
     * itself or through the App\ classes it extends: one that does may let guests through,
     * and one whose trait cannot be read may too (see self::traitMethod()).
     */
    private function authenticatesWithoutTraitHandle(string $middleware): bool
    {
        $class = str_contains($middleware, '\\') ? $middleware : $this->resolveMiddlewareAliases()[explode(':', $middleware, 2)[0]] ?? '';
        $class = ltrim(explode(':', $class, 2)[0], '\\');
        $seen = [];
        while ($class !== '' && ! $this->isAuthMiddlewareClass($class) && ! isset($seen[strtolower($class)])) {
            $seen[strtolower($class)] = true;
            $declaration = $this->appClass($class);
            if ($declaration === null) {
                return false;
            }
            foreach (['handle', 'authenticate', 'unauthenticated'] as $method) {
                if ($this->traitMethod($declaration[0], $declaration[1], $method, []) !== false) {
                    return false;
                }
            }
            $class = $declaration[0]->extends !== null ? $this->resolvedName($declaration[0]->extends) : '';
        }

        return $class !== '' && $this->isAuthMiddlewareClass($class);
    }

    /**
     * Whether a middleware group runs a member that authenticates or authorizes as controller
     * middleware does (see self::isControllerAuthMiddleware()): an auth or authorization
     * alias, the Authenticate class, or an Authenticate subclass that takes no handle() from
     * a trait (see self::authenticatesWithoutTraitHandle()), directly or in a group it holds.
     *
     * @param  array<string, true>  $seen  The groups already read
     */
    private function groupAuthenticatesWithoutTraitHandle(string $group, array $seen): bool
    {
        $groups = $this->resolveMiddlewareGroups();
        foreach ($groups[$group] ?? [] as $member) {
            if (isset($groups[$member])) {
                if (! isset($seen[$member]) && $this->groupAuthenticatesWithoutTraitHandle($member, $seen + [$group => true])) {
                    return true;
                }

                continue;
            }
            if ($this->isAuthMiddleware($member) || $this->isAuthMiddlewareClass($member) || $this->isAuthorizationMiddleware($member)
                || ($this->isStrictAuthMiddleware($member) && $this->authenticatesWithoutTraitHandle($member))) {
                return true;
            }
        }

        return false;
    }

    /**
     * The method a trait a class or trait uses gives it, directly or through the traits it
     * uses, with the tree of the trait's file: an App\ trait read from $near or the file
     * Laravel's convention places it in. False when none gives it; null when one cannot be
     * read, or an insteadof or alias
     * adaptation names it (use T { other as name; }), which is not read.
     *
     * @param  array<Node>  $near
     * @param  array<string, true>  $seen  The traits already read, lowercase
     * @return array{Node\Stmt\ClassMethod, array<Node>}|false|null
     */
    private function traitMethod(Node\Stmt\ClassLike $owner, array $near, string $method, array $seen): array|false|null
    {
        // An insteadof or alias naming the method, on any of the owner's use statements, may
        // pick or rename it; which one PHP gives is not read
        foreach ($owner->getTraitUses() as $use) {
            foreach ($use->adaptations as $adaptation) {
                if ($adaptation->method->toLowerString() === strtolower($method)
                    || ($adaptation instanceof Node\Stmt\TraitUseAdaptation\Alias && $adaptation->newName !== null
                        && $adaptation->newName->toLowerString() === strtolower($method))) {
                    return null;
                }
            }
        }
        foreach ($owner->getTraitUses() as $use) {
            foreach ($use->traits as $name) {
                $trait = strtolower($this->resolvedName($name));
                if (isset($seen[$trait])) {
                    continue;
                }
                $declaration = $this->readAppDeclaration($this->resolvedName($name), $near, Node\Stmt\Trait_::class);
                if ($declaration === null) {
                    return null;
                }
                $declared = $declaration[0]->getMethod($method);
                $found = $declared !== null
                    ? [$declared, $declaration[1]]
                    : $this->traitMethod($declaration[0], $declaration[1], $method, $seen + [$trait => true]);
                if ($found !== false) {
                    return $found;
                }
            }
        }

        return false;
    }

    /**
     * Whether a middleware names Laravel's authentication middleware class, Authenticate or
     * AuthenticateWithBasicAuth, which the auth and auth.basic aliases resolve to: with or
     * without a leading backslash and parameters, compared case-insensitively as PHP
     * compares class names.
     */
    private function isAuthMiddlewareClass(string $middleware): bool
    {
        $class = strtolower(ltrim(explode(':', trim($middleware), 2)[0], '\\'));

        return $class === 'illuminate\\auth\\middleware\\authenticate'
            || $class === 'illuminate\\auth\\middleware\\authenticatewithbasicauth';
    }

    /**
     * Whether a middleware authenticates by a strict signal: an auth alias, the Authenticate
     * or AuthenticateWithBasicAuth class, or a class, named or through the app's alias map,
     * that extends one.
     */
    private function isStrictAuthMiddleware(string $middleware): bool
    {
        if ($this->isAuthMiddleware($middleware) || $this->isAuthMiddlewareClass($middleware)) {
            return true;
        }

        return $this->extendsAuthenticateClass(str_contains($middleware, '\\')
            ? $middleware
            : ($this->resolveMiddlewareAliases()[explode(':', $middleware, 2)[0]] ?? ''));
    }

    /**
     * Whether a route's exclusions take out authentication in any form (see
     * self::isStrictAuthMiddleware()), an excluded group's members included.
     *
     * @param  list<string>  $removed
     * @param  array<string, true>  $expanded  The groups already read as their members
     */
    private function excludesAuth(array $removed, array $expanded = []): bool
    {
        foreach ($removed as $mw) {
            if ($this->isStrictAuthMiddleware($mw)) {
                return true;
            }

            // An excluded group takes out its members (MiddlewareNameResolver resolves it),
            // and one that cannot be read may take out auth
            $groups = $this->resolveMiddlewareGroups();
            if (isset($groups[$mw]) && ! isset($expanded[$mw])
                && (isset($this->unreadMiddlewareGroups[$mw]) || (isset($this->unreadMiddlewareGroups['*']) && ! isset($this->definedMiddlewareGroups[$mw]))
                    || $this->excludesAuth($groups[$mw], $expanded + [$mw => true]))) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether a route's exclusions take out an auth alias without parameters by the class it
     * resolves to, as Router::resolveMiddleware() resolves both sides before comparing them:
     * an excluded class, or the class an excluded alias resolves to, that is the alias's class
     * or a parent of it. The alias resolves through the app's alias map, or to the class
     * Laravel registers it for. With parameters, such as auth:sanctum, it resolves to a name
     * no class has, which only that same name excludes.
     *
     * @param  list<string>  $removed
     */
    private function excludedAsClass(string $alias, array $removed): bool
    {
        if ($removed === [] || str_contains($alias, ':')) {
            return false;
        }

        $resolve = fn (string $name): ?string => str_contains($name, '\\')
            ? ltrim($name, '\\')
            : $this->resolveMiddlewareAliases()[$name] ?? [
                'auth' => 'Illuminate\\Auth\\Middleware\\Authenticate',
                'auth.basic' => 'Illuminate\\Auth\\Middleware\\AuthenticateWithBasicAuth',
            ][$name] ?? null;

        $class = $resolve($alias);
        if ($class === null) {
            return false;
        }
        foreach ($removed as $excluded) {
            $excludedClass = str_contains($excluded, ':') ? null : $resolve($excluded);
            if ($excludedClass !== null && $this->isClassOrSubclassOf($class, $excludedClass)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether an excluded name provably names no middleware group: auth or auth.basic, the
     * exclusions an auth middleware is read beside, with or without parameters, and only
     * where no group of that exact name is read (see self::resolveMiddlewareGroups()), may be
     * left unread, or is defined by a route file or bootstrap/app.php on any path (see
     * self::routerDefinedGroups()). Any other name, an alias, a name with parameters or a
     * class name included, may be a group defined where the analysis does not read it, which
     * MiddlewareNameResolver reads under the full name before anything else.
     */
    private function provablyNamesNoGroup(string $name): bool
    {
        return in_array(explode(':', $name, 2)[0], ['auth', 'auth.basic'], true) && ! $this->mayNameGroup($name);
    }

    /**
     * Whether a middleware group is read from a single definition nothing else may change:
     * its kernel entry or one configurator call in bootstrap/app.php, a statement of the
     * withMiddleware() callback's own, and no other call of the configurator or the kernel
     * that sets or changes it, web() and api() included, or that names a group any other
     * way; nor one a route file,
     * bootstrap/app.php or a file in app/ makes on the router (see
     * self::routerDefinedGroups() and self::literalDefinitions()), and none left unread or
     * changed where the analysis does not read it (see self::groupsMayChangeUnread()).
     */
    private function settledGroup(string $group): bool
    {
        if (isset($this->settledGroups[$group])) {
            return $this->settledGroups[$group];
        }
        $this->resolveMiddlewareGroups();
        $defined = $this->routerDefinedGroups();
        if ($this->groupsMayChangeUnread() || isset($this->unreadMiddlewareGroups[$group]) || isset($this->unreadMiddlewareGroups['*'])
            || isset($defined['names'][$group]) || $defined['unread'] || isset($this->literalDefinitions()['groups'][$group])) {
            return $this->settledGroups[$group] = false;
        }

        $kernel = $this->buildPath('app/Http/Kernel.php');
        $definitions = isset($this->extractKernelGroupMap($kernel)[$group]) ? 1 : 0;
        foreach ($this->parser->findNodes(is_file($kernel) ? $this->parser->parseFile($kernel) : [], Node\Expr\CallLike::class) as $call) {
            if (($call instanceof Node\Expr\MethodCall || $call instanceof Node\Expr\NullsafeMethodCall || $call instanceof Node\Expr\StaticCall)
                && $call->name instanceof Node\Identifier && str_contains($call->name->toLowerString(), 'middlewaretogroup')) {
                return $this->settledGroups[$group] = false;
            }
        }

        // The calls each withMiddleware() callback makes in a statement of its own
        $bootstrap = $this->buildPath('bootstrap/app.php');
        $ast = is_file($bootstrap) ? $this->parser->parseFile($bootstrap) : [];
        $top = [];
        foreach ($this->parser->findMethodCalls($ast, 'withMiddleware') as $with) {
            $callback = $with instanceof Node\Expr\MethodCall ? $this->callArgument($with, 0, 'callback') : null;
            $exprs = $callback instanceof Node\Expr\ArrowFunction ? [$callback->expr] : [];
            foreach ($callback instanceof Node\Expr\Closure ? $callback->stmts : [] as $statement) {
                if ($statement instanceof Node\Stmt\Expression) {
                    $exprs[] = $statement->expr;
                }
            }
            foreach ($exprs as $expr) {
                for (; $expr instanceof Node\Expr\MethodCall; $expr = $expr->var) {
                    $top[spl_object_id($expr)] = true;
                }
            }
        }
        foreach ($this->middlewareConfiguratorCalls($ast) as $call) {
            $method = $call->name instanceof Node\Identifier ? $call->name->toLowerString() : '';
            if (in_array($method, ['group', 'appendtogroup', 'prependtogroup', 'removefromgroup', 'replaceingroup'], true)) {
                $name = $call->isFirstClassCallable() ? null : $this->callArgument($call, 0, 'group');
                if (! $name instanceof Node\Scalar\String_) {
                    return $this->settledGroups[$group] = false;
                }
                if ($name->value !== $group) {
                    continue;
                }
            } elseif ($method === $group && in_array($method, ['web', 'api'], true)) {
                // web() and api() change a group the configurator defines already
                return $this->settledGroups[$group] = false;
            } else {
                continue;
            }
            $definitions++;
            if (! isset($top[spl_object_id($call)])) {
                return $this->settledGroups[$group] = false;
            }
        }

        return $this->settledGroups[$group] = $definitions === 1;
    }

    /**
     * Whether any middleware group may change where the analysis does not read it, read by
     * the shape of the code alone:
     *
     * - a file under bootstrap/, config/, routes/ or app/ that mentions removing a group's
     *   members, flushing the groups or setting them on the router or the kernel; that calls
     *   call_user_func() and mentions middleware; or that makes a call by a dynamic method
     *   name and mentions a group, the router or the kernel
     * - a file under bootstrap/, other than bootstrap/app.php, or config/ that mentions
     *   defining or adding to a group, which nothing else reads
     * - a configurator group call in bootstrap/app.php made on anything other than the
     *   withMiddleware() callback's own parameter or the Route facade, or the parameter used
     *   any way other than as the receiver of a call by a literal method name, such as passed
     *   on, put in an array, assigned or captured
     * - a withMiddleware() callback other than a closure, or one including a file, or
     *   calling compact(), func_get_arg(), func_get_args(), get_defined_vars() or extract(),
     *   which may hand the parameter on
     * - bootstrap/app.php binding the HTTP kernel contract to a class other than
     *   App\Http\Kernel, or any app class other than App\Http\Kernel extending a kernel
     * - the kernel assigning its groups or aliases outside their defaults, declaring
     *   syncMiddlewareToRouter(), bootstrap() or a constructor that touches a group,
     *   extending anything other than the framework's kernel, or using a trait
     */
    private function groupsMayChangeUnread(): bool
    {
        if ($this->groupsMayChangeUnread !== null) {
            return $this->groupsMayChangeUnread;
        }

        $routeParser = new BootstrapRouteParser($this->getBasePath(), $this->parser);
        $bootstrap = $this->buildPath('bootstrap/app.php');
        $unscanned = [...$routeParser->phpFilesUnder('bootstrap'), ...$routeParser->phpFilesUnder('config')];
        foreach ([...$unscanned, ...$routeParser->phpFilesUnder('routes'), ...$routeParser->phpFilesUnder('app')] as $file) {
            $content = strtolower(FileParser::readFile($file) ?? '');
            $mentions = static function (array $needles) use ($content): bool {
                foreach ($needles as $needle) {
                    if (str_contains($content, $needle)) {
                        return true;
                    }
                }

                return false;
            };
            if ($mentions(['removemiddlewarefromgroup', 'flushmiddlewaregroups', 'setmiddlewaregroups'])
                || (str_contains($content, 'call_user_func') && str_contains($content, 'middleware'))
                || ($mentions(['->$', '->{']) && $mentions(['middlewaregroup', 'togroup', 'fromgroup', 'router', 'kernel']))
                || ($file !== $bootstrap && in_array($file, $unscanned, true) && $mentions(['middlewaregroup', 'middlewaretogroup', 'togroup(']))) {
                return $this->groupsMayChangeUnread = true;
            }
        }

        $ast = is_file($bootstrap) ? $this->resolveNamesForMatching($this->parser->parseFile($bootstrap)) : [];
        // The configurator parameter only ever receives a call by a literal method name
        foreach ($this->parser->findMethodCalls($ast, 'withMiddleware') as $with) {
            $callback = $with instanceof Node\Expr\MethodCall ? $this->callArgument($with, 0, 'callback') : null;
            // A callback other than a closure runs code the analysis does not read
            if (! ($callback === null || $callback instanceof Node\Expr\Closure || $callback instanceof Node\Expr\ArrowFunction)) {
                return $this->groupsMayChangeUnread = true;
            }
            $body = $callback instanceof Node\Expr\ArrowFunction ? [$callback->expr] : ($callback instanceof Node\Expr\Closure ? $callback->stmts : []);
            // A file it includes, or a call that hands on its arguments or variables, may reach
            // the parameter
            if ($this->parser->findNodes($body, Node\Expr\Include_::class) !== []) {
                return $this->groupsMayChangeUnread = true;
            }
            foreach ($this->parser->findNodes($body, Node\Expr\FuncCall::class) as $call) {
                if ($call instanceof Node\Expr\FuncCall && $call->name instanceof Node\Name
                    && in_array(strtolower($call->name->getLast()), ['compact', 'func_get_arg', 'func_get_args', 'get_defined_vars', 'extract'], true)) {
                    return $this->groupsMayChangeUnread = true;
                }
            }
            $param = $callback !== null ? ($callback->params[0]->var ?? null) : null;
            if (! $param instanceof Node\Expr\Variable || ! is_string($param->name)) {
                continue;
            }
            $receivers = [];
            foreach ($this->parser->findNodes($body, Node\Expr\CallLike::class) as $call) {
                if (($call instanceof Node\Expr\MethodCall || $call instanceof Node\Expr\NullsafeMethodCall) && $call->name instanceof Node\Identifier
                    && $call->var instanceof Node\Expr\Variable && $call->var->name === $param->name) {
                    $receivers[spl_object_id($call->var)] = true;
                }
            }
            foreach ($this->parser->findNodes($body, Node\Expr\Variable::class) as $variable) {
                if ($variable instanceof Node\Expr\Variable && $variable->name === $param->name && ! isset($receivers[spl_object_id($variable)])) {
                    return $this->groupsMayChangeUnread = true;
                }
            }
        }

        // The HTTP kernel is App\Http\Kernel: bootstrap/app.php binds the contract to no
        // other class, and no other app class extends a kernel
        foreach ($this->parser->findNodes($ast, Node\Expr\MethodCall::class) as $call) {
            if (! $call instanceof Node\Expr\MethodCall || ! $call->name instanceof Node\Identifier
                || ! in_array($call->name->toLowerString(), ['singleton', 'bind', 'instance', 'scoped', 'singletonif', 'bindif'], true)
                || $call->isFirstClassCallable()) {
                continue;
            }
            $named = fn (?Node\Expr $value): string => $value instanceof Node\Expr\ClassConstFetch && $value->class instanceof Node\Name
                ? $this->resolvedName($value->class) : ($value instanceof Node\Scalar\String_ ? ltrim($value->value, '\\') : '');
            $abstract = strtolower($named($call->getArgs()[0]->value ?? null));
            if ((str_contains($abstract, 'http\\kernel') || str_contains($abstract, 'httpkernel'))
                && strcasecmp($named($call->getArgs()[1]->value ?? null), 'App\\Http\\Kernel') !== 0) {
                return $this->groupsMayChangeUnread = true;
            }
        }
        foreach ($routeParser->phpFilesUnder('app') as $file) {
            $content = strtolower(FileParser::readFile($file) ?? '');
            if (! str_contains($content, 'kernel') || ! str_contains($content, 'extends')) {
                continue;
            }
            foreach ($this->parser->findClasses($this->resolveNamesForMatching($this->parser->parseFile($file))) as $class) {
                $name = isset($class->namespacedName) ? $class->namespacedName->toString() : '';
                if ($class->extends !== null && strcasecmp($name, 'App\\Http\\Kernel') !== 0
                    && in_array(strtolower($this->resolvedName($class->extends)), ['illuminate\\foundation\\http\\kernel', 'app\\http\\kernel'], true)) {
                    return $this->groupsMayChangeUnread = true;
                }
            }
        }

        // The kernel's groups and aliases are read from their defaults alone
        $kernel = $this->buildPath('app/Http/Kernel.php');
        $kernelAst = is_file($kernel) ? $this->resolveNamesForMatching($this->parser->parseFile($kernel)) : [];
        foreach ($this->parser->findNodes($kernelAst, Node\Expr::class) as $node) {
            if (! ($node instanceof Node\Expr\Assign || $node instanceof Node\Expr\AssignRef || $node instanceof Node\Expr\AssignOp)) {
                continue;
            }
            $target = $node->var;
            while ($target instanceof Node\Expr\ArrayDimFetch) {
                $target = $target->var;
            }
            if ($target instanceof Node\Expr\PropertyFetch && $target->name instanceof Node\Identifier
                && in_array($target->name->toString(), ['middlewareGroups', 'middlewareAliases', 'routeMiddleware'], true)) {
                return $this->groupsMayChangeUnread = true;
            }
        }
        foreach ($this->parser->findClasses($kernelAst) as $class) {
            // A parent other than the framework's kernel, or a trait, may change them unread
            if ($class->extends === null || strcasecmp($this->resolvedName($class->extends), 'Illuminate\\Foundation\\Http\\Kernel') !== 0
                || $class->getTraitUses() !== []) {
                return $this->groupsMayChangeUnread = true;
            }
            foreach (['syncMiddlewareToRouter', 'bootstrap', '__construct'] as $method) {
                foreach ($this->parser->findNodes($class->getMethod($method)->stmts ?? [], Node\Identifier::class) as $identifier) {
                    if ($identifier instanceof Node\Identifier && str_contains($identifier->toLowerString(), 'group')) {
                        return $this->groupsMayChangeUnread = true;
                    }
                }
            }
        }
        $configurator = [];
        foreach ($this->middlewareConfiguratorCalls($ast) as $call) {
            $configurator[spl_object_id($call)] = true;
        }
        foreach ($this->parser->findNodes($ast, Node\Expr\CallLike::class) as $call) {
            if (! ($call instanceof Node\Expr\MethodCall || $call instanceof Node\Expr\NullsafeMethodCall) || ! $call->name instanceof Node\Identifier
                || ! in_array($call->name->toLowerString(), ['group', 'appendtogroup', 'prependtogroup', 'removefromgroup', 'replaceingroup', 'web', 'api'], true)
                || isset($configurator[spl_object_id($call)])) {
                continue;
            }
            $root = $call->var;
            while ($root instanceof Node\Expr\MethodCall || $root instanceof Node\Expr\NullsafeMethodCall) {
                $root = $root->var;
            }
            if (! $root instanceof Node\Expr\StaticCall) {
                return $this->groupsMayChangeUnread = true;
            }
        }

        return $this->groupsMayChangeUnread = false;
    }

    /**
     * Whether a name, read whole, may name a middleware group, which MiddlewareNameResolver
     * expands before reading it as an alias or a class: a group the analysis reads (see
     * self::resolveMiddlewareGroups()), one left unread, one defined by a route file or
     * bootstrap/app.php on any path (see self::routerDefinedGroups()), or one a file in app/,
     * such as a provider, defines under that literal name (see self::literalDefinitions()).
     */
    private function mayNameGroup(string $name): bool
    {
        $groups = $this->resolveMiddlewareGroups();
        $defined = $this->routerDefinedGroups();

        return isset($groups[$name])
            || isset($this->unreadMiddlewareGroups[$name]) || isset($this->unreadMiddlewareGroups['*'])
            || isset($defined['names'][$name]) || $defined['unread']
            || isset($this->literalDefinitions()['groups'][$name]);
    }

    /**
     * What may follow the first colon of the string MiddlewareNameResolver builds from a name,
     * its alias's value with the name's own parameters joined on, for each value the alias
     * may map to: the name's parameters alone, null for none, under a value without a colon,
     * which any alias may still map to, and those after the parameters a value the app maps
     * the alias to carries (see self::literalDefinitions()). Null when the app maps the alias
     * to a value the analysis cannot read, which may carry any. A class name is no alias.
     *
     * Class names hold no colon, so two such strings can be the same only where these are.
     *
     * @return list<string|null>|null
     */
    private function resolvedParameterCandidates(string $name): ?array
    {
        $parts = explode(':', $name, 2);
        $own = $parts[1] ?? null;
        $candidates = [$own];
        foreach (str_contains($parts[0], '\\') ? [] : $this->literalDefinitions()['aliases'][$parts[0]] ?? [] as $carried) {
            if ($carried === false) {
                return null;
            }
            $candidates[] = $own === null ? $carried : $carried.':'.$own;
        }

        return $candidates;
    }

    /**
     * Definitions under a literal name that may make a name resolve otherwise than its shape
     * says, read without crediting any: the groups a file in app/, such as a provider, listed
     * or not, defines by middlewareGroup(), pushMiddlewareToGroup() or
     * prependMiddlewareToGroup() on any path, and the aliases mapped to a value carrying
     * parameters, each listed with those parameters, the part after its first colon, or
     * false for a value other than a string or a ::class constant, alone or followed by a
     * string, by the kernel's $middlewareAliases or $routeMiddleware, a $middleware->alias()
     * list in bootstrap/app.php, or an aliasMiddleware() call in bootstrap/app.php, a route
     * file or app/. A name, or a list, given any other way, such as a variable in a loop, is
     * not read.
     *
     * @return array{groups: array<string, true>, aliases: array<string, list<string|false>>}
     */
    private function literalDefinitions(): array
    {
        if ($this->literalDefinitions !== null) {
            return $this->literalDefinitions;
        }

        $groups = [];
        $aliases = [];
        // A class name holds no colon, so a ::class constant's parameters are the string's after it
        $classConstant = static fn (?Node\Expr $value): bool => $value instanceof Node\Expr\ClassConstFetch && $value->class instanceof Node\Name
            && $value->name instanceof Node\Identifier && $value->name->toLowerString() === 'class';
        $carried = static function (?Node\Expr $value) use ($classConstant): string|false|null {
            $text = match (true) {
                $value instanceof Node\Scalar\String_ => $value->value,
                $classConstant($value) => '',
                $value instanceof Node\Expr\BinaryOp\Concat && $classConstant($value->left) && $value->right instanceof Node\Scalar\String_ => $value->right->value,
                default => false,
            };

            return $text === false ? false : (explode(':', $text, 2)[1] ?? null);
        };
        $readList = function (?Node\Expr $list) use (&$aliases, $carried): void {
            foreach ($list instanceof Node\Expr\Array_ ? $list->items : [] as $item) {
                if ($item instanceof Node\Expr\ArrayItem && $item->key instanceof Node\Scalar\String_ && ($parameters = $carried($item->value)) !== null) {
                    $aliases[$item->key->value][] = $parameters;
                }
            }
        };

        $kernel = $this->buildPath('app/Http/Kernel.php');
        foreach ($this->parser->findClasses(is_file($kernel) ? $this->parser->parseFile($kernel) : []) as $class) {
            foreach ($class->stmts as $stmt) {
                foreach ($stmt instanceof Node\Stmt\Property ? $stmt->props : [] as $property) {
                    if (in_array($property->name->toString(), ['middlewareAliases', 'routeMiddleware'], true)) {
                        $readList($property->default);
                    }
                }
            }
        }

        $bootstrap = $this->buildPath('bootstrap/app.php');
        foreach ($this->middlewareConfiguratorCalls(is_file($bootstrap) ? $this->parser->parseFile($bootstrap) : []) as $call) {
            if ($call->name instanceof Node\Identifier && $call->name->toLowerString() === 'alias' && ! $call->isFirstClassCallable()) {
                $readList($this->callArgument($call, 0, 'aliases'));
            }
        }

        $routeParser = new BootstrapRouteParser($this->getBasePath(), $this->parser);
        foreach ([$bootstrap, ...$routeParser->phpFilesUnder('routes'), ...$routeParser->phpFilesUnder('app')] as $file) {
            $content = strtolower(FileParser::readFile($file) ?? '');
            $inApp = str_starts_with($file, $this->buildPath('app').DIRECTORY_SEPARATOR);
            if (! str_contains($content, 'aliasmiddleware') && ! ($inApp && (str_contains($content, 'middlewaregroup') || str_contains($content, 'middlewaretogroup')))) {
                continue;
            }
            foreach ($this->parser->findNodes($this->parser->parseFile($file), Node\Expr\CallLike::class) as $call) {
                if (! ($call instanceof Node\Expr\MethodCall || $call instanceof Node\Expr\NullsafeMethodCall || $call instanceof Node\Expr\StaticCall)
                    || ! $call->name instanceof Node\Identifier || $call->isFirstClassCallable()) {
                    continue;
                }
                $method = $call->name->toLowerString();
                if ($method === 'aliasmiddleware') {
                    $alias = $this->callArgument($call, 0, 'name');
                    if ($alias instanceof Node\Scalar\String_ && ($parameters = $carried($this->callArgument($call, 1, 'class'))) !== null) {
                        $aliases[$alias->value][] = $parameters;
                    }
                } elseif ($inApp && in_array($method, ['middlewaregroup', 'pushmiddlewaretogroup', 'prependmiddlewaretogroup'], true)) {
                    $group = $this->callArgument($call, 0, $method === 'middlewaregroup' ? 'name' : 'group');
                    if ($group instanceof Node\Scalar\String_) {
                        $groups[$group->value] = true;
                    }
                }
            }
        }

        return $this->literalDefinitions = ['groups' => $groups, 'aliases' => $aliases];
    }

    /**
     * Whether a route's exclusions take out a middleware, read without trusting which alias
     * map runs.
     *
     * Where they take out authentication in some form (see self::excludesAuth()), a member,
     * such as auth or Authenticate::class.':api', survives only exclusions that are all auth
     * or auth.basic, provably naming no group (see self::provablyNamesNoGroup()), none with
     * the member's parameters, both none or the same: Router::resolveMiddleware() compares
     * the strings, parameters included, so auth:web never takes out Authenticate, and a bare
     * alias never equals a class with parameters. Neither name may name a group (see
     * self::mayNameGroup()); unless both start with the same alias, the parameters compared
     * are those of every string each alias may resolve to (see
     * self::resolvedParameterCandidates()), and an alias mapped to a value the analysis cannot
     * read survives nothing. A member with an empty parameter list never survives them.
     *
     * Given $unreadExcludes false, as guest middleware is read, an exclusion takes out a
     * member whose parameters it shares, both none or the same, as self::guestExcluded()
     * reads the two, whatever alias map runs.
     *
     * Otherwise an exclusion takes out the member as Router::resolveMiddleware() does, read
     * through the app's alias map (see self::resolvedMiddleware()): the same string, or,
     * without parameters, a class extending the excluded one, a leading backslash on one side
     * alone making another string. An excluded group takes out what its members do, and one
     * that cannot be read may take out anything.
     *
     * @param  list<string>  $removed
     * @param  array<string, true>  $expanded  The excluded groups already read as their members
     */
    private function excludedAsResolved(string $middleware, array $removed, array $expanded = [], bool $unreadExcludes = true): bool
    {
        $own = explode(':', $middleware, 2)[1] ?? null;
        if ($unreadExcludes && $expanded === [] && $this->excludesAuth($removed)) {
            if ($own === '' || $this->mayNameGroup($middleware)) {
                return true;
            }
            foreach ($removed as $excluded) {
                if (! $this->provablyNamesNoGroup($excluded)) {
                    return true;
                }
                // Two names starting with the same alias resolve to its value with their own
                // parameters, which differ unless the parameters do
                if (explode(':', $excluded, 2)[0] === explode(':', $middleware, 2)[0]) {
                    if ((explode(':', $excluded, 2)[1] ?? null) === $own) {
                        return true;
                    }

                    continue;
                }
                $mine = $this->resolvedParameterCandidates($middleware);
                $theirs = $this->resolvedParameterCandidates($excluded);
                if ($mine === null || $theirs === null) {
                    return true;
                }
                foreach ($mine as $parameters) {
                    if (in_array($parameters, $theirs, true)) {
                        return true;
                    }
                }
            }

            return false;
        }

        [$class, $parameters] = $this->resolvedMiddleware($middleware);
        foreach ($removed as $excluded) {
            $groups = $this->resolveMiddlewareGroups();
            if (isset($groups[$excluded])) {
                if (! isset($expanded[$excluded])
                    && (($unreadExcludes && (isset($this->unreadMiddlewareGroups[$excluded])
                        || (isset($this->unreadMiddlewareGroups['*']) && ! isset($this->definedMiddlewareGroups[$excluded]))))
                        || $this->excludedAsResolved($middleware, $groups[$excluded], $expanded + [$excluded => true], $unreadExcludes))) {
                    return true;
                }

                continue;
            }
            if (! $unreadExcludes) {
                if ((explode(':', $excluded, 2)[1] ?? null) === $own && $this->guestExcluded(explode(':', $middleware, 2)[0], explode(':', $excluded, 2)[0], $own === null)) {
                    return true;
                }

                continue;
            }
            [$excludedClass, $excludedParameters] = $this->resolvedMiddleware($excluded);
            if ($parameters === $excludedParameters
                && (strcasecmp($class, $excludedClass) === 0
                    || ($parameters === null && strcasecmp(ltrim($class, '\\'), ltrim($excludedClass, '\\')) !== 0
                        && $this->isClassOrSubclassOf($class, $excludedClass)))) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether an excluded name takes out a guest middleware with the same parameters, as
     * Router::resolveMiddleware() would whatever alias map runs: the same string, or a class
     * the member may be (see self::guestMemberClasses()) that is a class the excluded name may
     * be, the same string, or, the member without parameters, extends one, read as
     * self::isClassOrSubclassOf() reads it. A member's class whose chain stops at a class that
     * cannot be read (see self::unreadChainStop()) may extend an excluded class outside the
     * framework: an App\ class stopping it any such class, one outside App\ any outside App\
     * too, as it extends no App\ class. A leading backslash on one side alone makes another string, and no class
     * extends itself.
     */
    private function guestExcluded(string $member, string $excluded, bool $parameterless): bool
    {
        if (strcasecmp($member, $excluded) === 0) {
            return true;
        }
        $candidates = str_contains($excluded, '\\') ? [$excluded] : $this->guestMemberClasses($excluded);
        foreach ($this->guestMemberClasses($member) as $class) {
            foreach ($candidates as $candidate) {
                if (strcasecmp($class, $candidate) === 0) {
                    return true;
                }
                if (! $parameterless || strcasecmp(ltrim($class, '\\'), ltrim($candidate, '\\')) === 0) {
                    continue;
                }
                // A chain stopping at an App\ class that cannot be read may reach any class
                // outside the framework; one stopping outside App\ extends no App\ class
                $framework = str_starts_with(strtolower(ltrim($candidate, '\\')), 'illuminate\\');
                $app = str_starts_with(strtolower(ltrim($candidate, '\\')), 'app\\');
                $stop = $framework ? null : $this->unreadChainStop($class);
                if ($this->isClassOrSubclassOf($class, $candidate) || $stop === 'app' || ($stop === 'outside' && ! $app)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Where a class's chain of parents stops at a class that cannot be read, which may extend
     * anything: 'app' for an App\ class, such as one with no file at Laravel's conventional
     * path, 'outside' for any other class outside the framework, null for a chain read to the
     * end, reaching a framework class or a class with no parent. App\ parents are read from
     * the files Laravel's convention places them in.
     */
    private function unreadChainStop(string $class): ?string
    {
        $seen = [];
        for ($current = ltrim($class, '\\'); ! isset($seen[strtolower($current)]);) {
            $seen[strtolower($current)] = true;
            if (str_starts_with(strtolower($current), 'illuminate\\')) {
                return null;
            }
            $declaration = $this->appClass($current);
            if ($declaration === null) {
                return str_starts_with(strtolower($current), 'app\\') ? 'app' : 'outside';
            }
            if ($declaration[0]->extends === null) {
                return null;
            }
            $current = ltrim($this->resolvedName($declaration[0]->extends), '\\');
        }

        return null;
    }

    /**
     * The classes a guest middleware, named without its parameters, may be: the class it
     * names; for the guest alias, Laravel's RedirectIfAuthenticated, each class any alias
     * source maps guest to (see self::guestAliasTargets()) and the class the app's alias map
     * does; for another alias, the class the app's alias map maps it to.
     *
     * @return list<string>
     */
    private function guestMemberClasses(string $member): array
    {
        if (str_contains($member, '\\')) {
            return [$member];
        }
        $mapped = $this->resolveMiddlewareAliases()[$member] ?? null;
        if ($member !== 'guest') {
            return $mapped !== null ? [$mapped] : [];
        }

        return array_values(array_unique(['Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated', ...$this->guestAliasTargets(), ...($mapped !== null ? [ltrim($mapped, '\\')] : [])]));
    }

    /**
     * The classes any alias source maps guest to: app/Http/Kernel.php's alias map and each of
     * bootstrap/app.php's alias() calls, read once.
     *
     * @return list<string>
     */
    private function guestAliasTargets(): array
    {
        if ($this->guestAliasTargets !== null) {
            return $this->guestAliasTargets;
        }
        $targets = [];
        $kernel = $this->extractKernelAliasMap($this->buildPath('app/Http/Kernel.php'));
        if (isset($kernel['guest'])) {
            $targets[] = ltrim($kernel['guest'], '\\');
        }
        $file = $this->buildPath('bootstrap/app.php');
        $ast = is_file($file) ? $this->resolveNamesForMatching($this->parser->parseFile($file)) : [];
        foreach ($this->parser->findMethodCalls($ast, 'alias') as $call) {
            $argument = $call instanceof Node\Expr\MethodCall ? $call->args[0] ?? null : null;
            if ($argument instanceof Node\Arg && $argument->value instanceof Node\Expr\Array_) {
                $map = $this->extractAliasMapFromArray($argument->value);
                if (isset($map['guest'])) {
                    $targets[] = ltrim($map['guest'], '\\');
                }
            }
        }

        return $this->guestAliasTargets = $targets;
    }

    /**
     * The class a middleware name resolves to, as written, a leading backslash kept, and its
     * parameters, as MiddlewareNameResolver resolves a name that is no group: an alias through
     * the app's alias map (see self::resolveMiddlewareAliases()), or to the class Laravel
     * registers auth, auth.basic or guest for; a class name, or any other name, as itself.
     *
     * @return array{string, string|null}
     */
    private function resolvedMiddleware(string $middleware): array
    {
        $parts = explode(':', $middleware, 2);
        $class = str_contains($parts[0], '\\') ? $parts[0] : $this->resolveMiddlewareAliases()[$parts[0]] ?? [
            'auth' => 'Illuminate\\Auth\\Middleware\\Authenticate',
            'auth.basic' => 'Illuminate\\Auth\\Middleware\\AuthenticateWithBasicAuth',
            'guest' => 'Illuminate\\Auth\\Middleware\\RedirectIfAuthenticated',
        ][$parts[0]] ?? $parts[0];

        return [$class, $parts[1] ?? null];
    }

    /**
     * Whether a class is $parent or extends it, directly or through App\ classes read from the
     * files Laravel's convention places them in. One read nowhere is not known to.
     *
     * @param  array<string, true>  $seen  The classes already read, lowercase
     */
    private function isClassOrSubclassOf(string $class, string $parent, array $seen = []): bool
    {
        $class = ltrim($class, '\\');
        if (strcasecmp($class, ltrim($parent, '\\')) === 0) {
            return true;
        }
        if (isset($seen[strtolower($class)])) {
            return false;
        }

        $declaration = $this->appClass($class);
        $extends = $declaration !== null && $declaration[0]->extends !== null ? $this->resolvedName($declaration[0]->extends) : null;

        return $extends !== null && $this->isClassOrSubclassOf($extends, $parent, $seen + [strtolower($class) => true]);
    }

    /**
     * Whether a middleware class is Authenticate or AuthenticateWithBasicAuth (see
     * {@see self::isAuthMiddlewareClass()}), or an App\ class that extends one, directly or
     * through other App\ classes, read from the file Laravel's convention places it in, none
     * of which declares handle(), authenticate() or unauthenticated().
     *
     * @param  array<string, true>  $seen  The classes already read, lowercase
     */
    private function extendsAuthenticateClass(string $class, array $seen = []): bool
    {
        if ($seen !== []) {
            return $this->readsExtendsAuthenticate($class, $seen);
        }

        return $this->extendsAuthenticateMemo[strtolower($class)] ??= $this->readsExtendsAuthenticate($class, []);
    }

    /**
     * Read what {@see self::extendsAuthenticateClass()} returns.
     *
     * @param  array<string, true>  $seen
     */
    private function readsExtendsAuthenticate(string $class, array $seen): bool
    {
        $class = ltrim(explode(':', $class, 2)[0], '\\');
        if ($class === '' || isset($seen[strtolower($class)])) {
            return false;
        }
        if ($this->isAuthMiddlewareClass($class)) {
            return true;
        }

        // A class that declares how it authenticates, such as an unauthenticated() that lets
        // guests through, may not authenticate; one read nowhere is not known to
        $declaration = $this->appClass($class);
        if ($declaration === null) {
            return false;
        }
        foreach ($declaration[0]->getMethods() as $method) {
            if (in_array($method->name->toLowerString(), ['handle', 'authenticate', 'unauthenticated'], true)) {
                return false;
            }
        }
        $parent = $declaration[0]->extends !== null ? $this->resolvedName($declaration[0]->extends) : null;

        return $parent !== null && $this->extendsAuthenticateClass($parent, $seen + [strtolower($class) => true]);
    }

    /**
     * Check if a middleware name represents authorization middleware.
     * Supports: can:ability, can:ability,model, role:admin, permission:delete-users
     */
    private function isAuthorizationMiddleware(string $middleware): bool
    {
        $middleware = trim($middleware);

        // Match can:, role:, permission:, ability:, etc.
        return (bool) preg_match('/^(can|role|permission|ability):/i', $middleware);
    }

    /**
     * Whether a controller middleware names a middleware group the app defines that
     * authenticates or authorizes, read as a route's middleware reads it (see
     * {@see self::isRouteMiddlewareAuthenticated()}): Route::controllerMiddleware() hands the
     * name to the router, which expands it as it expands a route's (MiddlewareNameResolver).
     * A route that excludes auth strips the controller's middleware too, which the callers
     * read apart.
     */
    private function namesAuthenticatingGroup(string $middleware): bool
    {
        return isset($this->resolveMiddlewareGroups()[$middleware]) && $this->isRouteMiddlewareAuthenticated([$middleware]);
    }

    /**
     * Check if a line contains an auth null check.
     */
    private function hasAuthNullCheck(string $line): bool
    {
        // Look for actual auth checks: Auth::check(), auth()->check(), if (Auth::user()), if (auth()->user()), if ($request->user())
        // Also recognize nullsafe operators (?->) as safe
        return (bool) preg_match(
            '/(?:Auth::check\(\)|auth\(\)->check\(\)|if\s*\(\s*Auth::user\(\)|if\s*\(\s*auth\(\)->user\(\)|if\s*\(\s*\$request->user\(\)|Auth::user\(\)\?->|auth\(\)->user\(\)\?->|\$request->user\(\)\?->)/i',
            $line
        );
    }

    /**
     * Check if a route is a mutation route. ANY is a Route::any() route, which answers every verb.
     */
    private function isMutationRoute(string $method): bool
    {
        return in_array($method, [
            'POST',
            'PUT',
            'PATCH',
            'DELETE',
            'ANY',
            'RESOURCE',
            'APIRESOURCE',
        ], true);
    }

    /**
     * Whether a route answers no mutating verb, such as a GET route, or a Route::match() route
     * listing only GET and HEAD.
     *
     * @param  list<string>  $methods
     */
    private function isReadOnlyRoute(array $methods): bool
    {
        return array_filter($methods, $this->isMutationRoute(...)) === [];
    }

    /**
     * The verb a route's finding names: the first mutating verb it answers, as a
     * Route::match() route may list read-only ones before it, or its only one.
     *
     * @param  list<string>  $methods
     */
    private function reportedMethod(array $methods): string
    {
        foreach ($methods as $method) {
            if ($this->isMutationRoute($method)) {
                return $method;
            }
        }

        return $methods[0] ?? 'GET';
    }

    /**
     * Get route files: those directly under routes/, and those in its subdirectories a
     * readable load reaches (see {@see self::resolveNestedRouteFiles()}).
     *
     * @return array<string>
     */
    private function getRouteFiles(): array
    {
        $files = [];
        $routePath = $this->buildPath('routes');

        if (! is_dir($routePath)) {
            return $files;
        }

        try {
            foreach (new \DirectoryIterator($routePath) as $file) {
                if ($file->isFile() && $file->getExtension() === 'php') {
                    $files[] = $file->getPathname();
                }
            }
        } catch (\Throwable $e) {
            // Silently fail if directory iterator fails
        }

        // A file in a subdirectory is read only when a readable load reaches it
        return [...$files, ...$this->nestedRouteFiles];
    }

    /**
     * The route files graded: those {@see self::getRouteFiles()} lists that excluded_paths
     * does not exclude. The map of controller methods still reads every route file, as an
     * excluded file's routes still run and reach the controllers they name.
     *
     * @return array<string>
     */
    private function getGradedRouteFiles(): array
    {
        return array_values(array_filter($this->getRouteFiles(), fn (string $file): bool => ! $this->isExcludedPath($file)));
    }

    /**
     * Get controller files.
     *
     * @return array<string>
     */
    private function getControllerFiles(): array
    {
        $files = [];

        foreach ($this->getPhpFiles() as $file) {
            if (str_contains($this->projectPath($file), '/Controllers/') || str_ends_with($file, 'Controller.php')) {
                $files[] = $file;
            }
        }

        return $files;
    }

    /**
     * Check if a custom middleware class is an auth middleware by introspecting its source code.
     *
     * Looks for auth signals: bearerToken(), getPassword(), AuthenticationException,
     * AuthenticatesRequests, Illuminate\Contracts\Auth\Factory.
     *
     * Expects a FQCN (resolved by NameResolver in the route visitor), read without the
     * parameters a middleware string may give it.
     */
    private function isCustomAuthMiddlewareClass(string $className): bool
    {
        $fqcn = ltrim(explode(':', $className, 2)[0], '\\');

        // Check cache
        if (isset($this->resolvedAuthMiddleware[$fqcn])) {
            return $this->resolvedAuthMiddleware[$fqcn];
        }

        // Convert FQCN to file path via PSR-4 convention (App\ -> app/)
        $relativePath = str_replace('\\', '/', $fqcn).'.php';
        if (str_starts_with($relativePath, 'App/')) {
            $relativePath = 'app'.substr($relativePath, 3);
        }

        $filePath = $this->buildPath($relativePath);
        $content = FileParser::readFile($filePath);

        if ($content === null) {
            $this->resolvedAuthMiddleware[$fqcn] = false;

            return false;
        }

        $isAuth = str_contains($content, 'bearerToken')
            || str_contains($content, 'getPassword')
            || str_contains($content, 'AuthenticationException')
            || str_contains($content, 'AuthenticatesRequests')
            || (bool) preg_match('/Illuminate\\\\Contracts\\\\Auth\\\\Factory|Auth\s+\$auth/', $content);

        $this->resolvedAuthMiddleware[$fqcn] = $isAuth;

        return $isAuth;
    }

    /**
     * Resolve the app's middleware alias => FQCN map, memoized.
     *
     * Combines aliases declared in bootstrap/app.php (Laravel 11+
     * `$middleware->alias([...])`) and app/Http/Kernel.php ($middlewareAliases /
     * legacy $routeMiddleware). Missing files simply contribute nothing, so an
     * unresolvable bare alias falls through unchanged.
     *
     * @return array<string, string>
     */
    private function resolveMiddlewareAliases(): array
    {
        if ($this->middlewareAliasMap !== null) {
            return $this->middlewareAliasMap;
        }

        return $this->middlewareAliasMap = array_merge(
            $this->extractKernelAliasMap($this->buildPath('app/Http/Kernel.php')),
            $this->extractBootstrapAliasMap($this->buildPath('bootstrap/app.php')),
        );
    }

    /**
     * Resolve the app's middleware group => members map, memoized: the Kernel's
     * $middlewareGroups, then what bootstrap/app.php's configurator calls make of them, as
     * Middleware::getMiddlewareGroups() applies them: group() sets a group,
     * removeFromGroup() takes members out of what group() set, and prependToGroup() and
     * appendToGroup() add members after any removal; web() and api() do the same to the web
     * and api group through their arguments (Middleware::modifyGroup()). Then what the
     * listed providers' boot() does to them on the router (see
     * {@see self::applyProviderMiddlewareGroups()}). A group a change that cannot be read
     * leaves unread holds only the members a provider surely adds after it, unless one sets
     * it in full.
     *
     * @return array<string, list<string>>
     */
    private function resolveMiddlewareGroups(): array
    {
        if ($this->middlewareGroupMap !== null) {
            return $this->middlewareGroupMap;
        }

        $groups = $this->extractKernelGroupMap($this->buildPath('app/Http/Kernel.php'));

        $file = $this->buildPath('bootstrap/app.php');
        $ast = is_file($file) ? $this->resolveNamesForMatching($this->parser->parseFile($file)) : [];
        $removed = [];
        $added = [];
        $unread = [];
        foreach ($this->middlewareConfiguratorCalls($ast) as $call) {
            $method = $call->name instanceof Node\Identifier ? $call->name->toLowerString() : '';

            // web(append, prepend, remove, replace) and api(...) change their own group: a
            // replacement, or a removal that cannot be read, leaves it unread as
            // replaceInGroup() and removeFromGroup() do
            if ($method === 'web' || $method === 'api') {
                // Unpacked arguments may hold a removal or a replacement
                foreach ($call->args as $arg) {
                    if ($arg instanceof Node\Arg && $arg->unpack) {
                        $unread[$method] = true;

                        continue 2;
                    }
                }
                $replace = $this->callArgument($call, 3, 'replace');
                $remove = $this->callArgument($call, 2, 'remove');
                if (($replace !== null && ! ($replace instanceof Node\Expr\Array_ && $replace->items === []))
                    || ($remove !== null && ! $this->middlewareNamesReadable($remove))) {
                    $unread[$method] = true;

                    continue;
                }
                if ($remove !== null && $this->middlewareNames($remove, true) !== []) {
                    $removed[$method] = [...$removed[$method] ?? [], ...$this->middlewareNames($remove, true)];
                }
                foreach (['append', 'prepend'] as $position => $argument) {
                    $value = $this->callArgument($call, $position, $argument);
                    if ($value !== null && $this->middlewareNames($value, true) !== []) {
                        $added[$method] = [...$added[$method] ?? [], ...$this->middlewareNames($value, true)];
                    }
                }

                continue;
            }

            $group = $this->callArgument($call, 0, 'group');
            $members = $this->callArgument($call, 1, 'middleware');

            // A replacement, or a removal that cannot be read, may take auth out: the group
            // it changes, or any group when that cannot be read, is not read at all
            if ($method === 'replaceingroup' || ($method === 'removefromgroup' && ($members === null || ! $this->middlewareNamesReadable($members)))) {
                $unread[$group instanceof Node\Scalar\String_ ? $group->value : '*'] = true;

                continue;
            }

            if (! in_array($method, ['group', 'removefromgroup', 'prependtogroup', 'appendtogroup'], true)
                || ! $group instanceof Node\Scalar\String_ || $members === null) {
                continue;
            }

            $names = $this->middlewareNames($members, true);
            match ($method) {
                'group' => $groups[$group->value] = $names,
                'removefromgroup' => $removed[$group->value] = [...$removed[$group->value] ?? [], ...$names],
                default => $added[$group->value] = [...$added[$group->value] ?? [], ...$names],
            };
        }

        foreach ($removed as $group => $names) {
            $groups[$group] = array_values(array_diff($groups[$group] ?? [], $names));
        }
        foreach ($added as $group => $names) {
            $groups[$group] = [...$groups[$group] ?? [], ...$names];
        }
        // The configurator always defines the web and api groups (Middleware::getMiddlewareGroups()).
        // A group left unread holds only what the providers surely add after the change that
        // cannot be read, unless one sets it in full
        $certain = [];
        $defined = [];
        $this->applyProviderMiddlewareGroups($groups, $unread, $certain, $defined, $this->parser->findMethodCalls($ast, 'withMiddleware') !== []);
        foreach (isset($unread['*']) ? $groups : $unread as $group => $_) {
            if (! isset($defined[$group])) {
                $groups[$group] = $certain[$group] ?? [];
            }
        }
        $this->unreadMiddlewareGroups = $unread;
        $this->definedMiddlewareGroups = $defined;

        return $this->middlewareGroupMap = $groups;
    }

    /**
     * Apply to $groups what the providers the application lists (see
     * {@see self::listedProviders()}) do to middleware groups on the router in their boot(),
     * in the order they boot, which is after the kernel has synced its groups and the
     * configurator's to the router: middlewareGroup() sets a group, pushMiddlewareToGroup()
     * appends a member one lacks, creating it, prependMiddlewareToGroup() prepends a member
     * one that exists lacks, and
     * removeMiddlewareFromGroup() takes a member out (Router). Each is read as made on the
     * router (see {@see self::routerChain()}), and only in a statement of boot()'s own
     * statement list that surely runs (see {@see self::readProviderBoot()}). A call whose
     * group, or the middleware it adds, cannot be read is not read, and one that sets or
     * removes members that cannot be read leaves its group unread. A group the configurator
     * left unread keeps, in $certain, the members a provider surely adds after it, and one a
     * provider sets is, in $defined, read in full again. $frameworkGroups is whether the
     * configurator defines the web and api groups.
     *
     * @param  array<string, list<string>>  $groups
     * @param  array<string, true>  $unread
     * @param  array<string, list<string>>  $certain
     * @param  array<string, true>  $defined
     */
    private function applyProviderMiddlewareGroups(array &$groups, array &$unread, array &$certain, array &$defined, bool $frameworkGroups): void
    {
        // In the order the providers boot: config/app.php's, then withProviders()'s, then
        // bootstrap/providers.php's (RegisterProviders::mergeAdditionalProviders()), each once,
        // where the application registers it first. withProviders(..., false) stops the
        // application loading bootstrap/providers.php
        $listed = $this->listedProvidersBySource();
        $booted = [];
        foreach ([...$listed['config'], ...$listed['with'], ...($this->skipsBootstrapProviders() ? [] : $listed['bootstrap'])] as $provider) {
            if (isset($booted[strtolower($provider)])) {
                continue;
            }
            $booted[strtolower($provider)] = true;

            // The class and the parents read, nearest first
            $lineage = [];
            $found = $this->appClass($provider);
            while ($found !== null && count($lineage) < 10) {
                [$class, $ast] = $found;
                $lineage[] = $class;
                $found = $class->extends !== null ? $this->appClass($this->resolvedName($class->extends), $ast) : null;
            }

            $this->readProviderBoot($lineage, 0, $groups, $unread, $certain, $defined, $frameworkGroups);
        }
    }

    /**
     * Apply the router calls of the boot() a provider runs from $from in its lineage, the
     * nearest declaring it, as {@see self::applyProviderMiddlewareGroups()} reads them: those
     * of each expression statement of its own statement list, or the value such a statement
     * assigns, up to the first statement that may return, and those of the parent's boot()
     * where a statement calls or returns parent::boot(). A call anywhere else, such as in an if, a loop
     * or a closure, may not run, so is not read. The router is the Route facade, the router
     * the container resolves (see {@see self::resolvesRouter()}), a boot() parameter typed as
     * the Router or a union of the classes the container aliases to it, nullable or not, and
     * never assigned, or a variable assigned it once, by
     * such a statement before the call, and nowhere else (see {@see self::countAssignments()}).
     *
     * @param  list<Node\Stmt\Class_>  $lineage
     * @param  array<string, list<string>>  $groups
     * @param  array<string, true>  $unread
     * @param  array<string, list<string>>  $certain
     * @param  array<string, true>  $defined
     */
    private function readProviderBoot(array $lineage, int $from, array &$groups, array &$unread, array &$certain, array &$defined, bool $frameworkGroups): void
    {
        $boot = null;
        $depth = $from;
        for (; $depth < count($lineage) && $boot === null; $depth++) {
            $boot = $lineage[$depth]->getMethod('boot');
        }
        if ($boot === null) {
            return;
        }

        $statements = $boot->stmts ?? [];
        $assigned = [];
        foreach ($statements as $statement) {
            $this->countAssignments($statement, $assigned);
        }

        $routers = [];
        foreach ($boot->params as $param) {
            // Router, ?Router or Router|null, by any of the router's aliases: the container
            // injects the router for each. A union of two classes is a ReflectionUnionType,
            // which the container cannot resolve, so it boots with null or fails to boot
            $type = $param->type instanceof Node\NullableType ? $param->type->type : $param->type;
            $named = $type instanceof Node\UnionType
                ? array_values(array_filter($type->types, fn (Node $part): bool => ! ($part instanceof Node\Identifier && $part->toLowerString() === 'null')))
                : ($type !== null ? [$type] : []);
            $router = count($named) === 1 && $named[0] instanceof Node\Name && $this->isRouterAlias($named[0]);
            if ($router && $param->var instanceof Node\Expr\Variable && is_string($param->var->name) && ! isset($assigned[$param->var->name])) {
                $routers[$param->var->name] = true;
            }
        }

        foreach ($statements as $statement) {
            $expr = $statement instanceof Node\Stmt\Expression || $statement instanceof Node\Stmt\Return_ ? $statement->expr : null;
            if ($expr instanceof Node\Expr\StaticCall && $expr->class instanceof Node\Name && $expr->class->toLowerString() === 'parent'
                && $expr->name instanceof Node\Identifier && $expr->name->toLowerString() === 'boot') {
                $this->readProviderBoot($lineage, $depth, $groups, $unread, $certain, $defined, $frameworkGroups);
                if ($statement instanceof Node\Stmt\Return_) {
                    break;
                }

                continue;
            }
            if ($this->mayReturn($statement)) {
                break;
            }

            // An assignment's value, the innermost of a chain of them, is called as the
            // statement runs, and a variable it gives the router to holds it from then on
            $targets = [];
            while ($expr instanceof Node\Expr\Assign) {
                if ($expr->var instanceof Node\Expr\Variable && is_string($expr->var->name)) {
                    $targets[] = $expr->var->name;
                }
                $expr = $expr->expr;
            }
            if ($expr === null) {
                continue;
            }
            $chain = $this->routerChain($expr, $routers);
            foreach ($chain !== null ? $chain['calls'] : [] as $call) {
                $this->applyRouterGroupCall($call, $groups, $unread, $certain, $defined, $frameworkGroups);
            }
            foreach ($chain !== null && $chain['whole'] ? $targets : [] as $target) {
                if (($assigned[$target] ?? 0) === 1) {
                    $routers[$target] = true;
                }
            }
        }
    }

    /**
     * Count into $assigned the variables a node assigns in the scope it is in: each assignment
     * target, foreach variable, and variable a closure captures by reference, not looking
     * inside a closure, arrow function, function or class, which have scopes of their own;
     * an arrow function captures by value.
     *
     * @param  array<string, int>  $assigned
     */
    private function countAssignments(Node $node, array &$assigned): void
    {
        if ($node instanceof Node\Expr\Closure) {
            foreach ($node->uses as $use) {
                if ($use->byRef) {
                    $this->countAssigned($use->var, $assigned);
                }
            }

            return;
        }
        if ($node instanceof Node\Expr\ArrowFunction || $node instanceof Node\Stmt\Function_ || $node instanceof Node\Stmt\ClassLike) {
            return;
        }
        if ($node instanceof Node\Expr\Assign || $node instanceof Node\Expr\AssignRef || $node instanceof Node\Expr\AssignOp) {
            $this->countAssigned($node->var, $assigned);
        } elseif ($node instanceof Node\Stmt\Foreach_) {
            $this->countAssigned($node->keyVar, $assigned);
            $this->countAssigned($node->valueVar, $assigned);
        }
        foreach ($node->getSubNodeNames() as $name) {
            $value = $node->{$name};
            foreach (is_array($value) ? $value : [$value] as $child) {
                if ($child instanceof Node) {
                    $this->countAssignments($child, $assigned);
                }
            }
        }
    }

    /**
     * Count the variables an assignment target writes into $assigned: a variable, or each of
     * a list() or [...] destructuring.
     *
     * @param  array<string, int>  $assigned
     */
    private function countAssigned(?Node $target, array &$assigned): void
    {
        if ($target instanceof Node\Expr\Variable && is_string($target->name)) {
            $assigned[$target->name] = ($assigned[$target->name] ?? 0) + 1;
        } elseif ($target instanceof Node\Expr\List_ || $target instanceof Node\Expr\Array_) {
            foreach ($target->items as $item) {
                $this->countAssigned($item?->value, $assigned);
            }
        }
    }

    /**
     * Whether a statement may return from the function it is in: it is, or holds, a return
     * statement outside any closure, arrow function, function or class it declares.
     */
    private function mayReturn(Node $node): bool
    {
        if ($node instanceof Node\Stmt\Return_) {
            return true;
        }
        if ($node instanceof Node\Expr\Closure || $node instanceof Node\Expr\ArrowFunction
            || $node instanceof Node\Stmt\Function_ || $node instanceof Node\Stmt\ClassLike) {
            return false;
        }
        foreach ($node->getSubNodeNames() as $name) {
            $value = $node->{$name};
            foreach (is_array($value) ? $value : [$value] as $child) {
                if ($child instanceof Node && $this->mayReturn($child)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Whether bootstrap/app.php's last withProviders() call, the one run last, may stop the
     * application loading bootstrap/providers.php: each call sets the path RegisterProviders
     * reads (ApplicationBuilder::withProviders()), so the file loads only when that call's
     * withBootstrapProviders is left out or literally true. A flag that cannot be read, or
     * arguments unpacked, may be false, and a group the file's providers define is then not
     * credited.
     */
    private function skipsBootstrapProviders(): bool
    {
        $file = $this->buildPath('bootstrap/app.php');
        $ast = is_file($file) ? $this->parser->parseFile($file) : [];
        $last = null;
        foreach ($this->parser->findMethodCalls($ast, 'withProviders') as $call) {
            // A chained call runs after the one it is made on, which ends before it
            if ($call instanceof Node\Expr\MethodCall && ($last === null || $call->getEndFilePos() > $last->getEndFilePos())) {
                $last = $call;
            }
        }
        if ($last === null) {
            return false;
        }
        foreach ($last->args as $arg) {
            if ($arg instanceof Node\Arg && $arg->unpack) {
                return true;
            }
        }
        $flag = $this->callArgument($last, 1, 'withBootstrapProviders');

        return $flag !== null && ! ($flag instanceof Node\Expr\ConstFetch && $flag->name->toLowerString() === 'true');
    }

    /**
     * The calls a chain makes on the router, nullsafe or not, innermost first: the leading run of calls to
     * methods that return the router (aliasMiddleware(), middlewareGroup(),
     * pushMiddlewareToGroup(), prependMiddlewareToGroup() and removeMiddlewareFromGroup()),
     * of a chain starting at the Route facade, its getFacadeRoot(), a variable in $routers,
     * or the router the container resolves (see {@see self::resolvesRouter()}), with whether
     * the run is the whole chain, so its value is the router. Null for any other chain.
     *
     * @param  array<string, true>  $routers  The variables holding the router
     * @return array{calls: list<Node\Expr\MethodCall|Node\Expr\NullsafeMethodCall|Node\Expr\StaticCall>, whole: bool}|null
     */
    private function routerChain(Node\Expr $expr, array $routers): ?array
    {
        $chain = [];
        while (($expr instanceof Node\Expr\MethodCall || $expr instanceof Node\Expr\NullsafeMethodCall) && ! $this->resolvesRouter($expr)) {
            array_unshift($chain, $expr);
            $expr = $expr->var;
        }
        $facade = $expr instanceof Node\Expr\StaticCall && $expr->class instanceof Node\Name
            && in_array(strtolower($this->resolvedName($expr->class)), ['illuminate\\support\\facades\\route', 'route'], true);
        if ($facade && $expr instanceof Node\Expr\StaticCall
            && ! ($expr->name instanceof Node\Identifier && $expr->name->toLowerString() === 'getfacaderoot')) {
            array_unshift($chain, $expr);
        } elseif (! $facade && ! $this->resolvesRouter($expr)
            && (! $expr instanceof Node\Expr\Variable || ! is_string($expr->name) || ! isset($routers[$expr->name]))) {
            return null;
        }

        $calls = [];
        foreach ($chain as $call) {
            if (! $call->name instanceof Node\Identifier
                || ! in_array($call->name->toLowerString(), ['aliasmiddleware', 'middlewaregroup', 'pushmiddlewaretogroup', 'prependmiddlewaretogroup', 'removemiddlewarefromgroup'], true)) {
                return ['calls' => $calls, 'whole' => false];
            }
            $calls[] = $call;
        }

        return ['calls' => $calls, 'whole' => true];
    }

    /**
     * Whether an expression resolves the router from the container in a provider:
     * $this->app['router'], $this->app->router, app('router'), resolve('router'), or
     * make('router') or get('router') on $this->app, nullsafe or not, on app() or on the App
     * facade, with parameters or not, each also by a class the container aliases to the
     * router. A key is compared as the container compares it, case-sensitively.
     */
    private function resolvesRouter(Node\Expr $expr): bool
    {
        // $this->app->router reads the binding through Container::__get()
        if ($expr instanceof Node\Expr\PropertyFetch && $this->isProviderApp($expr->var)
            && $expr->name instanceof Node\Identifier && $expr->name->toString() === 'router') {
            return true;
        }

        $key = null;
        if ($expr instanceof Node\Expr\ArrayDimFetch && $this->isProviderApp($expr->var)) {
            $key = $expr->dim;
        } elseif (($expr instanceof Node\Expr\FuncCall && $expr->name instanceof Node\Name
                && in_array(strtolower(ltrim($expr->name->toString(), '\\')), ['app', 'resolve'], true))
            || (($expr instanceof Node\Expr\MethodCall || $expr instanceof Node\Expr\NullsafeMethodCall)
                && $expr->name instanceof Node\Identifier && in_array($expr->name->toLowerString(), ['make', 'get'], true)
                && $this->isProviderApp($expr->var))
            // The App facade hands the call to the application
            || ($expr instanceof Node\Expr\StaticCall && $expr->class instanceof Node\Name
                && strcasecmp($this->resolvedName($expr->class), 'Illuminate\\Support\\Facades\\App') === 0
                && $expr->name instanceof Node\Identifier && in_array($expr->name->toLowerString(), ['make', 'get'], true))) {
            $argument = $expr->args[0] ?? null;
            $key = count($expr->args) <= 2 && $argument instanceof Node\Arg && ! $argument->unpack && $argument->name === null ? $argument->value : null;
        }

        return ($key instanceof Node\Scalar\String_ && in_array($key->value, ['router', ...self::ROUTER_ALIASES], true))
            || ($key instanceof Node\Expr\ClassConstFetch && $key->class instanceof Node\Name
                && $key->name instanceof Node\Identifier && $key->name->toLowerString() === 'class'
                && $this->isRouterAlias($key->class));
    }

    /**
     * Whether a class name resolves to the router or a class the container aliases to it
     * (see {@see self::ROUTER_ALIASES}), compared as PHP compares class names.
     */
    private function isRouterAlias(Node\Name $name): bool
    {
        return in_array(strtolower($this->resolvedName($name)), array_map(strtolower(...), self::ROUTER_ALIASES), true);
    }

    /**
     * Whether an expression is the application in a provider: $this->app, or app() called
     * without arguments.
     */
    private function isProviderApp(Node\Expr $expr): bool
    {
        return ($expr instanceof Node\Expr\PropertyFetch && $expr->var instanceof Node\Expr\Variable && $expr->var->name === 'this'
                && $expr->name instanceof Node\Identifier && $expr->name->toString() === 'app')
            || ($expr instanceof Node\Expr\FuncCall && $expr->name instanceof Node\Name
                && strtolower(ltrim($expr->name->toString(), '\\')) === 'app' && $expr->args === []);
    }

    /**
     * Apply one router call {@see self::routerChain()} finds to $groups, as
     * {@see self::applyProviderMiddlewareGroups()} reads it, recording in $certain the members
     * it surely leaves in its group, and in $defined the groups it sets in full.
     *
     * @param  array<string, list<string>>  $groups
     * @param  array<string, true>  $unread
     * @param  array<string, list<string>>  $certain
     * @param  array<string, true>  $defined
     */
    private function applyRouterGroupCall(Node\Expr\MethodCall|Node\Expr\NullsafeMethodCall|Node\Expr\StaticCall $call, array &$groups, array &$unread, array &$certain, array &$defined, bool $frameworkGroups): void
    {
        $method = $call->name instanceof Node\Identifier ? $call->name->toLowerString() : '';
        $group = $this->callArgument($call, 0, $method === 'middlewaregroup' ? 'name' : 'group');
        $value = $this->callArgument($call, 1, 'middleware');
        $readable = $value !== null && $this->middlewareNamesReadable($value);
        // A member that cannot be read can only add middleware to a group a call sets or adds
        // to, so the members read stand where a route runs the group; a group set so is still
        // not read in full, as an exclusion of it may take out anything. A removal that cannot
        // be read may take out any member, and so may a member of a keyed list, which may
        // replace one read under the same key
        $names = $readable ? $this->middlewareNames($value, true) : [];
        $partial = false;
        $keyed = $value instanceof Node\Expr\Array_ && $this->holdsStringKeys($value);
        if (! $readable && $value !== null && $method !== 'removemiddlewarefromgroup' && ! $keyed) {
            $names = $this->middlewareNames($value, true);
            $partial = $method === 'middlewaregroup' && $names !== [];
            $readable = $names !== [] && ! $partial;
        }

        if (! $group instanceof Node\Scalar\String_ || $method === 'aliasmiddleware') {
            return;
        }
        $name = $group->value;

        if ($method === 'middlewaregroup' || ($method === 'removemiddlewarefromgroup' && ! $readable)) {
            // A group set in full is read again, whatever came before; one a call sets or
            // takes members out of unreadably is not
            if ($method === 'middlewaregroup') {
                $groups[$name] = $names;
            }
            $certain[$name] = $names;
            if ($readable && ! $partial) {
                unset($unread[$name]);
                $defined[$name] = true;
            } else {
                $unread[$name] = true;
                unset($defined[$name]);
            }
        } elseif ($method === 'removemiddlewarefromgroup') {
            // Router::removeMiddlewareFromGroup() takes out one occurrence
            if (isset($groups[$name])) {
                $groups[$name] = $this->withoutOneOccurrence($groups[$name], $names);
            }
            $certain[$name] = $this->withoutOneOccurrence($certain[$name] ?? [], $names);
        } elseif ($readable && ($method === 'pushmiddlewaretogroup'
            || isset($groups[$name]) || ($frameworkGroups && in_array($name, ['web', 'api'], true)))) {
            // Router::pushMiddlewareToGroup() and prependMiddlewareToGroup() add a member only
            // when the group lacks it, leaving any duplicate it already holds
            $groups[$name] = $this->withAbsentMembers($groups[$name] ?? [], $names);
            $certain[$name] = $this->withAbsentMembers($certain[$name] ?? [], $names);
        }
    }

    /**
     * Whether a list gives a member a key, itself or through a literal list it unpacks, at any
     * depth: from PHP 8.1, unpacking a string key replaces a member of that key before it.
     */
    private function holdsStringKeys(Node\Expr\Array_ $list): bool
    {
        foreach ($list->items as $item) {
            if ($item->key !== null || ($item->unpack && $item->value instanceof Node\Expr\Array_ && $this->holdsStringKeys($item->value))) {
                return true;
            }
        }

        return false;
    }

    /**
     * $members with each of $names the list lacks added, as Router::pushMiddlewareToGroup()
     * and prependMiddlewareToGroup() add one, the members already there kept as they are.
     *
     * @param  list<string>  $members
     * @param  list<string>  $names
     * @return list<string>
     */
    private function withAbsentMembers(array $members, array $names): array
    {
        foreach ($names as $member) {
            if (! in_array($member, $members, true)) {
                $members[] = $member;
            }
        }

        return $members;
    }

    /**
     * $members less one occurrence of each of $names, as Router::removeMiddlewareFromGroup()
     * takes out one.
     *
     * @param  list<string>  $members
     * @param  list<string>  $names
     * @return list<string>
     */
    private function withoutOneOccurrence(array $members, array $names): array
    {
        foreach ($names as $member) {
            $index = array_search($member, $members, true);
            if ($index !== false) {
                unset($members[$index]);
            }
        }

        return array_values($members);
    }

    /**
     * The calls made on the Middleware configurator withMiddleware() hands its callback: the
     * calls in the callback whose chain starts at the callback's first parameter, so a
     * ->group(...) on another variable, such as a router in a withRouting() callback, is
     * left out.
     *
     * @param  array<Node>  $ast  bootstrap/app.php's tree
     * @return list<Node\Expr\MethodCall>
     */
    private function middlewareConfiguratorCalls(array $ast): array
    {
        $calls = [];
        foreach ($this->parser->findNodes($ast, Node\Expr\MethodCall::class) as $with) {
            if (! $with instanceof Node\Expr\MethodCall || ! $with->name instanceof Node\Identifier || $with->name->toLowerString() !== 'withmiddleware') {
                continue;
            }

            $callback = $this->callArgument($with, 0, 'callback');
            $param = $callback instanceof Node\Expr\Closure || $callback instanceof Node\Expr\ArrowFunction ? ($callback->params[0]->var ?? null) : null;
            if (! $param instanceof Node\Expr\Variable || ! is_string($param->name)) {
                continue;
            }

            $body = $callback instanceof Node\Expr\ArrowFunction ? [$callback->expr] : ($callback instanceof Node\Expr\Closure ? $callback->stmts : []);
            foreach ($this->configuratorCalls($this->parser, $body) as $call) {
                $root = $call->var;
                while ($root instanceof Node\Expr\MethodCall) {
                    $root = $root->var;
                }
                if ($root instanceof Node\Expr\Variable && $root->name === $param->name) {
                    $calls[] = $call;
                }
            }
        }

        return $calls;
    }

    /**
     * Extract the group map from app/Http/Kernel.php's $middlewareGroups property.
     *
     * @return array<string, list<string>>
     */
    private function extractKernelGroupMap(string $file): array
    {
        $ast = is_file($file) ? $this->parser->parseFile($file) : [];
        if ($ast === []) {
            return [];
        }

        $groups = [];
        foreach ($this->parser->findNodes($this->resolveNamesForMatching($ast), Node\Stmt\Property::class) as $property) {
            foreach ($property instanceof Node\Stmt\Property ? $property->props : [] as $prop) {
                if ($prop->name->toString() !== 'middlewareGroups' || ! $prop->default instanceof Node\Expr\Array_) {
                    continue;
                }

                foreach ($prop->default->items as $item) {
                    if ($item instanceof Node\Expr\ArrayItem && $item->key instanceof Node\Scalar\String_) {
                        $groups[$item->key->value] = $this->middlewareNames($item->value, true);
                    }
                }
            }
        }

        return $groups;
    }

    /**
     * Whether {@see self::middlewareNames()} reads every middleware a value names as it reads a
     * middleware group's members: a string, a ::class constant, a class given its parameters
     * (see self::parameterizedMiddleware()), or a list of those.
     */
    private function middlewareNamesReadable(Node\Expr $value): bool
    {
        if ($value instanceof Node\Expr\Array_) {
            foreach ($value->items as $item) {
                if (! $item instanceof Node\Expr\ArrayItem || $item->unpack || ! $this->middlewareNamesReadable($item->value)) {
                    return false;
                }
            }

            return true;
        }

        return $value instanceof Node\Scalar\String_
            || ($value instanceof Node\Expr\ClassConstFetch && $value->class instanceof Node\Name
                && $value->name instanceof Node\Identifier && $value->name->toLowerString() === 'class')
            || $this->parameterizedMiddleware($value) !== null;
    }

    /**
     * The middleware a value names, one or a list: each string as written and each ::class
     * constant as its resolved name, and, given $parameterized, as a middleware group's
     * members are read, a class given its parameters as the string it makes (see
     * self::parameterizedMiddleware()). Any other entry names nothing.
     *
     * @return list<string>
     */
    private function middlewareNames(Node\Expr $value, bool $parameterized = false): array
    {
        if ($value instanceof Node\Expr\Array_) {
            $names = [];
            foreach ($value->items as $item) {
                if ($item instanceof Node\Expr\ArrayItem) {
                    $names = [...$names, ...$this->middlewareNames($item->value, $parameterized)];
                }
            }

            return $names;
        }

        if ($value instanceof Node\Scalar\String_) {
            return [$value->value];
        }

        if ($value instanceof Node\Expr\ClassConstFetch && $value->class instanceof Node\Name
            && $value->name instanceof Node\Identifier && $value->name->toLowerString() === 'class') {
            return [$this->resolvedName($value->class)];
        }

        $name = $parameterized ? $this->parameterizedMiddleware($value) : null;

        return $name !== null ? [$name] : [];
    }

    /**
     * The middleware string a class given its parameters makes: a ::class constant joined to
     * literal parameters, such as Authenticate::class.':api', or the class's using() given
     * literal strings, such as Authenticate::using('api', 'web'), read as the class name, a
     * colon and the arguments joined by commas only where that is what using() gives (see
     * self::usingGivesClassAndArguments()). Null for any other value.
     */
    private function parameterizedMiddleware(Node\Expr $value): ?string
    {
        if ($value instanceof Node\Expr\BinaryOp\Concat && $value->left instanceof Node\Expr\ClassConstFetch
            && $value->left->class instanceof Node\Name && $value->left->name instanceof Node\Identifier
            && $value->left->name->toLowerString() === 'class'
            && $value->right instanceof Node\Scalar\String_ && str_starts_with($value->right->value, ':')) {
            return $this->resolvedName($value->left->class).$value->right->value;
        }

        if (! $value instanceof Node\Expr\StaticCall || ! $value->class instanceof Node\Name
            || ! $value->name instanceof Node\Identifier || $value->name->toLowerString() !== 'using' || $value->args === []) {
            return null;
        }
        $parameters = [];
        foreach ($value->args as $arg) {
            if (! $arg instanceof Node\Arg || $arg->unpack || $arg->name !== null || ! $arg->value instanceof Node\Scalar\String_) {
                return null;
            }
            $parameters[] = $arg->value->value;
        }
        $class = $this->resolvedName($value->class);
        $variadic = $this->usingGivesClassAndArguments($class);
        if ($variadic === null || (! $variadic && count($parameters) !== 1)) {
            return null;
        }

        return $class.':'.implode(',', $parameters);
    }

    /**
     * Whether a class's using() gives the class name, a colon and its arguments: true for the
     * framework middleware whose using() joins its arguments by commas, Authenticate,
     * AuthenticateWithBasicAuth, Authorize, RedirectIfAuthenticated and RequirePassword, false
     * for those whose using() takes one, ThrottleRequests, SetCacheHeaders and
     * AddLinkHeadersForPreloadedAssets, read the same for an App class extending one, through
     * App classes read from the files Laravel's convention places them in, none of which
     * declares using() or takes it from a trait, as static::class names the class it is
     * called on. Null for any other class, whose using() may give anything.
     *
     * @param  array<string, true>  $seen  The classes already read, lowercase
     */
    private function usingGivesClassAndArguments(string $class, array $seen = []): ?bool
    {
        $class = ltrim($class, '\\');
        $known = [
            'illuminate\\auth\\middleware\\authenticate' => true,
            'illuminate\\auth\\middleware\\authenticatewithbasicauth' => true,
            'illuminate\\auth\\middleware\\authorize' => true,
            'illuminate\\auth\\middleware\\redirectifauthenticated' => true,
            'illuminate\\auth\\middleware\\requirepassword' => true,
            'illuminate\\routing\\middleware\\throttlerequests' => false,
            'illuminate\\http\\middleware\\setcacheheaders' => false,
            'illuminate\\http\\middleware\\addlinkheadersforpreloadedassets' => false,
        ];
        if (isset($known[strtolower($class)])) {
            return $known[strtolower($class)];
        }
        if (isset($seen[strtolower($class)])) {
            return null;
        }
        $declaration = $this->appClass($class);
        if ($declaration === null || $declaration[0]->getMethod('using') !== null || $declaration[0]->extends === null
            || $this->traitMethod($declaration[0], $declaration[1], 'using', []) !== false) {
            return null;
        }

        return $this->usingGivesClassAndArguments($this->resolvedName($declaration[0]->extends), $seen + [strtolower($class) => true]);
    }

    /**
     * Extract the alias map from bootstrap/app.php's `$middleware->alias([...])`
     * calls (Laravel 11+).
     *
     * @return array<string, string>
     */
    private function extractBootstrapAliasMap(string $file): array
    {
        if (! is_file($file)) {
            return [];
        }

        $ast = $this->parser->parseFile($file);
        if (empty($ast)) {
            return [];
        }

        // Resolve names so ::class values expose the `resolvedName` attribute
        // extractAliasMapFromArray() reads.
        $ast = $this->resolveNamesForMatching($ast);

        $map = [];

        foreach ($this->parser->findMethodCalls($ast, 'alias') as $call) {
            if (! ($call instanceof Node\Expr\MethodCall)) {
                continue;
            }

            // Middleware::alias() takes exactly one array argument; the shape
            // filter also rejects any unrelated ->alias(...) call.
            if (count($call->args) !== 1) {
                continue;
            }

            $arg = $call->args[0];
            if (! ($arg instanceof Node\Arg) || ! ($arg->value instanceof Node\Expr\Array_)) {
                continue;
            }

            $map = array_merge($map, $this->extractAliasMapFromArray($arg->value));
        }

        return $map;
    }

    /**
     * Extract the alias map from app/Http/Kernel.php's $middlewareAliases
     * (Laravel 10) or legacy $routeMiddleware (Laravel 8/9) property.
     *
     * @return array<string, string>
     */
    private function extractKernelAliasMap(string $file): array
    {
        if (! is_file($file)) {
            return [];
        }

        $ast = $this->parser->parseFile($file);
        if (empty($ast)) {
            return [];
        }

        $ast = $this->resolveNamesForMatching($ast);

        $map = [];

        foreach ($this->parser->findClasses($ast) as $class) {
            foreach ($class->stmts as $stmt) {
                if (! ($stmt instanceof Node\Stmt\Property)) {
                    continue;
                }

                $name = $stmt->props[0]->name->toString();
                if ($name !== 'middlewareAliases' && $name !== 'routeMiddleware') {
                    continue;
                }

                $default = $stmt->props[0]->default ?? null;
                if (! ($default instanceof Node\Expr\Array_)) {
                    continue;
                }

                $map = array_merge($map, $this->extractAliasMapFromArray($default));
            }
        }

        return $map;
    }

    /**
     * Turn an array literal of ['alias' => Class::class | 'Fqcn'] pairs into an
     * alias => FQCN map. Non-string keys and unrecognised values are skipped.
     *
     * @return array<string, string>
     */
    private function extractAliasMapFromArray(Node\Expr\Array_ $array): array
    {
        $map = [];

        foreach ($array->items as $item) {
            if (! ($item instanceof Node\Expr\ArrayItem)) {
                continue;
            }

            if (! ($item->key instanceof Node\Scalar\String_)) {
                continue;
            }

            $alias = $item->key->value;

            if ($item->value instanceof Node\Expr\ClassConstFetch) {
                // ::class value — read the FQCN from the NameResolver attribute
                // (populated by resolveNamesForMatching()).
                $classNode = $item->value->class;
                if (! ($classNode instanceof Node\Name)) {
                    continue;
                }
                $resolved = $classNode->getAttribute('resolvedName');
                $fqcn = $resolved instanceof Node\Name\FullyQualified
                    ? $resolved->toString()
                    : $classNode->toString();
            } elseif ($item->value instanceof Node\Scalar\String_) {
                $fqcn = ltrim($item->value->value, '\\');
            } else {
                continue;
            }

            if ($fqcn === '') {
                continue;
            }

            $map[$alias] = $fqcn;
        }

        return $map;
    }
}

/**
 * Visitor that traverses a route file AST and collects structured route and group records.
 *
 * Uses enterNode/leaveNode on group nodes to maintain a middleware stack, so that
 * inherited middleware from parent groups is automatically available when route calls
 * are processed in leaveNode(Stmt\Expression).
 *
 * NameResolver must run before this visitor so that ClassConstFetch nodes carry
 * fully-qualified class names in their 'resolvedName' attribute.
 *
 * @internal An implementation detail of authentication-authorization, outside this package's backward-compatibility promise.
 */
class RouteAuthVisitor extends NodeVisitorAbstract
{
    /**
     * The RouteRegistrar attribute methods, lowercase, besides the where...() constraints:
     * each, called on the router or a registrar, hands back a registrar.
     */
    private const REGISTRAR_ATTRIBUTES = ['as', 'can', 'controller', 'domain', 'middleware', 'missing', 'name', 'namespace', 'prefix', 'scopebindings', 'withoutmiddleware', 'withoutscopedbindings'];

    /**
     * Middleware stack — one entry per open group.
     * Each entry: ['add' => list<string>, 'remove' => list<string>], 'remove' holding what the
     * group excludes through ->withoutMiddleware() or an 'excluded_middleware' attribute.
     *
     * @var list<array{add: list<string>, remove: list<string>}>
     */
    private array $middlewareStack = [];

    /**
     * URI prefix stack — one entry per open group ('' when the group sets none).
     * Kept in lockstep with $middlewareStack.
     *
     * @var list<string>
     */
    private array $prefixStack = [];

    /**
     * Controller stack — one entry per open group, the controller class it names through
     * ->controller() or a 'controller' attribute, or null when it names none. Kept in lockstep
     * with $middlewareStack.
     *
     * @var list<string|null>
     */
    private array $controllerStack = [];

    /**
     * Per open group, kept in lockstep with $middlewareStack, whether it excludes middleware
     * this visitor cannot read (see {@see self::exclusionsReadable()}).
     *
     * @var list<bool>
     */
    private array $opaqueStack = [];

    /**
     * @var list<array{uri: string, match_uris: list<list<string>>, http_methods: list<string>, controller: string|null, action: string|null, is_closure: bool, middleware: list<string>, unregistered_middleware: list<string>, direct_remove: list<string>, action_remove: list<string>, removed: list<string>, middleware_before_direct: list<string>, removed_before_direct: list<string>, opaque_removals: bool, line: int, every_url: bool, resource_actions: list<string>, registration: int}>
     */
    private array $collectedRoutes = [];

    /**
     * @var list<array{middleware: list<string>, effective_middleware: list<string>, unregistered_middleware: list<string>, removed: list<string>, opaque_removals: bool, line: int, end_line: int, is_static_group: bool}>
     */
    private array $collectedGroups = [];

    /** @var list<string> The actions Route::resource() registers (ResourceRegistrar::$resourceDefaults) */
    public const RESOURCE_ACTIONS = ['index', 'create', 'store', 'show', 'edit', 'update', 'destroy'];

    /** @var list<string> The actions Route::apiResource() registers */
    public const API_RESOURCE_ACTIONS = ['index', 'store', 'show', 'update', 'destroy'];

    /**
     * The middleware a resource is read as running when its options array cannot be
     * followed, or its 'middleware' key cannot be read: auth, as options that cannot be read
     * take no auth away.
     */
    public const UNREAD_MIDDLEWARE = 'auth';

    /** @var list<string> The resource actions that write, answering POST, PUT, PATCH or DELETE */
    public const RESOURCE_WRITE_ACTIONS = ['store', 'update', 'destroy'];

    /**
     * The route registrations collected so far, numbering each: a resource collected once
     * per action gives each the same number.
     */
    private int $registrations = 0;

    /** @var list<string> Supported route HTTP verb method names (lowercase) */
    public const ROUTE_VERBS = ['get', 'post', 'put', 'patch', 'delete', 'match', 'any', 'resource', 'apiresource'];

    /**
     * The statements of the file being traversed.
     *
     * @var array<Node>
     */
    private array $fileNodes = [];

    /**
     * The functions enclosing the node being visited, outermost first.
     *
     * @var list<Node\FunctionLike>
     */
    private array $functionStack = [];

    /**
     * Per function in $functionStack, the variables known there to hold the router (see
     * {@see self::functionRouters()}).
     *
     * @var list<array<string, true>>
     */
    private array $routerStack = [];

    /**
     * The closures and arrow functions route groups are given as their routes, by
     * spl_object_id(): Router::loadRoutes() calls each with the router.
     *
     * @var array<int, true>
     */
    private array $groupCallbacks = [];

    /**
     * Per function scope, by spl_object_id() of the function or 0 for the file's own, the
     * variables it reads (see {@see self::variableReads()}), read once per scope.
     *
     * @var array<int, array<string, list<array{Node\Expr\Variable, bool}>>|null>
     */
    private array $scopeReads = [];

    /**
     * Per function scope, keyed as $scopeReads, how many times it writes each variable (see
     * {@see self::scopeWrites()}), searched once per scope.
     *
     * @var array<int, array<string, int>>
     */
    private array $scopeWrites = [];

    /**
     * @param  BootstrapRouteParser  $routeParser  The parser that has walked the route file's tree,
     *                                             which reads the chain of each group call
     * @param  array<int, true>  $routerGroups  The group calls the parser finds made on the router,
     *                                          by spl_object_id() (see BootstrapRouteParser::routerGroupCalls())
     * @param  non-empty-list<string>  $basePrefixes  File-level URI prefixes applied by the framework when
     *                                                registering the whole route file (e.g. 'api' for routes/api.php),
     *                                                one per registration of the file
     * @param  bool  $everyUrl  Whether the base prefixes are required, so each URL they give must be public for a route to be
     * @param  list<string>  $baseMiddleware  Middleware the framework applies when registering the whole route file,
     *                                        read as a group enclosing every route in it
     * @param  bool  $readsCanAttribute  Whether Route::setAction() reads a 'can' group attribute or action key, as from Laravel 11
     */
    public function __construct(
        private readonly BootstrapRouteParser $routeParser,
        private readonly array $routerGroups,
        private readonly array $basePrefixes = [''],
        private readonly bool $everyUrl = false,
        private readonly array $baseMiddleware = [],
        private readonly bool $readsCanAttribute = true,
    ) {
        if ($baseMiddleware !== []) {
            $this->middlewareStack[] = ['add' => $baseMiddleware, 'remove' => []];
        }
    }

    /**
     * @return list<array{uri: string, match_uris: list<list<string>>, http_methods: list<string>, controller: string|null, action: string|null, is_closure: bool, middleware: list<string>, unregistered_middleware: list<string>, direct_remove: list<string>, action_remove: list<string>, removed: list<string>, middleware_before_direct: list<string>, removed_before_direct: list<string>, opaque_removals: bool, line: int, every_url: bool, resource_actions: list<string>, registration: int}>
     */
    public function getCollectedRoutes(): array
    {
        return $this->collectedRoutes;
    }

    /**
     * @return list<array{middleware: list<string>, effective_middleware: list<string>, unregistered_middleware: list<string>, removed: list<string>, opaque_removals: bool, line: int, end_line: int, is_static_group: bool}>
     */
    public function getCollectedGroups(): array
    {
        return $this->collectedGroups;
    }

    public function beforeTraverse(array $nodes): ?array
    {
        $this->fileNodes = $nodes;

        return null;
    }

    public function enterNode(Node $node): ?int
    {
        if ($node instanceof Node\FunctionLike) {
            $this->routerStack[] = $this->functionRouters($node);
            $this->functionStack[] = $node;
        }

        if ($this->isGroupNode($node)) {
            if ($node instanceof Node\Expr\MethodCall || $node instanceof Node\Expr\StaticCall) {
                foreach ($this->routeParser->closureArguments($node->args) as $callback) {
                    $this->groupCallbacks[spl_object_id($callback)] = true;
                }
            }

            $own = $this->extractGroupMiddleware($node);
            $this->middlewareStack[] = $own;
            $this->prefixStack[] = $this->extractGroupPrefix($node);
            $this->controllerStack[] = $this->extractGroupController($node);
            $this->opaqueStack[] = ! $this->exclusionsReadable($node);

            $this->collectedGroups[] = [
                'middleware' => $own['add'],
                'effective_middleware' => $this->computeStackMiddleware(),
                'unregistered_middleware' => $this->computeStackMiddleware(false),
                'removed' => $this->stackRemovals(),
                'opaque_removals' => in_array(true, $this->opaqueStack, true),
                'line' => $node->getStartLine(),
                'end_line' => $node->getEndLine(),
                'is_static_group' => $node instanceof Node\Expr\StaticCall,
            ];
        }

        return null;
    }

    public function leaveNode(Node $node): ?int
    {
        if ($this->isGroupNode($node)) {
            array_pop($this->middlewareStack);
            array_pop($this->prefixStack);
            array_pop($this->controllerStack);
            array_pop($this->opaqueStack);
        }

        if ($node instanceof Node\FunctionLike) {
            // An arrow function group callback registers the route its body expression makes,
            // read while the callback's router parameter is in scope
            if ($node instanceof Node\Expr\ArrowFunction && isset($this->groupCallbacks[spl_object_id($node)])) {
                $this->processExpression($node->expr);
            }

            array_pop($this->routerStack);
            array_pop($this->functionStack);
        }

        // Process route calls at the Stmt\Expression boundary so we see the
        // complete method-call chain (including chained ->middleware() / ->withoutMiddleware())
        // in one pass, and the value a statement assigns to a variable.
        if ($node instanceof Node\Stmt\Expression) {
            if (! $node->expr instanceof Node\Expr\Assign) {
                $this->processExpression($node->expr);
            } elseif ($node->expr->var instanceof Node\Expr\Variable && is_string($node->expr->var->name)) {
                $this->processExpression($node->expr->expr, $node->expr->var->name);
            }
        }

        return null;
    }

    // -------------------------------------------------------------------------
    // Variable scopes
    // -------------------------------------------------------------------------

    /**
     * The variables known to hold the router inside a function: the first parameter of a
     * route group's callback, which Laravel calls with the router, when the callback reads
     * it only to call methods on it or to hand it to a closure by value, so it never holds
     * anything else.
     *
     * @return array<string, true>
     */
    private function functionRouters(Node\FunctionLike $function): array
    {
        $param = $function->getParams()[0] ?? null;
        if (! isset($this->groupCallbacks[spl_object_id($function)])
            || $param === null || ! $param->var instanceof Node\Expr\Variable || ! is_string($param->var->name)) {
            return [];
        }

        $reads = $this->scopeReads($function);
        if ($reads === null) {
            return [];
        }
        foreach ($reads[$param->var->name] ?? [] as [, $onlyCalled]) {
            if (! $onlyCalled) {
                return [];
            }
        }

        return [$param->var->name => true];
    }

    /**
     * The variables a function scope reads, the innermost enclosing function's or the
     * file's own when none is given (see {@see self::variableReads()}), read once per scope.
     *
     * @return array<string, list<array{Node\Expr\Variable, bool}>>|null
     */
    private function scopeReads(?Node\FunctionLike $function = null): ?array
    {
        $function ??= end($this->functionStack) ?: null;
        $key = $function !== null ? spl_object_id($function) : 0;
        if (! array_key_exists($key, $this->scopeReads)) {
            $this->scopeReads[$key] = $this->variableReads($function !== null ? $function->getStmts() ?? [] : $this->fileNodes);
        }

        return $this->scopeReads[$key];
    }

    /**
     * Each read or write of each variable in one function scope, by name, with whether it
     * only calls a method on the variable or hands it to a closure by value. A function,
     * class or closure body declared in the scope is a scope of its own; the variables a
     * closure imports are read in this one, and so is an arrow function's body, as it
     * captures the scope's variables by value, but for the names its own parameters shadow
     * there. Null when the scope may read or write variables it does not name: through a
     * require or include, unless $include says it does not, eval(), a variable variable,
     * extract(), parse_str(), compact() or get_defined_vars().
     *
     * @param  array<Node>  $nodes
     * @param  (Closure(Node\Expr\Include_): bool)|null  $include
     * @return array<string, list<array{Node\Expr\Variable, bool}>>|null
     */
    private function variableReads(array $nodes, ?Closure $include = null): ?array
    {
        $reads = [];
        $receivers = [];
        // Each node with the names an enclosing arrow function's parameters shadow there
        $pending = array_map(fn (Node $node): array => [$node, []], $nodes);
        while ($pending !== []) {
            [$node, $shadowed] = array_pop($pending);
            if (($node instanceof Node\Expr\Include_ && ($include === null || ! $include($node))) || $node instanceof Node\Expr\Eval_
                || ($node instanceof Node\Expr\Variable && ! is_string($node->name))
                || ($node instanceof Node\Expr\FuncCall && $node->name instanceof Node\Name
                    && in_array(ltrim($node->name->toLowerString(), '\\'), ['extract', 'parse_str', 'compact', 'get_defined_vars'], true))) {
                return null;
            }

            if ($node instanceof Node\Expr\MethodCall || $node instanceof Node\Expr\NullsafeMethodCall) {
                $receivers[spl_object_id($node->var)] = true;
            }
            if ($node instanceof Node\Expr\Variable && is_string($node->name) && ! isset($shadowed[$node->name])) {
                $reads[$node->name][] = [$node, isset($receivers[spl_object_id($node)])];
            }

            if ($node instanceof Node\Expr\Closure) {
                foreach ($node->uses as $use) {
                    if (is_string($use->var->name) && ! isset($shadowed[$use->var->name])) {
                        $reads[$use->var->name][] = [$use->var, ! $use->byRef];
                    }
                }

                continue;
            }
            if ($node instanceof Node\Stmt\Function_ || $node instanceof Node\Stmt\ClassLike) {
                continue;
            }

            if ($node instanceof Node\Expr\ArrowFunction) {
                foreach ($node->getParams() as $param) {
                    if ($param->var instanceof Node\Expr\Variable && is_string($param->var->name)) {
                        $shadowed[$param->var->name] = true;
                    }
                }
            }

            foreach ($node->getSubNodeNames() as $subNode) {
                foreach (is_array($node->$subNode) ? $node->$subNode : [$node->$subNode] as $child) {
                    if ($child instanceof Node) {
                        $pending[] = [$child, $shadowed];
                    }
                }
            }
        }

        return $reads;
    }

    // -------------------------------------------------------------------------
    // Group detection
    // -------------------------------------------------------------------------

    /**
     * Detect Route::group([...], fn) StaticCalls and ->group(fn) MethodCalls.
     */
    private function isGroupNode(Node $node): bool
    {
        // Route::group([...], fn); PHP matches method names case-insensitively
        if ($node instanceof Node\Expr\StaticCall
            && $node->name instanceof Node\Identifier
            && $node->name->toLowerString() === 'group'
            && $node->class instanceof Node\Name
            && $this->isRouteFacade($node->class)) {
            return true;
        }

        // Route::middleware(...)->group(fn), Route::withoutMiddleware(...)->group(fn), a
        // ->group(fn) on a variable holding a registrar such a chain built, or a group the
        // route parser finds made on the router another way, such as $router->group(...)
        if ($node instanceof Node\Expr\MethodCall
            && $node->name instanceof Node\Identifier
            && $node->name->toLowerString() === 'group') {
            if (isset($this->routerGroups[spl_object_id($node)])) {
                return true;
            }
            $root = $this->routeParser->groupChain($node)[0];

            return $root instanceof Node\Expr\StaticCall
                && $root->class instanceof Node\Name
                && $this->isRouteFacade($root->class);
        }

        return false;
    }

    /**
     * Extract the middleware this group node adds/removes from its own definition.
     *
     * For a group given an attribute array, Route::group(['middleware' => 'auth'], fn) or
     *   $router->group([...], fn):
     *   → parses the config array's 'middleware' key, and its 'excluded_middleware' key
     *     into the removals.
     *
     * For MethodCall ->group() chains (e.g. Route::middleware('auth')->group(fn)):
     *   → walks the chain the route parser reads for the call (see
     *     BootstrapRouteParser::groupChain()) collecting the first argument of every
     *     ->withoutMiddleware() call, as RouteRegistrar merges them, and only the last
     *     ->middleware() call, as each middleware() call replaces the last (the first
     *     one found walking outward-in), including Route::middleware() /
     *     Route::withoutMiddleware() as the root.
     *
     * @return array{add: list<string>, remove: list<string>}
     */
    private function extractGroupMiddleware(Node $node): array
    {
        $add = [];
        $remove = [];

        if ($node instanceof Node\Expr\StaticCall || $node instanceof Node\Expr\MethodCall) {
            // Route::group(['middleware' => ...], fn) or $router->group([...], fn): look at the first arg
            if (! empty($node->args)) {
                $firstArg = $node->args[0]->value ?? null;
                $firstArg = $firstArg !== null ? BootstrapRouteParser::heldValue($firstArg) : null;
                if ($firstArg instanceof Node\Expr\Array_) {
                    foreach ($firstArg->items as $item) {
                        if (! ($item instanceof Node\Expr\ArrayItem)) {
                            continue;
                        }
                        if (! ($item->key instanceof Node\Scalar\String_)
                            || $item->key->value !== 'middleware') {
                            continue;
                        }

                        $add = array_merge($add, $this->extractMiddlewareValue($item->value));
                    }

                    // The can attribute, which Route::setAction() reads as can: middleware on each route
                    $can = $this->actionAttribute($firstArg, 'can');
                    if ($can !== null) {
                        $add = array_merge($add, $this->canAttributeMiddleware($can));
                    }
                }
            }
        }

        if ($node instanceof Node\Expr\MethodCall) {
            // Walk the chain outward-in: ->middleware, ..., StaticCall Route::X
            $applied = null;
            $can = null;
            foreach ($this->registrarCalls($node) as $current) {
                if ($current->name instanceof Node\Identifier) {
                    $name = $current->name->toLowerString();
                    if ($name === 'middleware') {
                        $applied ??= $this->extractMiddlewareArgs($current->args);
                    } elseif ($name === 'can') {
                        // RouteRegistrar's can attribute becomes can: middleware on each route
                        $can ??= $this->canMiddleware($current);
                    } elseif ($name === 'withoutmiddleware') {
                        // RouteRegistrar passes on only the first argument, a list or one middleware
                        $remove = array_merge($remove, $this->extractMiddlewareArgs(array_slice($current->args, 0, 1)));
                    }
                }
            }

            $add = [...$applied ?? [], ...$can !== null ? [$can] : [], ...$add];
        }

        return ['add' => $add, 'remove' => [...$remove, ...$this->extractGroupExcludedMiddleware($node)]];
    }

    /**
     * The middleware a group's attribute array excludes under 'excluded_middleware', read
     * from the first argument as {@see self::extractGroupMiddleware()} reads 'middleware'.
     *
     * @return list<string>
     */
    private function extractGroupExcludedMiddleware(Node $node): array
    {
        $firstArg = ($node instanceof Node\Expr\StaticCall || $node instanceof Node\Expr\MethodCall) ? ($node->args[0]->value ?? null) : null;
        $firstArg = $firstArg !== null ? BootstrapRouteParser::heldValue($firstArg) : null;
        if (! ($firstArg instanceof Node\Expr\Array_)) {
            return [];
        }

        $excluded = [];
        foreach ($firstArg->items as $item) {
            if ($item instanceof Node\Expr\ArrayItem
                && $item->key instanceof Node\Scalar\String_
                && $item->key->value === 'excluded_middleware') {
                $excluded = array_merge($excluded, $this->extractMiddlewareValue($item->value));
            }
        }

        return $excluded;
    }

    /**
     * Extract the URI prefix this group node contributes, or '' if it sets none.
     *
     * For a group given an attribute array, Route::group(['prefix' => 'admin'], fn) or
     *   $router->group([...], fn):
     *   → parses the config array's 'prefix' key.
     *
     * For MethodCall ->group() chains (e.g. Route::prefix('admin')->group(fn)):
     *   → walks the chain the route parser reads for the call for ->prefix() calls
     *     (the first one found walking outward-in is the last one called, which wins
     *     per Laravel's overwrite semantics), down to a Route::prefix() static root.
     *
     * Non-literal prefix arguments yield '' (best-effort, like route URIs).
     */
    private function extractGroupPrefix(Node $node): string
    {
        if ($node instanceof Node\Expr\StaticCall || $node instanceof Node\Expr\MethodCall) {
            // Route::group(['prefix' => ...], fn) or $router->group([...], fn): look at the first arg
            $firstArg = $node->args[0]->value ?? null;
            $firstArg = $firstArg !== null ? BootstrapRouteParser::heldValue($firstArg) : null;
            if ($firstArg instanceof Node\Expr\Array_) {
                foreach ($firstArg->items as $item) {
                    if (! ($item instanceof Node\Expr\ArrayItem)) {
                        continue;
                    }
                    if ($item->key instanceof Node\Scalar\String_
                        && $item->key->value === 'prefix'
                        && $item->value instanceof Node\Scalar\String_) {
                        return trim($item->value->value, '/');
                    }
                }
            }
        }

        if ($node instanceof Node\Expr\MethodCall) {
            // Walk the chain outward-in: ->prefix, ..., StaticCall Route::X
            foreach ($this->registrarCalls($node) as $current) {
                if ($current->name instanceof Node\Identifier
                    && $current->name->toLowerString() === 'prefix'
                    && ($arg = $current->args[0]->value ?? null) instanceof Node\Scalar\String_) {
                    return trim($arg->value, '/');
                }
            }
        }

        return '';
    }

    /**
     * The controller class this group node names, or null if it names none: the 'controller'
     * key of a group's attribute array, or the last ->controller() call of a ->group() chain
     * (the first one found walking outward-in), a ::class constant or a class name string,
     * or a variable holding one.
     */
    private function extractGroupController(Node $node): ?string
    {
        if ($node instanceof Node\Expr\StaticCall || $node instanceof Node\Expr\MethodCall) {
            $firstArg = $node->args[0]->value ?? null;
            $firstArg = $firstArg !== null ? BootstrapRouteParser::heldValue($firstArg) : null;
            if ($firstArg instanceof Node\Expr\Array_ && ($controller = $this->actionAttribute($firstArg, 'controller')) !== null) {
                return $this->controllerName($controller);
            }
        }

        if ($node instanceof Node\Expr\MethodCall) {
            foreach ($this->registrarCalls($node) as $current) {
                if ($current->name instanceof Node\Identifier && $current->name->toLowerString() === 'controller') {
                    $arg = $current->args[0] ?? null;

                    return $arg instanceof Node\Arg ? $this->controllerName($arg->value) : null;
                }
            }
        }

        return null;
    }

    /**
     * The class a ::class constant or class name string, or a variable holding one, names,
     * without a leading backslash.
     */
    private function controllerName(Node\Expr $value): ?string
    {
        $value = BootstrapRouteParser::heldValue($value);
        if ($value instanceof Node\Expr\ClassConstFetch) {
            $class = $this->resolveClassFqcn($value->class);

            return $class !== null ? ltrim($class, '\\') : null;
        }

        return $value instanceof Node\Scalar\String_ && $value->value !== '' ? ltrim($value->value, '\\') : null;
    }

    /**
     * The value an attribute or action array gives under a string key, the last one when
     * the key repeats, as PHP keeps it, or the value a variable given there holds.
     */
    private function actionAttribute(Node\Expr\Array_ $array, string $key): ?Node\Expr
    {
        $value = null;
        foreach ($array->items as $item) {
            if ($item instanceof Node\Expr\ArrayItem && $item->key instanceof Node\Scalar\String_ && $item->key->value === $key) {
                $value = $item->value;
            }
        }

        return $value !== null ? BootstrapRouteParser::heldValue($value) : null;
    }

    /**
     * The calls before a ->group() call that set its registrar's attributes, outermost first,
     * as the route parser reads them (see BootstrapRouteParser::groupChain()).
     *
     * @return list<Node\Expr\MethodCall|Node\Expr\StaticCall>
     */
    private function registrarCalls(Node\Expr\MethodCall $group): array
    {
        return array_reverse(array_slice($this->routeParser->groupChain($group), 0, -1));
    }

    /**
     * The middleware a group call registering a whole route file applies to the file's routes,
     * read as {@see self::extractGroupMiddleware()} reads a group enclosing them. Null when it
     * cannot be read: a chain that does not start at the Route facade, unless the call is
     * $onRouter, made on the router itself or a registrar it builds (see
     * {@see self::groupOnRouter()}), a call setting an attribute by a name it cannot read, an attribute
     * array it cannot read, or an exclusion it cannot read, which may take out any middleware.
     *
     * @return array{add: list<string>, remove: list<string>}|null
     *
     * @internal An implementation detail of authentication-authorization, outside this package's backward-compatibility promise.
     */
    public function registrationMiddleware(Node\Expr\MethodCall|Node\Expr\StaticCall $group, bool $onRouter = false): ?array
    {
        $chain = $group instanceof Node\Expr\MethodCall ? $this->routeParser->groupChain($group) : [$group];
        $root = $chain[0];
        $facade = $root instanceof Node\Expr\StaticCall && $root->class instanceof Node\Name && $this->isRouteFacade($root->class);
        // Router::group($attributes, $routes) called on the router itself, or
        // RouteRegistrar::group($routes) on a registrar it builds
        $router = $onRouter && $group instanceof Node\Expr\MethodCall && (count($chain) > 1 || count($group->args) > 1);
        // RouteRegistrar::group() takes the routes alone, so an attribute array before them is
        // read as the routes
        if ((! $facade && ! $router) || (count($chain) > 1 && count($group->args) > 1) || ! $this->exclusionsReadable($group)) {
            return null;
        }

        return $this->extractGroupMiddleware($group);
    }

    /**
     * Whether the middleware a group call adds can be read, each of it named in a form
     * {@see self::addedMiddlewareNameReadable()} reads: the arguments of the last
     * ->middleware() call of its chain, which {@see self::extractGroupMiddleware()} reads, and
     * each 'middleware' entry of the attribute array Router::group() is given, an array with
     * no unpacked item and no key it cannot read, as either may set any attribute. Middleware
     * read any other way, such as a config() value, may be auth.
     *
     * @internal An implementation detail of authentication-authorization, outside this package's backward-compatibility promise.
     */
    public function addedMiddlewareReadable(Node\Expr\MethodCall|Node\Expr\StaticCall $group): bool
    {
        $attributes = $group->args[0] ?? null;
        $attributes = $attributes instanceof Node\Arg ? BootstrapRouteParser::heldValue($attributes->value) : null;
        foreach ($attributes instanceof Node\Expr\Array_ ? $attributes->items : [] as $item) {
            if (! $item instanceof Node\Expr\ArrayItem || $item->unpack || ($item->key !== null && ! $item->key instanceof Node\Scalar\String_)) {
                return false;
            }
            if ($item->key instanceof Node\Scalar\String_ && $item->key->value === 'middleware' && ! $this->addedMiddlewareNameReadable($item->value)) {
                return false;
            }
        }

        foreach ($group instanceof Node\Expr\MethodCall ? $this->registrarCalls($group) : [] as $call) {
            if ($call->name instanceof Node\Identifier && $call->name->toLowerString() === 'middleware') {
                foreach ($call->args as $arg) {
                    if (! $arg instanceof Node\Arg || $arg->unpack || ! $this->addedMiddlewareNameReadable($arg->value)) {
                        return false;
                    }
                }

                return true;
            }
        }

        return true;
    }

    /**
     * The RouteRegistrar attribute methods a group's registrar chain may call, lowercase
     * (RouteRegistrar::$allowedAttributes), besides its where*() constraints.
     *
     * @internal An implementation detail of authentication-authorization, outside this package's backward-compatibility promise.
     */
    public const REGISTRAR_CHAIN_METHODS = ['as', 'can', 'controller', 'domain', 'metadata', 'middleware', 'missing', 'name', 'namespace', 'prefix', 'scopebindings', 'where', 'withoutmiddleware', 'withoutscopedbindings'];

    /**
     * Whether every call building a group's registrar, as the route parser reads the chain
     * (see BootstrapRouteParser::groupChain()), from its root on the router to the group()
     * itself, is a RouteRegistrar attribute method or a where*() constraint, so the chain
     * sets nothing but the attributes the analysis reads. Any other name, such as a macro on
     * the router or the registrar, may set any middleware, auth among it.
     *
     * @internal An implementation detail of authentication-authorization, outside this package's backward-compatibility promise.
     */
    public function registrarChainKnown(Node\Expr\MethodCall|Node\Expr\StaticCall $group): bool
    {
        $chain = $group instanceof Node\Expr\MethodCall ? $this->routeParser->groupChain($group) : [$group];
        foreach (array_slice($chain, 0, -1) as $call) {
            $name = $call->name instanceof Node\Identifier ? $call->name->toLowerString() : null;
            if ($name === null || (! in_array($name, self::REGISTRAR_CHAIN_METHODS, true) && ! str_starts_with($name, 'where'))) {
                return false;
            }
        }

        return true;
    }

    /**
     * Whether middleware a group adds is named in a form whose value the analysis knows (see
     * {@see self::middlewareLiteral()}), a variable read as the value the walk knows it holds.
     */
    private function addedMiddlewareNameReadable(Node\Expr $value): bool
    {
        return self::middlewareLiteral($value, function (Node\Expr\Variable $variable): ?Node\Expr {
            $held = BootstrapRouteParser::heldValue($variable);

            return $held !== $variable ? $held : null;
        });
    }

    /**
     * Whether middleware is named in a form whose value the analysis knows: a string, a
     * ::class constant, alone or with a ':parameters' string appended, a Class::using(...)
     * call, a list of these, or a variable $variable gives such a value for. Any other
     * expression, such as another constant, a property or a call, may hold any middleware,
     * auth among it.
     *
     * @param  Closure(Node\Expr\Variable): ?Node\Expr  $variable  The value a variable is known to hold, null when it is not known
     *
     * @internal An implementation detail of authentication-authorization, outside this package's backward-compatibility promise.
     */
    public static function middlewareLiteral(Node\Expr $value, Closure $variable, int $depth = 0): bool
    {
        if ($value instanceof Node\Expr\Variable) {
            $held = $depth < 10 ? $variable($value) : null;

            return $held !== null && self::middlewareLiteral($held, $variable, $depth + 1);
        }

        if ($value instanceof Node\Expr\Array_) {
            foreach ($value->items as $item) {
                if (! $item instanceof Node\Expr\ArrayItem || $item->unpack || $item->byRef || ! self::middlewareLiteral($item->value, $variable, $depth)) {
                    return false;
                }
            }

            return true;
        }

        $classConstant = fn (Node\Expr $expr): bool => $expr instanceof Node\Expr\ClassConstFetch && $expr->class instanceof Node\Name
            && $expr->name instanceof Node\Identifier && $expr->name->toLowerString() === 'class';

        return $value instanceof Node\Scalar\String_
            || $classConstant($value)
            || ($value instanceof Node\Expr\BinaryOp\Concat && $classConstant($value->left)
                && $value->right instanceof Node\Scalar\String_ && str_starts_with($value->right->value, ':'))
            || ($value instanceof Node\Expr\StaticCall && $value->class instanceof Node\Name
                && $value->name instanceof Node\Identifier && $value->name->toLowerString() === 'using');
    }

    /**
     * Whether a group call is made on the router itself, directly or through a chain of
     * RouteRegistrar attribute calls, such as $router->middleware('auth')->group(...): on
     * $router among a route file's own statements, which RouteFileRegistrar::register() sets
     * to the router before requiring the file (the caller tells whether it does), or on the
     * first parameter of the group callback it is a statement of, which Laravel calls with the
     * router; in either case only when the scope leaves the variable as it was (see
     * {@see self::leavesVariable()}), an include in it judged by $harmless.
     *
     * @param  array<Node>  $file  The route file's statements
     * @param  Closure(Node\Expr\Include_, Node\Expr\MethodCall, string, bool): bool  $harmless  Whether an include in the scope leaves the variable as it was, given whether the scope runs in order (see self::runsInOrder())
     *
     * @internal An implementation detail of authentication-authorization, outside this package's backward-compatibility promise.
     */
    public function groupOnRouter(Node\Expr\MethodCall $group, ?Node\FunctionLike $callback, array $file, Closure $harmless): bool
    {
        $receiver = $group->var;
        while ($receiver instanceof Node\Expr\MethodCall) {
            $name = $receiver->name instanceof Node\Identifier ? $receiver->name->toLowerString() : '';
            if (! in_array($name, self::REGISTRAR_ATTRIBUTES, true) && ! str_starts_with($name, 'where')) {
                return false;
            }
            $receiver = $receiver->var;
        }
        if (! $receiver instanceof Node\Expr\Variable || ! is_string($receiver->name)) {
            return false;
        }
        $variable = $receiver->name;
        $scope = $callback === null ? $file : ($callback instanceof Node\Expr\ArrowFunction ? [$callback->expr] : $callback->getStmts() ?? []);
        $ordered = self::runsInOrder($scope);
        $judge = fn (Node\Expr\Include_ $include): bool => $harmless($include, $group, $variable, $ordered);
        if ($callback === null) {
            return $variable === 'router' && $this->leavesVariable($file, $variable, $judge);
        }
        $param = $callback->getParams()[0] ?? null;

        return $param !== null && ! $param->byRef && ! $param->variadic && $param->var instanceof Node\Expr\Variable && $param->var->name === $variable
            && $this->leavesVariable($scope, $variable, $judge);
    }

    /**
     * Whether statements run in the order they are written: none of them, at any depth, is a
     * goto or a label one may jump to.
     *
     * @param  array<Node>  $nodes
     *
     * @internal An implementation detail of authentication-authorization, outside this package's backward-compatibility promise.
     */
    public static function runsInOrder(array $nodes): bool
    {
        return (new NodeFinder)->findFirst($nodes, fn (Node $node): bool => $node instanceof Node\Stmt\Goto_ || $node instanceof Node\Stmt\Label) === null;
    }

    /**
     * Whether a scope leaves a variable as it was: it reads it only to call methods on it or
     * to hand it to a closure by value (see self::variableReads()), and each include in it,
     * which shares the scope, is one $include says leaves it too. Without $include, no
     * include does.
     *
     * @param  array<Node>  $nodes
     * @param  (Closure(Node\Expr\Include_): bool)|null  $include
     *
     * @internal An implementation detail of authentication-authorization, outside this package's backward-compatibility promise.
     */
    public function leavesVariable(array $nodes, string $variable, ?Closure $include = null): bool
    {
        $reads = $this->variableReads($nodes, $include);
        if ($reads === null) {
            return false;
        }
        foreach ($reads[$variable] ?? [] as [, $onlyCalled]) {
            if (! $onlyCalled) {
                return false;
            }
        }

        return true;
    }

    /**
     * Whether a group call's exclusions can be read: each ->withoutMiddleware() call of its
     * chain, as the route parser reads it (see BootstrapRouteParser::groupChain()), is given
     * middleware {@see self::middlewareReadable()} reads, no call sets an attribute by a name
     * it cannot read, and the attribute array of Router::group($attributes, $routes) is one,
     * whose 'excluded_middleware' it reads. Excluded middleware it cannot read may be auth.
     */
    private function exclusionsReadable(Node $group): bool
    {
        if (! $group instanceof Node\Expr\MethodCall && ! $group instanceof Node\Expr\StaticCall) {
            return true;
        }

        $chain = $group instanceof Node\Expr\MethodCall ? $this->routeParser->groupChain($group) : [$group];
        if (! $this->routeExclusionsReadable($chain, null)) {
            return false;
        }

        $attributes = count($group->args) > 1 ? $group->args[0] : null;
        if ($attributes === null) {
            return true;
        }
        $array = $attributes instanceof Node\Arg ? BootstrapRouteParser::heldValue($attributes->value) : null;
        if (! $array instanceof Node\Expr\Array_) {
            return false;
        }
        foreach ($array->items as $item) {
            if ($item instanceof Node\Expr\ArrayItem && $item->key instanceof Node\Scalar\String_
                && $item->key->value === 'excluded_middleware' && ! $this->middlewareReadable($item->value)) {
                return false;
            }
        }

        return true;
    }

    /**
     * Whether the exclusions of a chain of calls and of an action array's
     * 'excluded_middleware' value can be read (see {@see self::exclusionsReadable()}).
     *
     * @param  list<Node\Expr\MethodCall|Node\Expr\StaticCall>  $calls
     */
    private function routeExclusionsReadable(array $calls, ?Node\Expr $actionExcluded): bool
    {
        foreach ($calls as $call) {
            $name = $call->name instanceof Node\Identifier ? $call->name->toLowerString() : 'attribute';
            // attribute('excluded_middleware', ...) names no attribute RouteRegistrar allows
            if (in_array($name, ['attribute', 'excluded_middleware'], true)) {
                return false;
            }
            // withoutMiddleware() applies its first argument alone
            foreach ($name === 'withoutmiddleware' ? array_slice($call->args, 0, 1) : [] as $arg) {
                if (! $arg instanceof Node\Arg || ! $this->middlewareReadable($arg->value)) {
                    return false;
                }
            }
        }

        return $actionExcluded === null || $this->middlewareReadable($actionExcluded);
    }

    /**
     * Read, for each route and group the middleware the file's registration applies reaches,
     * the middleware they would have without it when $withholds says so, given what they
     * exclude and whether they exclude middleware this visitor cannot read.
     *
     * @param  Closure(list<string>, bool): bool  $withholds
     *
     * @internal An implementation detail of authentication-authorization, outside this package's backward-compatibility promise.
     */
    public function withholdRegistration(Closure $withholds): void
    {
        if ($this->baseMiddleware === []) {
            return;
        }

        foreach ($this->collectedRoutes as $index => $route) {
            if ($withholds($route['removed'], $route['opaque_removals'])) {
                $this->collectedRoutes[$index]['middleware'] = $route['unregistered_middleware'];
            }
        }
        foreach ($this->collectedGroups as $index => $group) {
            if ($withholds($group['removed'], $group['opaque_removals'])) {
                $this->collectedGroups[$index]['effective_middleware'] = $group['unregistered_middleware'];
            }
        }
    }

    /**
     * Whether {@see self::extractMiddlewareValue()} reads every middleware a value names.
     */
    private function middlewareReadable(Node\Expr $value): bool
    {
        if ($value instanceof Node\Expr\Variable) {
            $held = BootstrapRouteParser::heldValue($value);

            return $held !== $value && $this->middlewareReadable($held);
        }

        if ($value instanceof Node\Expr\Array_) {
            foreach ($value->items as $item) {
                if (! $item instanceof Node\Expr\ArrayItem || $item->unpack || ! $this->middlewareReadable($item->value)) {
                    return false;
                }
            }

            return true;
        }

        return $value instanceof Node\Scalar\String_
            || ($value instanceof Node\Expr\ClassConstFetch && $value->class instanceof Node\Name)
            || ($value instanceof Node\Expr\BinaryOp\Concat && $value->left instanceof Node\Expr\ClassConstFetch && $value->left->class instanceof Node\Name
                && $value->right instanceof Node\Scalar\String_ && str_starts_with($value->right->value, ':'))
            || ($value instanceof Node\Expr\StaticCall && $value->class instanceof Node\Name
                && $value->name instanceof Node\Identifier && $value->name->toLowerString() === 'using');
    }

    // -------------------------------------------------------------------------
    // Route expression processing
    // -------------------------------------------------------------------------

    /**
     * If the expression (top of a Stmt\Expression, or the value it assigns) registers a route,
     * collect it.
     *
     * Walks the MethodCall chain from the outermost node down to the route verb call,
     * collecting ->middleware() / ->withoutMiddleware() / ->prefix() on the route along the
     * way. The verb is called on the Route facade, or on a registrar (see
     * {@see self::registrarRouteCalls()}), whose attributes the route takes. A resource reads
     * its middleware as PendingResourceRegistration does (see self::resourceMiddleware()),
     * and is collected once per action when some of its actions are given their own.
     *
     * A route assigned to variable $assignedTo is collected only when the scope reads the
     * variable nowhere else, as a later $route->middleware(...) would change it.
     */
    private function processExpression(Node\Expr $expr, ?string $assignedTo = null): void
    {
        // Collect the chain, outermost first, down to the call that registers the route
        $chain = [];
        $current = $expr;
        while ($current instanceof Node\Expr\MethodCall && ! $this->isRouteVerbCall($current)) {
            $chain[] = $current;
            $current = $current->var;
        }

        if ($current instanceof Node\Expr\StaticCall) {
            // Route::post(...), on the Route facade
            if (! ($current->class instanceof Node\Name) || ! $this->isRouteFacade($current->class) || ! $this->isRouteVerbCall($current)) {
                return;
            }
            $registrar = [];
        } elseif ($current instanceof Node\Expr\MethodCall) {
            $registrar = $this->registrarRouteCalls($current);
            if ($registrar === null) {
                return;
            }
        } else {
            return;
        }

        if (! $current->name instanceof Node\Identifier
            || ($assignedTo !== null && count($this->scopeReads()[$assignedTo] ?? []) !== 1)) {
            return;
        }

        // Route::match() takes the verbs it answers first; one whose verbs cannot be read is
        // not known to take any mutating one
        $httpMethods = $current->name->toLowerString() === 'match' ? $this->matchVerbs($current) : [strtoupper($current->name->toString())];
        if ($httpMethods === null) {
            return;
        }

        // Extract URI and handler from the verb call's args
        $ownUri = $this->extractUri($current);
        [$controller, $action, $isClosure] = $this->extractHandler($current);

        // The registrar's attributes: its last middleware() and prefix() calls, as each
        // replaces the last (RouteRegistrar::attribute()), and every withoutMiddleware()
        // call, as RouteRegistrar merges them
        $registrarAdd = [];
        $registrarSetsMiddleware = false;
        $registrarCan = [];
        $directRemove = [];
        $registrarExcludes = false;
        $registrarPrefix = null;
        foreach ($registrar as $call) {
            $name = $call->name instanceof Node\Identifier ? $call->name->toLowerString() : '';
            if ($name === 'middleware') {
                $registrarAdd = $this->extractMiddlewareArgs($call->args);
                $registrarSetsMiddleware = true;
            } elseif ($name === 'can') {
                $registrarCan = [$this->canMiddleware($call)];
            } elseif ($name === 'withoutmiddleware') {
                // RouteRegistrar passes on only the first argument, a list or one middleware
                $directRemove = array_merge($directRemove, $this->extractMiddlewareArgs(array_slice($call->args, 0, 1)));
                $registrarExcludes = true;
            } elseif ($name === 'prefix') {
                $arg = $call->args[0] ?? null;
                $registrarPrefix = $arg instanceof Node\Arg && $arg->value instanceof Node\Scalar\String_ ? trim($arg->value->value, '/') : null;
            }
        }

        // Collect direct middleware and ->prefix() calls from the outer chain.
        // The chain is outermost-first, which for prefixes is framework-true
        // left-to-right order: each later ->prefix() call prepends to the URI.
        $directAdd = [];
        $directPrefixes = [];
        $isResource = in_array($current->name->toLowerString(), ['resource', 'apiresource'], true);
        foreach ($chain as $methodCall) {
            if (! ($methodCall->name instanceof Node\Identifier)) {
                continue;
            }
            $name = $methodCall->name->toLowerString();
            if ($name === 'middleware') {
                $directAdd = array_merge($directAdd, $this->extractMiddlewareArgs($methodCall->args));
            } elseif ($name === 'can') {
                // Route::can() adds can: middleware
                $directAdd[] = $this->canMiddleware($methodCall);
            } elseif ($name === 'withoutmiddleware') {
                // Route::withoutMiddleware() takes one argument, a list or one middleware. On a
                // resource it adds to the options' exclusions, which name only their readable
                // parts (see self::resourceMiddleware())
                $directRemove = array_merge($directRemove, $isResource
                    ? $this->readableResourceMiddlewareArgs(array_slice($methodCall->args, 0, 1))
                    : $this->extractMiddlewareArgs(array_slice($methodCall->args, 0, 1)));
            } elseif ($name === 'prefix'
                && ($arg = $methodCall->args[0]->value ?? null) instanceof Node\Scalar\String_) {
                $directPrefixes[] = trim($arg->value, '/');
            }
        }

        $resource = $isResource
            ? $this->resourceMiddleware($current, $chain, $registrarSetsMiddleware ? $registrarAdd : null, $registrarExcludes)
            : null;
        if ($resource !== null) {
            $directRemove = [...$directRemove, ...$resource['excluded']];
        }

        // The Route constructor applies the registrar's prefix before any ->prefix() call on the route
        if ($registrarPrefix !== null && $registrarPrefix !== '') {
            $directPrefixes[] = $registrarPrefix;
        }

        // The middleware an action array names takes the place of the registrar's, as
        // RouteRegistrar::compileAction() merges the action over its attributes, and the
        // groups' middleware adds to it (Router::mergeWithLastGroup())
        $actionArray = $this->actionArray($current);
        $actionMiddleware = $actionArray !== null ? $this->actionAttribute($actionArray, 'middleware') : null;
        if ($actionMiddleware !== null) {
            $registrarAdd = $this->extractMiddlewareValue($actionMiddleware);
        }
        // So does the can attribute it names, which Route::setAction() reads as can: middleware
        $actionCan = $actionArray !== null ? $this->actionAttribute($actionArray, 'can') : null;
        if ($actionCan !== null) {
            $registrarCan = $this->canAttributeMiddleware($actionCan);
        }

        // The middleware an action array excludes, which Router::resolveMiddleware() drops
        // from every middleware the route gathers: what the route's own withoutMiddleware()
        // sets (Route::withoutMiddleware()), read as one
        $actionExcluded = $actionArray !== null ? $this->actionAttribute($actionArray, 'excluded_middleware') : null;
        $actionRemove = $actionExcluded !== null ? $this->extractMiddlewareValue($actionExcluded) : [];

        [$uri, $matchUris] = $this->composeRouteUris($ownUri, $directPrefixes);

        // What the route would carry without its own exclusions, which may opt it out of auth
        $groupRemoved = array_values(array_unique([...$this->stackRemovals(), ...$actionRemove]));
        // A resource's chained exclusions that cannot be read take no auth away
        $opaque = in_array(true, $this->opaqueStack, true) || ! $this->routeExclusionsReadable($isResource ? $registrar : [...$registrar, ...$chain], $actionExcluded);
        $registration = $this->registrations++;

        // A resource given middleware or exclusions for some of its actions is collected once
        // per action, each with what Laravel gives it
        $actions = $resource === null || ($resource['for'] === [] && $resource['remove'] === [])
            ? [null]
            : ($current->name->toLowerString() === 'resource' ? self::RESOURCE_ACTIONS : self::API_RESOURCE_ACTIONS);
        foreach ($actions as $resourceAction) {
            $forRemove = $resource !== null && $resourceAction !== null ? $resource['remove'][$resourceAction] ?? [] : [];
            // A read action's own exclusions opt it out as a route's withoutMiddleware() does;
            // a write action's only drop its middleware, so one excluding auth is reported
            $ownRemove = in_array($resourceAction, self::RESOURCE_WRITE_ACTIONS, true) ? $directRemove : array_values(array_unique([...$directRemove, ...$forRemove]));

            // Compute effective middleware: inherited from stack → apply direct. Every exclusion,
            // the groups' and the route's own, drops the route's own middleware too
            // (Router::resolveMiddleware())
            $removed = array_values(array_unique([...$this->stackRemovals(), ...$directRemove, ...$actionRemove, ...$forRemove]));
            $own = $resource === null
                ? [...$registrarAdd, ...$registrarCan, ...$directAdd]
                : [...($resourceAction !== null ? $resource['for'][$resourceAction] ?? $resource['middleware'] : $resource['middleware']), ...$registrarCan];
            $effective = array_diff(array_unique([...$this->computeStackMiddleware(), ...$own]), $removed);

            $this->collectedRoutes[] = [
                'uri' => $uri,
                'match_uris' => $matchUris,
                'http_methods' => $httpMethods,
                'controller' => $controller,
                'action' => $action,
                'is_closure' => $isClosure,
                'middleware' => array_values($effective),
                'unregistered_middleware' => array_values(array_diff(array_unique([...$this->computeStackMiddleware(false), ...$own]), $removed)),
                'direct_remove' => $ownRemove,
                'action_remove' => $actionRemove,
                'removed' => $removed,
                'middleware_before_direct' => array_values(array_diff(array_unique([...$this->computeStackMiddleware(), ...$own]), $groupRemoved)),
                'removed_before_direct' => $groupRemoved,
                'opaque_removals' => $opaque,
                'line' => $current->getStartLine(),
                'every_url' => $this->everyUrl,
                'resource_actions' => $resourceAction !== null ? [$resourceAction] : [],
                'registration' => $registration,
            ];
        }
    }

    /**
     * The middleware a resource registration applies, as Laravel 9 to 13 read it: the
     * middleware every action runs, the middleware some actions run in its place, the
     * exclusions some actions add, and the exclusions the options array gives.
     *
     * RouteRegistrar::resource() passes its attributes over the options array (the third
     * argument), so the registrar's last middleware() call takes the place of the options'
     * 'middleware' key, and its withoutMiddleware() calls the place of 'excluded_middleware'.
     * ResourceRegistrar::getResourceAction() applies both. The calls chained after the
     * registration then change them in order, as PendingResourceRegistration does:
     * middleware() replaces the middleware with its one argument and adds it to every action
     * given its own; middlewareFor() gives the listed actions the middleware set so far plus
     * its own; withoutMiddlewareFor() replaces the listed actions' own exclusions, which add
     * to the route's. Each takes one action or a list of them, by position or by parameter
     * name. The options' 'middleware_for' key adds middleware to the actions it lists, as
     * Laravel before 11.38 ignores it; its 'excluded_middleware_for' key is not read, for the
     * same reason, as it may leave auth in place.
     *
     * Middleware that cannot be read, such as a call or a class constant other than ::class,
     * counts as none, as for any route: a middleware(), middlewareFor() or 'middleware_for'
     * value names only its readable parts. A middleware() or middlewareFor() call whose value
     * cannot be read, or is unpacked, adds those parts to what the action ran before rather
     * than replacing it, as the replacement may keep auth.
     *
     * What can take auth away credits it when it cannot be read. An exclusion names only its
     * readable parts, and one that cannot be read does not withhold the middleware the route
     * file's registration applies. A method list with an action that cannot be read, or that
     * is unpacked, credits auth: middlewareFor() adds its middleware to every action, and
     * withoutMiddlewareFor() removes nothing, keeping of each action's earlier exclusions only
     * what it would also exclude. An options array that cannot be followed, such as one built
     * by a call, unpacking another, or held in a variable written again after its literal, or
     * a 'middleware' key that cannot be read, is read as running auth, under
     * self::UNREAD_MIDDLEWARE, unless the registrar sets the middleware. A value held in a
     * variable is read as the value the route parser's walk gives it (see
     * AuthenticationAnalyzer::registersOffTheFacade()).
     *
     * @param  list<Node\Expr\MethodCall>  $chain  The calls chained after the registration, outermost first
     * @param  list<string>|null  $registrarMiddleware  The registrar's middleware, null when it sets none
     * @param  bool  $registrarExcludes  Whether the registrar excludes middleware, in place of the options
     * @return array{middleware: list<string>, for: array<string, list<string>>, remove: array<string, list<string>>, excluded: list<string>}
     */
    private function resourceMiddleware(Node\Expr\MethodCall|Node\Expr\StaticCall $registration, array $chain, ?array $registrarMiddleware, bool $registrarExcludes): array
    {
        $optionsArg = $this->callArgument($registration, 'options', 2);
        $options = $optionsArg !== null ? BootstrapRouteParser::heldValue($optionsArg->value) : null;
        $options = $options instanceof Node\Expr\Array_ && $this->resourceOptionsReadable($optionsArg, $options) ? $options : null;

        // Options given but not read, or perhaps unpacked from an argument
        $optionsUnread = $options === null && ($optionsArg !== null
            || array_filter($registration->args, fn (Node $arg): bool => $arg instanceof Node\Arg && $arg->unpack) !== []);

        $optionMiddleware = $options !== null ? $this->actionAttribute($options, 'middleware') : null;
        $middleware = $registrarMiddleware ?? match (true) {
            // Options that cannot be read, or a middleware key that cannot, take no auth away
            $optionsUnread,
            $optionMiddleware !== null && ! $this->resourceMiddlewareReadable($optionMiddleware) => [self::UNREAD_MIDDLEWARE],
            $optionMiddleware !== null => $this->extractMiddlewareValue($optionMiddleware),
            default => [],
        };

        $optionExcluded = ! $registrarExcludes && $options !== null ? $this->actionAttribute($options, 'excluded_middleware') : null;
        $excluded = $optionExcluded !== null ? $this->readableResourceMiddleware($optionExcluded) : [];

        // Laravel before 11.38 ignores the options' middleware_for, leaving an action the
        // middleware every action runs, so the key is read as adding to it
        $for = [];
        $optionFor = $options !== null ? BootstrapRouteParser::heldValue($this->actionAttribute($options, 'middleware_for') ?? new Node\Expr\Array_) : null;
        foreach ($optionFor instanceof Node\Expr\Array_ ? $optionFor->items : [] as $item) {
            if ($item instanceof Node\Expr\ArrayItem && $item->key instanceof Node\Scalar\String_) {
                $for[$item->key->value] = [...$middleware, ...$this->readableResourceMiddleware($item->value)];
            }
        }

        $remove = [];
        foreach (array_reverse($chain) as $call) {
            $name = $call->name instanceof Node\Identifier ? $call->name->toLowerString() : '';
            if ($name === 'middleware') {
                // Middleware that cannot be read, or unpacked, adds what can be read to the
                // middleware so far rather than replacing it, so it takes no auth away
                $arg = $this->callArgument($call, 'middleware', 0);
                // A literal null wraps to no middleware (Arr::wrap()), replacing it as [] does
                $null = $arg !== null && $arg->value instanceof Node\Expr\ConstFetch && $arg->value->name->toLowerString() === 'null';
                $readable = $null || ($arg !== null && $this->resourceMiddlewareReadable($arg->value));
                $added = $null ? [] : ($readable && $arg !== null ? $this->extractMiddlewareValue($arg->value) : $this->readableResourceMiddlewareArgs($call->args));
                $middleware = $readable ? $added : [...$middleware, ...$added];
                foreach ($for as $method => $names) {
                    $for[$method] = [...$names, ...$added];
                }

                continue;
            }
            if ($name !== 'middlewarefor' && $name !== 'withoutmiddlewarefor') {
                continue;
            }

            $methods = $this->callArgument($call, 'methods', 0);
            $arg = $this->callArgument($call, 'middleware', 1);
            $readable = $arg !== null && $this->resourceMiddlewareReadable($arg->value);
            // Middleware that is unpacked is read from every argument after the method list,
            // or from every argument when the list is unpacked too
            $names = $arg !== null ? $this->readableResourceMiddleware($arg->value) : $this->readableResourceMiddlewareArgs(array_slice($call->args, $methods !== null ? 1 : 0));
            $listed = $methods !== null ? $this->resourceMethodNames($methods->value) : [null];

            if (in_array(null, $listed, true)) {
                // A method list that cannot be read credits auth: middlewareFor() adds its
                // middleware to every action, and withoutMiddlewareFor() removes nothing,
                // keeping of an action's earlier exclusions, which it may replace, only what
                // it would exclude too
                if ($name === 'middlewarefor') {
                    foreach (self::RESOURCE_ACTIONS as $method) {
                        $for[$method] = [...$for[$method] ?? [], ...$middleware, ...$names];
                    }
                } else {
                    foreach ($remove as $method => $earlier) {
                        $remove[$method] = $readable ? array_values(array_intersect($earlier, $names)) : [];
                    }
                }

                continue;
            }

            foreach ($listed as $method) {
                if ($name === 'middlewarefor') {
                    // Middleware that cannot be read keeps what the action ran before
                    $for[$method] = $readable ? [...$middleware, ...$names] : [...$for[$method] ?? [], ...$middleware, ...$names];

                    continue;
                }

                $remove[$method] = $names;
            }
        }

        return [
            'middleware' => $middleware,
            'for' => $for,
            'remove' => $remove,
            'excluded' => $excluded,
        ];
    }

    /**
     * Whether a resource's options array can be read: it unpacks no other array, and a
     * variable holding it is written at most once in its scope, by the assignment the route
     * parser's walk reads; reading it, such as for another resource, does not change it.
     */
    private function resourceOptionsReadable(Node\Arg $arg, Node\Expr\Array_ $options): bool
    {
        foreach ($options->items as $item) {
            if ($item instanceof Node\Expr\ArrayItem && $item->unpack) {
                return false;
            }
        }

        if (! $arg->value instanceof Node\Expr\Variable) {
            return true;
        }

        $writes = is_string($arg->value->name) ? $this->variableWrites($arg->value->name) : null;

        return $writes !== null && $writes <= 1;
    }

    /**
     * How many times the scope being visited writes a variable (see self::scopeWrites()).
     * Null when the scope may write variables it does not name (see self::variableReads()).
     * Each scope is searched once, for every variable it writes.
     */
    private function variableWrites(string $name): ?int
    {
        if ($this->scopeReads() === null) {
            return null;
        }

        $function = end($this->functionStack) ?: null;
        $key = $function !== null ? spl_object_id($function) : 0;
        $this->scopeWrites[$key] ??= self::scopeWrites($function !== null ? $function->getStmts() ?? [] : $this->fileNodes);

        return $this->scopeWrites[$key][$name] ?? 0;
    }

    /**
     * How many times one function scope writes each variable: assigns it or an element or
     * property of it, in any form of assignment or destructuring, binds it by reference,
     * imports it by reference into a closure, unsets it or iterates into it. A function,
     * closure, arrow function or class declared in the scope has a scope of its own, so its
     * body is not searched; a closure's imports are read in this one.
     *
     * @param  array<Node>  $nodes  The scope's statements
     * @return array<string, int>
     *
     * @internal An implementation detail of authentication-authorization, outside this package's backward-compatibility promise.
     */
    public static function scopeWrites(array $nodes): array
    {
        $writes = [];
        foreach (self::scopeNodes($nodes) as $node) {
            $targets = match (true) {
                $node instanceof Node\Expr\Assign, $node instanceof Node\Expr\AssignOp => [$node->var],
                $node instanceof Node\Expr\AssignRef => [$node->var, $node->expr],
                $node instanceof Node\Expr\PreInc, $node instanceof Node\Expr\PreDec, $node instanceof Node\Expr\PostInc, $node instanceof Node\Expr\PostDec => [$node->var],
                $node instanceof Node\ClosureUse => $node->byRef ? [$node->var] : [],
                $node instanceof Node\Stmt\Unset_ => $node->vars,
                $node instanceof Node\Stmt\Foreach_ => [$node->valueVar, $node->keyVar],
                default => [],
            };
            $written = [];
            foreach ($targets as $target) {
                foreach (self::writtenVariables($target) as $variable) {
                    $written[$variable] = true;
                }
            }
            foreach (array_keys($written) as $variable) {
                $writes[$variable] = ($writes[$variable] ?? 0) + 1;
            }
        }

        return $writes;
    }

    /**
     * The nodes of one function scope: its statements and everything within them, but the
     * body of a function, closure, arrow function or class declared there, each a scope of
     * its own. A closure's imports belong to this scope and are kept.
     *
     * @param  array<Node>  $nodes  The scope's statements
     * @return list<Node>
     *
     * @internal An implementation detail of authentication-authorization, outside this package's backward-compatibility promise.
     */
    public static function scopeNodes(array $nodes): array
    {
        $found = [];
        $pending = array_reverse($nodes);
        while ($pending !== []) {
            $node = array_pop($pending);
            $found[] = $node;
            if ($node instanceof Node\Expr\Closure) {
                array_push($pending, ...array_reverse($node->uses));

                continue;
            }
            if ($node instanceof Node\Expr\ArrowFunction || $node instanceof Node\Stmt\Function_
                || $node instanceof Node\Stmt\ClassLike || $node instanceof Node\Stmt\ClassMethod) {
                continue;
            }
            $children = [];
            foreach ($node->getSubNodeNames() as $name) {
                foreach (is_array($node->{$name}) ? $node->{$name} : [$node->{$name}] as $child) {
                    if ($child instanceof Node) {
                        $children[] = $child;
                    }
                }
            }
            array_push($pending, ...array_reverse($children));
        }

        return $found;
    }

    /**
     * The names of the variables a write target writes: the variable at the root of an
     * element or property fetch, or each one a list or array destructures into.
     *
     * @return list<string>
     */
    private static function writtenVariables(?Node $target): array
    {
        if ($target instanceof Node\Expr\List_ || $target instanceof Node\Expr\Array_) {
            $names = [];
            foreach ($target->items as $item) {
                if ($item instanceof Node\Expr\ArrayItem) {
                    $names = [...$names, ...self::writtenVariables($item->value)];
                }
            }

            return $names;
        }
        while ($target instanceof Node\Expr\ArrayDimFetch || $target instanceof Node\Expr\PropertyFetch || $target instanceof Node\Expr\NullsafePropertyFetch) {
            $target = $target->var;
        }

        return $target instanceof Node\Expr\Variable && is_string($target->name) ? [$target->name] : [];
    }

    /**
     * The middleware a resource's middleware value names that can be read: each item of a
     * list, or the value itself, a variable read as the value the route parser's walk gives
     * it. A part that cannot be read, such as a call or a class constant other than ::class,
     * names none, so it is never read as the class the constant is on.
     *
     * @return list<string>
     */
    private function readableResourceMiddleware(Node\Expr $value): array
    {
        $held = BootstrapRouteParser::heldValue($value);
        if (! $held instanceof Node\Expr\Array_) {
            return $this->resourceMiddlewareReadable($value) ? $this->extractMiddlewareValue($value) : [];
        }

        $names = [];
        foreach ($held->items as $item) {
            if ($item instanceof Node\Expr\ArrayItem && ! $item->unpack) {
                $names = [...$names, ...$this->readableResourceMiddleware($item->value)];
            }
        }

        return $names;
    }

    /**
     * The middleware a resource call's arguments name that can be read (see
     * self::readableResourceMiddleware()), an unpacked argument read as the list it unpacks.
     *
     * @param  array<Node>  $args
     * @return list<string>
     */
    private function readableResourceMiddlewareArgs(array $args): array
    {
        $names = [];
        foreach ($args as $arg) {
            if ($arg instanceof Node\Arg) {
                $names = [...$names, ...$this->readableResourceMiddleware($arg->value)];
            }
        }

        return $names;
    }

    /**
     * Whether a resource's middleware can be read, as self::middlewareReadable() reads it,
     * with no class constant other than ::class anywhere in it outside a using() call's
     * arguments, such as one a guard is appended to, as the visitor does not know its value.
     */
    private function resourceMiddlewareReadable(Node\Expr $value): bool
    {
        if (! $this->middlewareReadable($value)) {
            return false;
        }

        $value = BootstrapRouteParser::heldValue($value);
        if ($value instanceof Node\Expr\Array_) {
            foreach ($value->items as $item) {
                if ($item instanceof Node\Expr\ArrayItem && ! $this->resourceMiddlewareReadable($item->value)) {
                    return false;
                }
            }

            return true;
        }

        return ! self::holdsUnknownConstant($value);
    }

    /**
     * Whether a node holds a class constant other than ::class, which the visitor does not
     * know the value of. The arguments of a Class::using(...) call are not searched, as the
     * call is read as naming its class whatever they are (see self::extractMiddlewareValue()).
     */
    private static function holdsUnknownConstant(Node $node): bool
    {
        if ($node instanceof Node\Expr\ClassConstFetch) {
            return ! ($node->name instanceof Node\Identifier && $node->name->toLowerString() === 'class');
        }
        if ($node instanceof Node\Expr\StaticCall && $node->class instanceof Node\Name
            && $node->name instanceof Node\Identifier && $node->name->toLowerString() === 'using') {
            return false;
        }

        foreach ($node->getSubNodeNames() as $name) {
            $children = $node->{$name};
            foreach (is_array($children) ? $children : [$children] as $child) {
                if ($child instanceof Node && self::holdsUnknownConstant($child)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * The argument a call passes a parameter, by its name or, when not named, by its
     * position. Null when it passes none, or an unpacked argument at or before that
     * position may hold it.
     */
    private function callArgument(Node\Expr\MethodCall|Node\Expr\StaticCall $call, string $name, int $position): ?Node\Arg
    {
        foreach ($call->args as $index => $arg) {
            if (! $arg instanceof Node\Arg) {
                continue;
            }
            if ($arg->unpack) {
                if ($index <= $position) {
                    return null;
                }

                continue;
            }
            if ($arg->name !== null ? $arg->name->toLowerString() === strtolower($name) : $index === $position) {
                return $arg;
            }
        }

        return null;
    }

    /**
     * The resource actions a middlewareFor() or withoutMiddlewareFor() argument names, as
     * Arr::wrap() reads it: each item of an array, or the value itself, a variable read as the
     * value the route parser's walk gives it, when the walk runs. Null stands for one that
     * cannot be read.
     *
     * @return list<string|null>
     */
    private function resourceMethodNames(Node\Expr $value): array
    {
        $value = BootstrapRouteParser::heldValue($value);
        $items = [];
        if ($value instanceof Node\Expr\Array_) {
            foreach ($value->items as $item) {
                if ($item instanceof Node\Expr\ArrayItem) {
                    $items[] = BootstrapRouteParser::heldValue($item->value);
                }
            }
        } else {
            $items[] = $value;
        }

        return array_map(fn (Node\Expr $item): ?string => $item instanceof Node\Scalar\String_ ? $item->value : null, $items);
    }

    /**
     * Whether a call is named for a route verb this visitor reads (see {@see self::ROUTE_VERBS}).
     */
    private function isRouteVerbCall(Node\Expr\MethodCall|Node\Expr\StaticCall $call): bool
    {
        return $call->name instanceof Node\Identifier && in_array($call->name->toLowerString(), self::ROUTE_VERBS, true);
    }

    /**
     * The verbs a Route::match() call answers, uppercase, as Router::match() reads its first
     * argument: one verb or a list of them, a variable holding either read as its value. Null
     * when one cannot be read, or none is given.
     *
     * @return non-empty-list<string>|null
     */
    private function matchVerbs(Node\Expr\MethodCall|Node\Expr\StaticCall $call): ?array
    {
        $value = $call->args[0]->value ?? null;
        $value = $value instanceof Node\Expr ? BootstrapRouteParser::heldValue($value) : null;
        $items = $value instanceof Node\Expr\Array_ ? $value->items : [$value];

        $verbs = [];
        foreach ($items as $item) {
            $verb = $item instanceof Node\Expr\ArrayItem && ! $item->unpack ? BootstrapRouteParser::heldValue($item->value) : $item;
            if (! $verb instanceof Node\Scalar\String_) {
                return null;
            }
            $verbs[] = strtoupper($verb->value);
        }

        return $verbs !== [] ? array_values(array_unique($verbs)) : null;
    }

    /**
     * The position of a route verb call's action argument: the third for Route::match(),
     * which takes its verbs before the URI, the second for the others.
     */
    public static function actionPosition(Node\Expr\MethodCall|Node\Expr\StaticCall $call): int
    {
        return $call->name instanceof Node\Identifier && $call->name->toLowerString() === 'match' ? 2 : 1;
    }

    /**
     * The calls that set the attributes of the registrar a route verb is called on, root
     * first, as the route parser reads the chain (see BootstrapRouteParser::groupChain()),
     * following a variable that holds a registrar to the calls that built it. Null when the
     * receiver is not known to be the router or a registrar it hands back: the chain must
     * start at the Route facade, or at a variable that holds the router where it is read (see
     * {@see self::functionRouters()}), and set only registrar attributes on the way.
     *
     * @return list<Node\Expr\MethodCall|Node\Expr\StaticCall>|null
     */
    private function registrarRouteCalls(Node\Expr\MethodCall $verb): ?array
    {
        $chain = $this->routeParser->groupChain($verb);
        $registrar = array_slice($chain, 0, -1);
        foreach ($registrar as $call) {
            if (! $call->name instanceof Node\Identifier || in_array($call->name->toLowerString(), [...self::ROUTE_VERBS, 'group'], true)) {
                return null;
            }
        }

        // A registrar a closure imports, directly or through the arrow functions inside it,
        // registers its routes only when the closure runs, which is known only for the
        // callbacks of route groups, all the way out. One the closure assigns is its own
        $receiver = $verb;
        while ($receiver instanceof Node\Expr\MethodCall) {
            $receiver = $receiver->var;
        }
        if ($receiver instanceof Node\Expr\Variable && is_string($receiver->name) && $this->importedRegistrar($receiver->name) && ! $this->runsAsGroupCallbacks()) {
            return null;
        }

        $root = $chain[0];
        if ($root instanceof Node\Expr\StaticCall) {
            return $root->class instanceof Node\Name && $this->isRouteFacade($root->class) ? $registrar : null;
        }

        $routers = end($this->routerStack);

        return $root->var instanceof Node\Expr\Variable && is_string($root->var->name) && isset(($routers ?: [])[$root->var->name])
            ? $registrar
            : null;
    }

    /**
     * Whether the variable $name read where the visitor is comes from a closure's use(): the
     * innermost enclosing function that is not an arrow function taking it as a parameter,
     * as an arrow function reads the variables of the scope around it, imports it, and
     * assigns it nowhere.
     */
    private function importedRegistrar(string $name): bool
    {
        foreach (array_reverse($this->functionStack) as $function) {
            if ($function instanceof Node\Expr\ArrowFunction) {
                foreach ($function->getParams() as $param) {
                    if ($param->var instanceof Node\Expr\Variable && $param->var->name === $name) {
                        return false;
                    }
                }

                continue;
            }
            if (! $function instanceof Node\Expr\Closure) {
                return false;
            }
            foreach ($function->uses as $use) {
                if ($use->var->name === $name) {
                    return (new NodeFinder)->findFirst($function->getStmts(), fn (Node $node): bool => ($node instanceof Node\Expr\Assign || $node instanceof Node\Expr\AssignRef)
                        && $node->var instanceof Node\Expr\Variable && $node->var->name === $name) === null;
                }
            }

            return false;
        }

        return false;
    }

    /**
     * Whether every function enclosing the node being visited is a route group's callback,
     * which Router::loadRoutes() calls when the group is registered.
     */
    private function runsAsGroupCallbacks(): bool
    {
        foreach ($this->functionStack as $function) {
            if (! isset($this->groupCallbacks[spl_object_id($function)])) {
                return false;
            }
        }

        return true;
    }

    // -------------------------------------------------------------------------
    // Handler / URI extraction
    // -------------------------------------------------------------------------

    /**
     * Extract the URI string from a route verb call's URI argument, the one before its action
     * (see {@see self::actionPosition()}).
     */
    private function extractUri(Node\Expr\MethodCall|Node\Expr\StaticCall $call): string
    {
        $uriArg = $call->args[self::actionPosition($call) - 1]->value ?? null;
        if ($uriArg instanceof Node\Scalar\String_) {
            return $uriArg->value;
        }

        return '';
    }

    /**
     * Compose the route's real URI and its public-route matching candidates from
     * the file-level base prefixes, enclosing group prefixes, direct ->prefix()
     * calls, and the route's own declared segment.
     *
     * One candidate list per file-level base prefix, as the route is served at one URL
     * per registration of its file. Candidates are [full real path, AST-visible
     * composition, own segment]: patterns written against partial paths keep working.
     *
     * @param  list<string>  $directPrefixes
     * @return array{string, list<list<string>>} [full URI of the first registration, match candidates per URL]
     */
    private function composeRouteUris(string $ownUri, array $directPrefixes): array
    {
        if ($ownUri === '') {
            // Unresolvable route URI — don't fabricate a path from prefixes alone.
            return ['', [['']]];
        }

        $groupSegments = array_values(array_filter($this->prefixStack, static fn (string $p): bool => $p !== ''));

        $visible = $directPrefixes === [] && $groupSegments === []
            ? $ownUri
            : $this->joinUriSegments(array_merge($directPrefixes, $groupSegments, [$ownUri]));

        // Direct ->prefix() calls prepend in front of the already-prefixed URI,
        // so the framework-true order is direct/base/groups/own.
        $full = fn (string $basePrefix): string => $basePrefix === ''
            ? $visible
            : $this->joinUriSegments(array_merge($directPrefixes, [$basePrefix], $groupSegments, [$ownUri]));

        return [
            $full($this->basePrefixes[0]),
            array_map(fn (string $basePrefix): array => array_values(array_unique([$full($basePrefix), $visible, $ownUri])), $this->basePrefixes),
        ];
    }

    /**
     * Join URI segments with '/', trimming slashes and dropping empty segments,
     * so a '/' root route composes to just its prefixes (matching Laravel's
     * RouteGroup::formatPrefix behaviour).
     *
     * @param  list<string>  $segments
     */
    private function joinUriSegments(array $segments): string
    {
        $parts = [];
        foreach ($segments as $segment) {
            $trimmed = trim($segment, '/');
            if ($trimmed !== '') {
                $parts[] = $trimmed;
            }
        }

        return implode('/', $parts);
    }

    /**
     * Extract controller FQCN, action, and closure flag from the route handler argument.
     *
     * Supports:
     *   [Controller::class, 'method']  — array tuple
     *   Controller::class              — invokable (action = '__invoke')
     *   'Controller@method'            — legacy string, or Controller::class.'@method'
     *   'method'                       — a method of the controller the enclosing groups name
     *   Closure / ArrowFunction        — closure route
     *   ['uses' => ..., ...]           — an action array, read as the controller its 'uses'
     *                                    key gives
     *   a variable holding any of these, or a class or method in a tuple, or a class
     *                                    before '@method'
     *
     * @return array{0: string|null, 1: string|null, 2: bool} [controller, action, isClosure]
     */
    private function extractHandler(Node\Expr\MethodCall|Node\Expr\StaticCall $call): array
    {
        $position = self::actionPosition($call);
        if (count($call->args) <= $position) {
            return [null, null, false];
        }

        $given = $call->args[$position]->value ?? null;
        $handlerArg = $given instanceof Node\Expr ? BootstrapRouteParser::heldValue($given) : null;

        // A closure a variable holds has no controller and keeps the route message of a
        // handler that cannot be read, as the variable was reported before its value was
        // read and the message is baseline-hashed
        if (($handlerArg instanceof Node\Expr\Closure || $handlerArg instanceof Node\Expr\ArrowFunction) && $handlerArg !== $given) {
            return [null, null, false];
        }

        // An action array's 'uses' handler; one whose handler is a closure, under 'uses' or
        // listed without a key, has no controller and keeps the route message of any other
        // array action, as the message is baseline-hashed
        $action = $this->actionArray($call);
        if ($action !== null) {
            $handlerArg = $this->actionAttribute($action, 'uses');
            if ($handlerArg instanceof Node\Expr\Closure || $handlerArg instanceof Node\Expr\ArrowFunction) {
                return [null, null, false];
            }
        }

        // Closure or ArrowFunction
        if ($handlerArg instanceof Node\Expr\Closure
            || $handlerArg instanceof Node\Expr\ArrowFunction) {
            return [null, null, true];
        }

        // [Controller::class, 'method'], or a fully qualified class name string in place of
        // the constant: Laravel puts no namespace before a tuple's class, so a short name,
        // with a leading backslash or without, names no controller
        if ($handlerArg instanceof Node\Expr\Array_
            && count($handlerArg->items) >= 2) {
            $classItem = $handlerArg->items[0];
            $methodItem = $handlerArg->items[1];
            $controller = null;
            if ($classItem instanceof Node\Expr\ArrayItem) {
                $class = BootstrapRouteParser::heldValue($classItem->value);
                $controller = $class instanceof Node\Scalar\String_ && ! str_contains(ltrim($class->value, '\\'), '\\') ? null : $this->controllerName($class);
            }
            $method = $methodItem instanceof Node\Expr\ArrayItem ? BootstrapRouteParser::heldValue($methodItem->value) : null;
            if ($controller !== null && $method instanceof Node\Scalar\String_) {
                return [$controller, $method->value, false];
            }
        }

        // Controller::class (invokable)
        if ($handlerArg instanceof Node\Expr\ClassConstFetch) {
            $controller = $this->resolveClassFqcn($handlerArg->class);

            return [$controller, '__invoke', false];
        }

        // Controller::class.'@method', or a variable holding the class
        $concatenated = $handlerArg instanceof Node\Expr\BinaryOp\Concat ? BootstrapRouteParser::heldValue($handlerArg->left) : null;
        if ($handlerArg instanceof Node\Expr\BinaryOp\Concat
            && $concatenated instanceof Node\Expr\ClassConstFetch
            && $handlerArg->right instanceof Node\Scalar\String_
            && str_starts_with($handlerArg->right->value, '@')) {
            return [$this->resolveClassFqcn($concatenated->class), substr($handlerArg->right->value, 1), false];
        }

        // 'Controller@method' or 'Controller' (legacy string)
        if ($handlerArg instanceof Node\Scalar\String_) {
            $value = $handlerArg->value;
            if (str_contains($value, '@')) {
                [$class, $method] = explode('@', $value, 2);

                return [$class, $method, false];
            }

            // A bare method of the controller the enclosing groups name, which
            // Router::prependGroupController() puts before it; a class name stays one, and
            // so does a resource's controller, which ResourceRegistrar registers itself
            $groupController = $this->groupController();
            if ($groupController !== null && ! str_contains($value, '\\')
                && $call->name instanceof Node\Identifier && ! in_array($call->name->toLowerString(), ['resource', 'apiresource'], true)) {
                return [$groupController, $value, false];
            }

            return [$value, '__invoke', false];
        }

        return [null, null, false];
    }

    /**
     * The action array a route verb call is given in place of a handler: an array, or a
     * variable holding one, with a string key, such as 'uses' or 'middleware'.
     */
    private function actionArray(Node\Expr\MethodCall|Node\Expr\StaticCall $call): ?Node\Expr\Array_
    {
        $value = $call->args[self::actionPosition($call)]->value ?? null;
        $value = $value instanceof Node\Expr ? BootstrapRouteParser::heldValue($value) : null;
        if (! $value instanceof Node\Expr\Array_) {
            return null;
        }

        foreach ($value->items as $item) {
            if ($item instanceof Node\Expr\ArrayItem && $item->key instanceof Node\Scalar\String_) {
                return $value;
            }
        }

        return null;
    }

    /**
     * The controller the innermost enclosing group naming one names (RouteGroup::merge()
     * keeps an inner group's controller over an outer one's).
     */
    private function groupController(): ?string
    {
        foreach (array_reverse($this->controllerStack) as $controller) {
            if ($controller !== null) {
                return $controller;
            }
        }

        return null;
    }

    /**
     * Resolve a class Name node to a FQCN string using NameResolver's 'resolvedName' attribute.
     */
    private function resolveClassFqcn(Node\Name|Node\Expr $nameNode): ?string
    {
        if (! ($nameNode instanceof Node\Name)) {
            return null;
        }

        $resolvedName = $nameNode->getAttribute('resolvedName');
        if ($resolvedName instanceof Node\Name\FullyQualified) {
            return $resolvedName->toString();
        }

        return $nameNode->toString();
    }

    // -------------------------------------------------------------------------
    // Middleware extraction helpers
    // -------------------------------------------------------------------------

    /**
     * Extract middleware strings from a ->middleware() or ->withoutMiddleware() arg list.
     *
     * Handles:
     *   ->middleware('auth')
     *   ->middleware(['auth', 'verified'])
     *   ->middleware(SomeClass::class)
     *
     * @param  array<Node>  $args  Raw argument list; only plain Args carry a value.
     * @return list<string>
     */
    private function extractMiddlewareArgs(array $args): array
    {
        $middleware = [];

        foreach ($args as $arg) {
            if (! ($arg instanceof Node\Arg)) {
                continue;
            }

            $middleware = array_merge($middleware, $this->extractMiddlewareValue($arg->value));
        }

        return $middleware;
    }

    /**
     * Extract middleware strings from a value node (String_, Array_, or ClassConstFetch), or a
     * variable holding one.
     *
     * @return list<string>
     */
    private function extractMiddlewareValue(Node\Expr $value): array
    {
        // A variable read as the value the route parser's walk knows it holds here
        if ($value instanceof Node\Expr\Variable && ($held = BootstrapRouteParser::heldValue($value)) !== $value) {
            return $this->extractMiddlewareValue($held);
        }

        // Single string: 'auth'
        if ($value instanceof Node\Scalar\String_) {
            return [$value->value];
        }

        // Array: ['auth', 'verified']  or  [SomeClass::class, 'throttle:60']
        if ($value instanceof Node\Expr\Array_) {
            $result = [];
            foreach ($value->items as $item) {
                if (! ($item instanceof Node\Expr\ArrayItem)) {
                    continue;
                }
                $result = array_merge($result, $this->extractMiddlewareValue($item->value));
            }

            return $result;
        }

        // ClassConstFetch: SomeClass::class
        if ($value instanceof Node\Expr\ClassConstFetch) {
            $fqcn = $this->resolveClassFqcn($value->class);
            if ($fqcn !== null) {
                return [$fqcn];
            }
        }

        // SomeClass::class.':guard', the class with its parameters
        if ($value instanceof Node\Expr\BinaryOp\Concat
            && $value->left instanceof Node\Expr\ClassConstFetch
            && $value->right instanceof Node\Scalar\String_
            && str_starts_with($value->right->value, ':')) {
            $fqcn = $this->resolveClassFqcn($value->left->class);

            return $fqcn !== null ? [$fqcn.$value->right->value] : [];
        }

        // SomeClass::using('guard'), which middleware such as Authenticate and
        // ThrottleRequests define to give the class name with its parameters
        if ($value instanceof Node\Expr\StaticCall
            && $value->name instanceof Node\Identifier
            && $value->name->toLowerString() === 'using'
            && ($fqcn = $this->resolveClassFqcn($value->class)) !== null) {
            $parameters = [];
            foreach ($value->args as $arg) {
                if ($arg instanceof Node\Arg && $arg->value instanceof Node\Scalar\String_) {
                    $parameters[] = $arg->value->value;
                }
            }

            return [$fqcn.':'.implode(',', $parameters)];
        }

        return [];
    }

    /**
     * The can: middleware a can() call adds, as Route::can() and RouteRegistrar's can
     * attribute do: its literal string arguments joined, or can:* when they cannot be read,
     * as any can: middleware is read as authorization.
     */
    private function canMiddleware(Node\Expr\MethodCall|Node\Expr\StaticCall $call): string
    {
        $abilities = [];
        foreach ($call->args as $arg) {
            if (! $arg instanceof Node\Arg || ! $arg->value instanceof Node\Scalar\String_) {
                return 'can:*';
            }
            $abilities[] = $arg->value->value;
        }

        return $abilities === [] ? 'can:*' : 'can:'.implode(',', $abilities);
    }

    /**
     * The can: middleware a 'can' group attribute or action key gives, as Route::setAction()
     * reads it: one per entry of a list, each entry a list of an ability and its models, as
     * RouteRegistrar's can attribute stores it, read as can:* when it is anything else, as any
     * can: middleware is read as authorization. None for an empty list, or anything but a
     * list, which Laravel cannot read, nor before Laravel 11, whose Route::setAction() does
     * not read it.
     *
     * @return list<string>
     */
    private function canAttributeMiddleware(Node\Expr $value): array
    {
        $value = BootstrapRouteParser::heldValue($value);
        if (! $this->readsCanAttribute || ! $value instanceof Node\Expr\Array_) {
            return [];
        }

        $middleware = [];
        foreach ($value->items as $item) {
            // An unpacked list may be empty
            if (! $item instanceof Node\Expr\ArrayItem || $item->unpack) {
                continue;
            }
            $entry = BootstrapRouteParser::heldValue($item->value);
            $ability = $entry instanceof Node\Expr\Array_ && ($entry->items[0] ?? null) instanceof Node\Expr\ArrayItem ? $entry->items[0]->value : null;
            $models = $entry instanceof Node\Expr\Array_ && ($entry->items[1] ?? null) instanceof Node\Expr\ArrayItem ? $entry->items[1]->value : null;
            $middleware[] = $ability instanceof Node\Scalar\String_ && ($models === null || $models instanceof Node\Scalar\String_)
                ? 'can:'.$ability->value.($models instanceof Node\Scalar\String_ ? ','.$models->value : '')
                : 'can:*';
        }

        return $middleware;
    }

    // -------------------------------------------------------------------------
    // Stack helpers
    // -------------------------------------------------------------------------

    /**
     * Compute the effective middleware set from the current stack (without any direct overrides).
     *
     * Every layer's removals apply to every layer's additions, outer or inner: a route's
     * excluded middleware accumulates across its groups (RouteGroup::merge()), and
     * Router::resolveMiddleware() drops it from all the middleware the route gathers.
     *
     * @param  bool  $registered  Whether to include the middleware the file's registration applies
     * @return list<string>
     */
    private function computeStackMiddleware(bool $registered = true): array
    {
        $removed = $this->stackRemovals();
        $middleware = [];

        $layers = $registered || $this->baseMiddleware === [] ? $this->middlewareStack : array_slice($this->middlewareStack, 1);
        foreach ($layers as $layer) {
            foreach ($layer['add'] as $mw) {
                if (! in_array($mw, $removed, true)) {
                    $middleware[] = $mw;
                }
            }
        }

        return array_values(array_unique($middleware));
    }

    /**
     * The middleware the open groups exclude, outermost first.
     *
     * @return list<string>
     */
    private function stackRemovals(): array
    {
        return array_merge(...array_column($this->middlewareStack, 'remove'));
    }

    // -------------------------------------------------------------------------
    // Route facade detection
    // -------------------------------------------------------------------------

    /**
     * Check whether a Name node refers to the Route facade.
     *
     * Handles both the short alias (Route) and the full class name
     * (Illuminate\Support\Facades\Route) after NameResolver processing.
     */
    private function isRouteFacade(Node\Name $name): bool
    {
        $resolvedName = $name->getAttribute('resolvedName');
        $className = $resolvedName instanceof Node\Name\FullyQualified
            ? $resolvedName->toString()
            : $name->toString();
        $className = ltrim($className, '\\');

        return $className === 'Illuminate\\Support\\Facades\\Route'
            || $className === 'Route';
    }
}
