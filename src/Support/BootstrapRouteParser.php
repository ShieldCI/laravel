<?php

declare(strict_types=1);

namespace ShieldCI\Support;

use Closure;
use PhpParser\Error;
use PhpParser\Node;
use PhpParser\Node\Expr\BinaryOp\Concat;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\Include_;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Identifier;
use PhpParser\Node\Scalar\MagicConst\Dir;
use PhpParser\Node\Scalar\String_;
use PhpParser\NodeFinder;
use PhpParser\ParserFactory;
use PhpParser\PrettyPrinter\Standard;
use ShieldCI\AnalyzersCore\Contracts\ParserInterface;
use ShieldCI\Concerns\ResolvesClassNames;
use UnexpectedValueException;

/**
 * Detects route files covered by web or API middleware through external registration.
 *
 * Two sources are checked per middleware group:
 *   1. Files require'd/include'd from routes/web.php or routes/api.php
 *      (inherit that file's middleware group automatically)
 *   2. Files registered via Route::middleware('web|api')->...->group(base_path('...'))
 *      or Route::group(['middleware' => 'web|api'], base_path('...')), each file of a list
 *      given in their place, or require'd inside such a group's closure, in
 *      bootstrap/app.php's withRouting(then: ...) callback or in app/Providers/*.php.
 *      The middleware reaches the file from any enclosing group unless one excludes
 *      it, as Laravel merges group attributes
 *
 * It also exposes {@see self::getThrottledGroupLineRanges()} for the in-file case:
 * the line spans of throttled Route::...->group(Closure) blocks declared directly
 * inside a route file (fluent and array forms), used to tell whether a given route
 * line is covered by group-level throttling.
 *
 * A group counts as throttled by the middleware MiddlewareThrottleDetector recognises,
 * with class names resolved against the imports of the file that declares the group.
 *
 * @phpstan-type RouteFileWalk array{loads: list<array{file: string, calls: list<MethodCall|StaticCall>, node: Node}>, routesFrom: list<array{file: string, calls: list<MethodCall|StaticCall>, node: Node}>, closures: list<array{closure: Node, calls: non-empty-list<MethodCall|StaticCall>}>, groups: array<int, list<Node\Expr>>, stacks: array<int, non-empty-list<MethodCall|StaticCall>>, held: list<array{closure: Node\Expr\Closure|Node\Expr\ArrowFunction, calls: list<non-empty-list<MethodCall|StaticCall>>, lines: list<array{start: int, end: int}>}>, unfollowed: list<Node\FunctionLike>, excluding: list<int>, bindings: array<int, string>, unread: bool}
 * @phpstan-type RouterHold 'router'|'registrar'|'name'|null
 */
class BootstrapRouteParser
{
    use ResolvesClassNames;

    private readonly MiddlewareThrottleDetector $throttles;

    /**
     * The node attribute a walk sets on a variable it reads whose value it knows: the
     * expression the variable was last assigned in its scope, as {@see self::pathBindings()}
     * reads the assignments, so a caller reading the same tree can follow
     * $limited = Route::middleware(...); $limited->group(...) to the registrar it holds.
     *
     * @internal An implementation detail of login-throttling, csrf-protection and of this class itself, outside this package's backward-compatibility promise.
     */
    public const HELD_VALUE = 'shieldci.heldValue';

    /**
     * The node attribute {@see self::pathBindings()} sets on a read of a variable a loop body
     * assigns a closure or an arrow function, its only write in the scope, when a later
     * statement of the same body reads it: the closure or arrow function, which that read sees
     * in every iteration that reaches it, as straight-line code would. Only
     * {@see self::groupHeldClosures()} reads it, so what the walk reads as the variable's
     * value elsewhere does not change.
     */
    private const LOOP_HELD_CLOSURE = 'shieldci.loopHeldClosure';

    /**
     * The node attribute a walk sets on a route verb call made on the router, such as
     * $r->post(...) after $r = app('router'), or $guest->post(...) after
     * $guest = Route::middleware(...): true when the chain it is called on starts at the
     * router itself (see {@see self::routerHold()}), which carries no middleware of its own,
     * so the chain's calls are all it has; false when it starts at a registrar, such as
     * Route::middleware(...) or a variable holding one; null when the walk has no evidence
     * the chain starts at the router, such as a $router it recorded no value for, so a
     * caller reading the same tree can tell which method calls register routes.
     *
     * @internal An implementation detail of login-throttling, outside this package's backward-compatibility promise.
     */
    public const ROUTE_ON_ROUTER = 'shieldci.routeOnRouter';

    /**
     * The node attribute pathBindings() sets to true on a group callback's router, whatever
     * its name, where a variable is assigned a chain on it, so groupChain() reads the chain.
     */
    private const HELD_ROUTER = 'shieldci.heldRouter';

    /**
     * The node attribute {@see self::runsInclude()} caches whether a node requires or includes
     * a file outside the functions in it but arrow functions.
     */
    private const RUNS_INCLUDE = 'shieldci.runsInclude';

    /**
     * What a walk knows a variable holds (see {@see self::routerHold()}): the router itself,
     * a registrar, or the router only by the name $router, which isRouteRoot() reads as the
     * router and the route verbs a walk marks do not.
     */
    private const HOLDS_ROUTER = 'router';

    private const HOLDS_REGISTRAR = 'registrar';

    private const HOLDS_NAME = 'name';

    /**
     * The RouteRegistrar methods that set one of its attributes and return the registrar,
     * lowercase: a call to one changes the registrar a variable holds.
     */
    private const REGISTRAR_ATTRIBUTES = ['as', 'can', 'controller', 'domain', 'metadata', 'middleware', 'missing', 'name', 'namespace', 'prefix', 'scopebindings', 'where', 'withoutmiddleware', 'withoutscopedbindings'];

    /**
     * The methods, lowercase, that register routes on a registrar or the router without
     * changing the attributes it holds.
     */
    private const REGISTRAR_READS = ['group', 'get', 'post', 'put', 'patch', 'delete', 'options', 'any', 'match', 'resource', 'apiresource', 'singleton', 'apisingleton'];

    /**
     * The classes the container resolves the router as, besides its 'router' binding.
     */
    private const ROUTER_CLASSES = ['Illuminate\\Routing\\Router', 'Illuminate\\Contracts\\Routing\\Registrar'];

    /**
     * The methods, lowercase, of Illuminate\Routing\Route that return the route and leave
     * its middleware as the calls before set it, besides the registrar attributes and the
     * where*() constraints, so a statement making them on a variable holding a route, such
     * as $route->withTrashed(), is read as one that changes the route. A registrar has none
     * of them and throws on each, so the statements after it never run.
     */
    private const ROUTE_MUTATORS = [
        'bind', 'block', 'defaults', 'fallback', 'setbindingfields', 'setdefaults', 'setfallback', 'seturi', 'setwheres', 'uses', 'withoutblocking', 'withtrashed',
        // PendingResourceRegistration and PendingSingletonResourceRegistration
        'creatable', 'destroyable', 'except', 'middlewarefor', 'names', 'only', 'parameter', 'parameters', 'scoped', 'shallow', 'withoutmiddlewarefor',
    ];

    /**
     * The route verbs, lowercase, each of which registers one route and returns it, and the
     * resource registrations, which return a pending registration that registers its routes
     * when it is destroyed, with the calls made on it until then.
     */
    private const ROUTE_REGISTRATIONS = ['get', 'post', 'put', 'patch', 'delete', 'options', 'any', 'match', 'resource', 'apiresource', 'singleton', 'apisingleton'];

    /**
     * The most groups groupHeldClosures() reads as running one closure through a variable;
     * past them, it reads none of them.
     */
    private const MAX_HELD_RUNS = 64;

    /**
     * The files a require or include in the route files, bootstrap/app.php or a file under app/
     * resolves to, normalized, and whether one there is not read (see
     * {@see self::includedIntoAnotherScope()}).
     *
     * @var array{0: array<string, true>, 1: bool}|null
     */
    private ?array $includes = null;

    /** @var array<string, RouteFileWalk> */
    private array $walks = [];

    /**
     * Whether a file the project registers routes from excludes middleware this cannot read
     * (see {@see self::projectExcludesUnreadMiddleware()}), once read.
     */
    private ?bool $excludesUnread = null;

    /**
     * The call each ->attribute(...) call stands for (see {@see self::attributeStandIn()}).
     *
     * @var \WeakMap<MethodCall|StaticCall, MethodCall|StaticCall>
     */
    private \WeakMap $standIns;

    /**
     * The method call each nullsafe call stands for (see {@see self::nullsafeStandIn()}).
     *
     * @var \WeakMap<Node\Expr\NullsafeMethodCall|MethodCall, MethodCall>
     */
    private \WeakMap $nullsafeStandIns;

    /**
     * The judge, $nameThrottles, says whether one middleware name throttles, as
     * {@see MiddlewareThrottleDetector::__construct()} describes. Without one, only the
     * framework's throttle classes and the 'throttle' alias Laravel registers count.
     *
     * With $byValueCaptures, a closure importing a variable that holds a registrar by value
     * sees the registrar the variable holds where the closure is made, when neither the
     * closure nor the code after it can change it (see {@see self::aliasedVariables()}).
     * Without it, the closure hands the registrar on, and the variable is read nowhere.
     *
     * @param  (Closure(string): bool)|null  $nameThrottles
     */
    public function __construct(
        private readonly string $basePath,
        private readonly ParserInterface $parser,
        ?Closure $nameThrottles = null,
        private readonly bool $byValueCaptures = false,
    ) {
        $this->throttles = new MiddlewareThrottleDetector($basePath, $parser, $nameThrottles);
        $this->standIns = new \WeakMap;
        $this->nullsafeStandIns = new \WeakMap;
    }

    /**
     * Returns absolute paths of route files covered by 'web' middleware
     * through external registration (not declared inside the file).
     *
     * @return array<string>
     */
    public function getWebProtectedRouteFiles(): array
    {
        return array_values(array_unique(array_merge(
            $this->getFilesRequiredFromWebPhp(),
            $this->getFilesRegisteredWithWebMiddlewareInBootstrap(),
            $this->getFilesFromWithRoutingWebArg(),
            $this->getFilesRegisteredWithWebMiddlewareInProvidersDir(),
        )));
    }

    /**
     * Returns absolute paths of route files registered under the 'api' middleware group
     * through external registration (require from api.php, or bootstrap/app.php, or app/Providers).
     * With $routesFrom, a $this->loadRoutesFrom(...) inside a provider's group registers its
     * file as a require there does (see {@see self::providerGroupRegistrations()}).
     *
     * @return array<string>
     */
    public function getApiRegisteredRouteFiles(bool $routesFrom = false): array
    {
        return array_values(array_unique(array_merge(
            $this->getFilesRequiredFromApiPhp(),
            $this->getFilesRegisteredWithApiMiddlewareInBootstrap(),
            $this->getFilesFromWithRoutingApiArg(),
            $this->getFilesRegisteredWithApiMiddlewareInProvidersDir($routesFrom),
        )));
    }

    /**
     * Finds route files require'd/include'd from routes/web.php.
     * These inherit the 'web' middleware group automatically.
     *
     * @return array<string>
     */
    private function getFilesRequiredFromWebPhp(): array
    {
        return $this->getFilesRequiredFromRouteFile('routes/web.php');
    }

    /**
     * Finds route files require'd/include'd from routes/api.php.
     * These inherit the 'api' middleware group automatically.
     *
     * @return array<string>
     */
    private function getFilesRequiredFromApiPhp(): array
    {
        return $this->getFilesRequiredFromRouteFile('routes/api.php');
    }

    /**
     * Finds route files require'd/include'd from a given route file.
     *
     * @return array<string>
     */
    private function getFilesRequiredFromRouteFile(string $relativeRouteFile): array
    {
        $routeFilePath = $this->basePath.'/'.$relativeRouteFile;
        if (! file_exists($routeFilePath)) {
            return [];
        }

        $ast = $this->parser->parseFile($routeFilePath);
        if (empty($ast)) {
            return [];
        }

        $found = [];
        $includes = $this->parser->findNodes($ast, Include_::class);

        foreach ($includes as $include) {
            if (! ($include instanceof Include_)) {
                continue;
            }
            $path = $this->resolveIncludePath($include->expr, dirname($routeFilePath));
            if ($path !== null && file_exists($path)) {
                $normalized = $this->normalizePath($path);
                if ($normalized !== null) {
                    $found[] = $normalized;
                }
            }
        }

        return $found;
    }

    /**
     * Returns absolute paths of route files registered on a throttled group in
     * bootstrap/app.php or app/Providers/*.php, in the forms
     * {@see self::filesGroupsApply()} reads.
     *
     * Matches any throttle variant: 'throttle:5,1', ThrottleRequests::class,
     * ThrottleRequests::class.':5,1', ThrottleRequests::using('login') or
     * ThrottleRequests::with(5, 1), under any import alias, or an app alias the
     * judge resolves to one.
     *
     * @return array<string>
     */
    public function getThrottleProtectedRouteFiles(): array
    {
        return array_values(array_unique(array_merge(
            $this->getFilesRegisteredWithThrottleMiddlewareInBootstrap(),
            $this->getFilesRegisteredWithThrottleMiddlewareInProvidersDir(),
        )));
    }

    /**
     * Route files a group registers, each with the group calls it inherits its
     * middleware from, as {@see self::groupRegistrations()} reads them. Read from
     * bootstrap/app.php, app/Providers/*.php and, unless $routeFiles is false, the route
     * files, so the caller can resolve the groups' middleware against the imports of the
     * file that declares them. With $routesFrom, a $this->loadRoutesFrom(...) inside a group
     * in app/Providers/*.php registers its file as a require there does, as
     * ServiceProvider::loadRoutesFrom() requires it, in the order the walk reads them.
     *
     * @return array<int, array{file: string, source: string, calls: non-empty-list<MethodCall|StaticCall>}>
     *
     * @internal An implementation detail of csrf-protection and login-throttling, outside this package's backward-compatibility promise.
     */
    public function getGroupRegisteredRouteFiles(bool $routeFiles = true, bool $routesFrom = false): array
    {
        $providers = $this->phpFilesUnder('app/Providers');
        $sources = [
            $this->basePath.'/bootstrap/app.php',
            ...($routeFiles ? $this->phpFilesUnder('routes') : []),
            ...$providers,
        ];

        $found = [];
        foreach ($sources as $source) {
            $registrations = $routesFrom && in_array($source, $providers, true)
                ? $this->providerGroupRegistrations($source)
                : $this->groupRegistrations($source);
            foreach ($registrations as $registration) {
                $found[] = ['file' => $registration['file'], 'source' => $source, 'calls' => $registration['calls']];
            }
        }

        return $found;
    }

    /**
     * The route files each PHP file under routes/ loads, keyed by the loading file's
     * normalized path: a file it require's/include's, at any depth of nested groups or
     * outside any group, or a group path argument, each with the group calls enclosing
     * the load in that file, outermost first, which may be none. A loaded file inherits
     * what the loading file was registered with, as Laravel loads it in that context.
     * A require_once is read as a require.
     *
     * @return array<string, list<array{file: string, calls: list<MethodCall|StaticCall>}>>
     *
     * @internal An implementation detail of login-throttling, outside this package's backward-compatibility promise.
     */
    public function getRouteFileLoads(): array
    {
        $found = [];
        foreach ($this->phpFilesUnder('routes') as $source) {
            $loads = $this->routeFileLoads($source);
            $normalized = $this->normalizePath($source);
            if ($loads !== [] && $normalized !== null) {
                $found[$normalized] = $loads;
            }
        }

        return $found;
    }

    /**
     * Every route file bootstrap/app.php and app/Providers/*.php load, group or not: the
     * loads {@see self::getGroupRegisteredRouteFiles()} reads, the files they
     * require/include inside a group or outside one, and those $this->loadRoutesFrom(...)
     * requires, each with the source file, the group calls enclosing the load, outermost
     * first, which may be none, and the node that loads it: the require or include, the
     * loadRoutesFrom() call, or the group() call that takes the path.
     *
     * @return list<array{file: string, source: string, calls: list<MethodCall|StaticCall>, node: Node}>
     *
     * @internal An implementation detail of csrf-protection, outside this package's backward-compatibility promise.
     */
    public function getExternalRouteFileLoads(): array
    {
        $found = [];
        foreach ([$this->basePath.'/bootstrap/app.php', ...$this->phpFilesUnder('app/Providers')] as $source) {
            $walk = $this->walkFile($source);
            foreach ([...$walk['loads'], ...$walk['routesFrom']] as $load) {
                $found[] = ['file' => $load['file'], 'source' => $source, 'calls' => $load['calls'], 'node' => $load['node']];
            }
        }

        return $found;
    }

    /**
     * What one walk of a file finds (see {@see self::walkFile()}): the route files it loads,
     * as {@see self::getExternalRouteFileLoads()} reads them, with the node that loads each,
     * those $this->loadRoutesFrom(...) requires, each group closure with the group calls enclosing it, and the routes each
     * group call made on the router loads, by spl_object_id() of the call.
     *
     * @return array{loads: list<array{file: string, calls: list<MethodCall|StaticCall>, node: Node}>, routesFrom: list<array{file: string, calls: list<MethodCall|StaticCall>, node: Node}>, closures: list<array{closure: Node, calls: non-empty-list<MethodCall|StaticCall>}>, groups: array<int, list<Node\Expr>>}
     *
     * @internal An implementation detail of authentication-authorization, outside this package's backward-compatibility promise.
     */
    public function routeFileWalk(string $path): array
    {
        $walk = $this->walkFile($path);

        return ['loads' => $walk['loads'], 'routesFrom' => $walk['routesFrom'], 'closures' => $walk['closures'], 'groups' => $walk['groups']];
    }

    /**
     * The PHP files under a directory of the base path, at any depth.
     *
     * @return list<string>
     *
     * @internal An implementation detail of authentication-authorization and of this class itself, outside this package's backward-compatibility promise.
     */
    public function phpFilesUnder(string $relativeDir): array
    {
        if (! is_dir($this->basePath.'/'.$relativeDir)) {
            return [];
        }

        $paths = [];
        $files = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($this->basePath.'/'.$relativeDir, \FilesystemIterator::SKIP_DOTS));
        foreach ($files as $file) {
            if ($file instanceof \SplFileInfo && $file->isFile() && $file->getExtension() === 'php') {
                $paths[] = $file->getPathname();
            }
        }

        return $paths;
    }

    /**
     * Returns the line ranges of throttled Route::...->group(Closure) blocks
     * declared inside the given route file. Covers both the fluent form
     * (Route::middleware([...'throttle'...])->group(fn)) and the array form
     * (Route::group(['middleware' => 'throttle...'], fn)), one range for each closure a
     * list passes, with the throttle variants
     * {@see self::getThrottleProtectedRouteFiles()} matches. A group is
     * throttled when its own or an enclosing group's throttle is not excluded by
     * ->withoutMiddleware(...) or 'excluded_middleware' at any level, as
     * {@see MiddlewareThrottleDetector::throttlesAfterExclusion()} matches exclusions. A throttled
     * group's range leaves out the lines strictly inside the nested groups that are not:
     * the lines such a group opens and closes on can hold routes outside it, nor those strictly
     * inside a closure held in a variable within it that a group runs unthrottled. A closure
     * held in a variable that only groups run (see {@see self::groupHeldClosures()}) has a
     * range of its own, its lines whose routes are its own (see heldClosureLines()), when each
     * of them throttles it and it holds no group call, nor sits in another such closure, as the
     * calls inside it are not read under the groups that run it.
     * A group inside such a closure is throttled only when it is under each group that runs
     * the innermost one around it, with the groups inside that closure around it.
     * Overlapping ranges
     * are returned as-is, so a route line inside any range is covered. Path-argument
     * groups (->group(base_path(...))) open no closure and are intentionally ignored here.
     *
     * @return array<int, array{start: int, end: int}>
     */
    public function getThrottledGroupLineRanges(string $filePath): array
    {
        if (! file_exists($filePath)) {
            return [];
        }

        $walk = $this->walkFile($filePath);
        $scopes = $walk['closures'];

        // The closures groups run through a variable (see groupHeldClosures()) in file order,
        // each with whether every group that runs it throttles it, and those one does not, by
        // where they start
        $held = [];
        foreach ($walk['held'] as $entry) {
            $held[] = [
                ...$entry,
                'throttled' => array_filter($entry['calls'], fn (array $calls): bool => ! $this->groupsThrottle($calls)) === [],
                'excludes' => array_filter($entry['calls'], fn (array $calls): bool => array_filter($calls, fn (MethodCall|StaticCall $call): bool => $this->groupEntries($call, 'withoutmiddleware', 'excluded_middleware') !== []) !== []) !== [],
            ];
        }
        usort($held, fn (array $a, array $b): int => $a['closure']->getStartFilePos() <=> $b['closure']->getStartFilePos());
        [$holds, $nestedHeld, $excludesAround, $containers] = $this->heldContainment($held, $walk['unfollowed'], $walk['stacks'], $scopes);

        // A group closure inside a held closure runs once per group that runs that closure, so
        // it is throttled only when it is under each of them, with the group calls inside the
        // held closure around it. Inside a held closure that sits in another, it is judged as
        // written, unless a group that runs one of them excludes middleware, when it is not.
        // One whose innermost such function is one this does not follow, or none, is judged as
        // written. One throttled only by the groups that run the held closure gets no line an
        // excluding group's callback opens or closes on, as those groups do not reach it there
        // (see groupHeldClosures()).
        $throttled = [];
        $viaHeld = [];
        foreach ($scopes as $index => $scope) {
            $container = $containers[$index];
            if ($container === null) {
                $throttled[$index] = $this->groupsThrottle($scope['calls']);

                continue;
            }
            $holder = $held[$container]['closure'];
            $inner = array_values(array_filter($scope['calls'], fn (Node $call): bool => $call->getStartFilePos() >= $holder->getStartFilePos() && $call->getEndFilePos() <= $holder->getEndFilePos()));
            if ($nestedHeld[$container]) {
                $throttled[$index] = ! $excludesAround[$container] && $this->groupsThrottle($scope['calls']);

                continue;
            }
            $throttled[$index] = array_filter($held[$container]['calls'], fn (array $calls): bool => ! $this->groupsThrottle([...$calls, ...$inner])) === [];
            $viaHeld[$index] = $throttled[$index] && ! $this->groupsThrottle($scope['calls']);
        }
        $unthrottled = array_values(array_filter($held, fn (array $entry): bool => ! $entry['throttled']));
        $unthrottledStarts = array_map(fn (array $entry): int => $entry['closure']->getStartFilePos(), $unthrottled);

        $ranges = [];
        foreach ($scopes as $index => $scope) {
            if (! $throttled[$index]) {
                continue;
            }

            $closure = $scope['closure'];
            $segments = [['start' => $closure->getStartLine(), 'end' => $closure->getEndLine()]];
            $group = $scope['calls'][count($scope['calls']) - 1];
            foreach ($scopes as $other => $nested) {
                if ($other !== $index && ! $throttled[$other] && in_array($group, $nested['calls'], true)) {
                    $segments = $this->withoutLines($segments, $nested['closure']->getStartLine() + 1, $nested['closure']->getEndLine() - 1);
                }
            }
            // So are the lines strictly inside a closure held in a variable within it that a
            // group runs unthrottled
            $spans = [];
            for ($at = self::firstAtOrAfter($unthrottledStarts, $closure->getStartFilePos()); $at < count($unthrottled) && $unthrottledStarts[$at] <= $closure->getEndFilePos(); $at++) {
                $spans[] = [$unthrottled[$at]['closure']->getStartLine() + 1, $unthrottled[$at]['closure']->getEndLine() - 1];
            }
            if (isset($viaHeld[$index]) && $viaHeld[$index]) {
                for ($at = self::firstAtOrAfter($walk['excluding'], $closure->getStartLine()); $at < count($walk['excluding']) && $walk['excluding'][$at] <= $closure->getEndLine(); $at++) {
                    $spans[] = [$walk['excluding'][$at], $walk['excluding'][$at]];
                }
                sort($spans);
            }
            array_push($ranges, ...self::withoutSpans($segments, $spans));
        }

        // A closure held in a variable, when each group that runs it throttles it. The group
        // calls inside it are not read under the groups that run it, so a closure holding one is
        // left out, as is one inside another such closure, which holds the groups running it.
        foreach ($held as $index => $entry) {
            if ($entry['throttled'] && ! $holds[$index]) {
                array_push($ranges, ...$entry['lines']);
            }
        }

        return $ranges;
    }

    /**
     * Line ranges with each span of lines taken out, in one pass: the ranges ascending and
     * apart, as withoutLines() leaves them, and the spans by where they start. An empty span,
     * such as the inside of a closure written on one or two lines, takes out nothing.
     *
     * @param  list<array{start: int, end: int}>  $segments
     * @param  list<array{int, int}>  $spans
     * @return list<array{start: int, end: int}>
     *
     * @internal An implementation detail of login-throttling and of this class itself, outside this package's backward-compatibility promise.
     */
    public static function withoutSpans(array $segments, array $spans): array
    {
        // The spans merged where they touch or overlap, as parallel lists of starts and ends
        $starts = [];
        $ends = [];
        foreach ($spans as [$start, $end]) {
            $last = count($ends) - 1;
            if ($start > $end) {
                continue;
            } elseif ($last >= 0 && $start <= $ends[$last] + 1) {
                $ends[$last] = max($ends[$last], $end);
            } else {
                $starts[] = $start;
                $ends[] = $end;
            }
        }

        $kept = [];
        $at = 0;
        foreach ($segments as $segment) {
            $from = $segment['start'];
            while ($at < count($ends) && $ends[$at] < $from) {
                $at++;
            }
            for ($span = $at; $span < count($starts) && $starts[$span] <= $segment['end']; $span++) {
                if ($starts[$span] > $from) {
                    $kept[] = ['start' => $from, 'end' => $starts[$span] - 1];
                }
                $from = max($from, $ends[$span] + 1);
            }
            if ($from <= $segment['end']) {
                $kept[] = ['start' => $from, 'end' => $segment['end']];
            }
        }

        return $kept;
    }

    /**
     * Where held closures sit among a file's functions and group calls, found in one sweep in
     * file order: per held closure, whether it holds a group call or another held closure, or
     * sits in another held closure, and whether it sits in
     * another held closure, which holds the groups running it, and whether a group that runs it
     * or a held closure around it excludes middleware; and per group closure scope, the
     * innermost held closure it sits in, or null when that is none or a function this does not
     * follow.
     *
     * @param  list<array{closure: Node\Expr\Closure|Node\Expr\ArrowFunction, calls: list<non-empty-list<MethodCall|StaticCall>>, lines: list<array{start: int, end: int}>, throttled: bool, excludes: bool}>  $held  In file order
     * @param  list<Node\FunctionLike>  $unfollowed  The functions this does not follow that register routes (see {@see self::groupHeldClosures()})
     * @param  array<int, non-empty-list<MethodCall|StaticCall>>  $stacks  See {@see self::heldClosureRuns()}
     * @param  list<array{closure: Node, calls: non-empty-list<MethodCall|StaticCall>}>  $scopes
     * @return array{0: array<int, bool>, 1: array<int, bool>, 2: array<int, bool>, 3: array<int, ?int>} Keyed by index into $held and $scopes
     */
    private function heldContainment(array $held, array $unfollowed, array $stacks, array $scopes): array
    {
        // Each event's position, then what it is: 0 a held closure, 1 a function this does not
        // follow, 2 a group call, 3 a group closure scope, then its index
        $events = [];
        foreach ($held as $index => $entry) {
            $events[] = [$entry['closure']->getStartFilePos(), 0, $index];
        }
        foreach ($unfollowed as $index => $function) {
            $events[] = [$function->getStartFilePos(), 1, $index];
        }
        foreach ($stacks as $calls) {
            $events[] = [$calls[count($calls) - 1]->getStartFilePos(), 2, 0];
        }
        foreach ($scopes as $index => $scope) {
            $events[] = [$scope['closure']->getStartFilePos(), 3, $index];
        }
        sort($events);

        $holds = array_fill(0, count($held), false);
        $nested = array_fill(0, count($held), false);
        $excludesAround = array_fill(0, count($held), false);
        $containers = array_fill(0, count($scopes), null);
        // The functions open at the event, innermost last: each its end, its kind and its index
        $open = [];
        foreach ($events as [$position, $kind, $index]) {
            while ($open !== [] && $open[count($open) - 1][0] < $position) {
                array_pop($open);
            }
            [, $innerKind, $inner] = $open !== [] ? $open[count($open) - 1] : [0, null, 0];
            if ($kind === 3) {
                $containers[$index] = $innerKind === 0 ? $inner : null;

                continue;
            }
            // A held closure holding a function this does not follow keeps a range: the lines of
            // that function are left out of it (see heldClosureLines())
            if ($innerKind === 0 && $kind !== 1) {
                $holds[$inner] = true;
            }
            if ($kind === 0) {
                $nested[$index] = $innerKind === 0;
                $excludesAround[$index] = $held[$index]['excludes'] || ($innerKind === 0 && $excludesAround[$inner]);
                $holds[$index] = $holds[$index] || $innerKind !== null;
                $open[] = [$held[$index]['closure']->getEndFilePos(), 0, $index];
            } elseif ($kind === 1) {
                $open[] = [$unfollowed[$index]->getEndFilePos(), 1, $index];
            }
        }

        return [$holds, $nested, $excludesAround, $containers];
    }

    /**
     * The index of the first of these ascending positions at or after $position, or their count
     * when there is none.
     *
     * @param  list<int>  $positions
     */
    private static function firstAtOrAfter(array $positions, int $position): int
    {
        [$low, $high] = [0, count($positions)];
        while ($low < $high) {
            $middle = intdiv($low + $high, 2);
            if ($positions[$middle] < $position) {
                $low = $middle + 1;
            } else {
                $high = $middle;
            }
        }

        return $low;
    }

    /**
     * Each closure groups run through a variable in a walked tree (see groupHeldClosures()),
     * with the group calls around each group that runs it, ending with that group, outermost
     * first, as the walk recorded them, the functions the tree holds that are not followed, and
     * the lines excluding groups' callbacks open and close on (see groupHeldClosures()).
     *
     * @param  array<Node>  $ast
     * @param  array<int, non-empty-list<MethodCall|StaticCall>>  $stacks  The group calls around each router group call, ending with it, keyed by spl_object_id() of the call
     * @param  Closure(): bool  $fileScope  See {@see self::groupHeldClosures()}
     * @return array{0: list<array{closure: Node\Expr\Closure|Node\Expr\ArrowFunction, calls: list<non-empty-list<MethodCall|StaticCall>>, lines: list<array{start: int, end: int}>}>, 1: list<Node\FunctionLike>, 2: list<int>}
     */
    private function heldClosureRuns(array $ast, array $stacks, Closure $fileScope): array
    {
        $held = [];
        $found = $this->groupHeldClosures($ast, array_fill_keys(array_keys($stacks), true), $fileScope);
        foreach ($found['runs'] as $run) {
            $group = $run['calls'][count($run['calls']) - 1];
            $held[spl_object_id($run['closure'])]['closure'] = $run['closure'];
            $held[spl_object_id($run['closure'])]['lines'] = $run['lines'];
            $held[spl_object_id($run['closure'])]['calls'][] = $stacks[spl_object_id($group)];
        }

        return [array_values($held), $found['unfollowed'], $found['excluding']];
    }

    /**
     * Whether a throttle one of these nested group calls applies survives the middleware
     * any of them excludes, as Laravel merges both down nested groups.
     *
     * @param  list<MethodCall|StaticCall>  $calls
     */
    private function groupsThrottle(array $calls): bool
    {
        $applied = [];
        $excluded = [];
        foreach ($calls as $call) {
            array_push($applied, ...$this->groupEntries($call, 'middleware', 'middleware'));
            array_push($excluded, ...$this->groupEntries($call, 'withoutmiddleware', 'excluded_middleware'));
        }

        return $this->throttles->throttlesAfterExclusion($applied, $excluded);
    }

    /**
     * Line ranges with the lines $start to $end taken out, the ranges as they are when that
     * span is empty, such as the inside of a closure written on one or two lines.
     *
     * @param  list<array{start: int, end: int}>  $segments
     * @return list<array{start: int, end: int}>
     */
    private function withoutLines(array $segments, int $start, int $end): array
    {
        if ($start > $end) {
            return $segments;
        }

        $kept = [];
        foreach ($segments as $segment) {
            if ($segment['start'] < $start) {
                $kept[] = ['start' => $segment['start'], 'end' => min($segment['end'], $start - 1)];
            }
            if ($segment['end'] > $end) {
                $kept[] = ['start' => max($segment['start'], $end + 1), 'end' => $segment['end']];
            }
        }

        return $kept;
    }

    /**
     * The Closure/ArrowFunction callbacks a group() call loads, as {@see self::groupRoutes()}
     * reads them, in argument order.
     *
     * @param  array<Node>  $args  Raw argument list; only plain Args carry a value.
     * @return list<Node\Expr\Closure|Node\Expr\ArrowFunction>
     *
     * @internal An implementation detail of authentication-authorization, login-throttling and of this class itself, outside this package's backward-compatibility promise.
     */
    public function closureArguments(array $args): array
    {
        return array_values(array_filter(
            $this->groupRoutes($args),
            fn (Node\Expr $entry): bool => $entry instanceof Node\Expr\Closure || $entry instanceof Node\Expr\ArrowFunction,
        ));
    }

    /**
     * The values a group() call is given, with its routes argument read as Router::group()
     * reads it through Arr::wrap(): each item of a list, or the value itself. The routes
     * argument is the one named routes: (Router::group()) or callback:
     * (RouteRegistrar::group()), otherwise the last positional one, as Router::group()
     * takes its attribute array first and RouteRegistrar::group() takes only the routes.
     * The other arguments' values follow as they are, so an attribute array is never read
     * as routes; callers find no route file or closure in it.
     *
     * @param  array<Node>  $args  Raw argument list; only plain Args carry a value.
     * @return list<Node\Expr>
     *
     * @internal An implementation detail of authentication-authorization, csrf-protection and this class itself, outside this package's backward-compatibility promise.
     */
    public function groupRoutes(array $args): array
    {
        $routes = $this->routesArgument($args);
        $entries = [];
        foreach ($args as $arg) {
            if (! $arg instanceof Node\Arg) {
                continue;
            }
            if ($arg !== $routes || ! $arg->value instanceof Node\Expr\Array_) {
                $entries[] = $arg->value;

                continue;
            }
            foreach ($arg->value->items as $item) {
                if ($item instanceof Node\Expr\ArrayItem) {
                    $entries[] = $item->value;
                }
            }
        }

        return $entries;
    }

    /**
     * The argument a group() call passes its routes in: the one named routes: or callback:,
     * matched case-sensitively as PHP matches parameter names, otherwise the last positional
     * one. Null when an argument is unpacked, as its items' positions cannot be read.
     *
     * @param  array<Node>  $args  Raw argument list; only plain Args carry a value.
     */
    private function routesArgument(array $args): ?Node\Arg
    {
        $positional = null;
        foreach ($args as $arg) {
            if (! $arg instanceof Node\Arg) {
                continue;
            }
            if ($arg->unpack) {
                return null;
            }
            if ($arg->name === null) {
                $positional = $arg;
            } elseif (in_array($arg->name->toString(), ['routes', 'callback'], true)) {
                return $arg;
            }
        }

        return $positional;
    }

    /**
     * Whether $judge accepts any of these middleware entries.
     *
     * @param  array<Node\Expr>  $entries
     * @param  Closure(Node\Expr): bool  $judge
     */
    private function anyEntry(array $entries, Closure $judge): bool
    {
        foreach ($entries as $entry) {
            if ($judge($entry)) {
                return true;
            }
        }

        return false;
    }

    /**
     * The entries a group's attribute array, or a route's action array, lists under $key, such
     * as 'middleware' or 'excluded_middleware': each item of an array value, or the value
     * itself, an array or a value held in a variable read as the one it holds (see
     * {@see self::HELD_VALUE}).
     *
     * @param  array<Node>  $args  Raw argument list; only plain Args carry a value.
     * @return array<Node\Expr>
     *
     * @internal An implementation detail of csrf-protection and of this class itself, outside this package's backward-compatibility promise.
     */
    public function groupAttributeEntries(array $args, string $key): array
    {
        $entries = [];
        foreach ($args as $arg) {
            $attributes = $arg instanceof Node\Arg ? self::heldValue($arg->value) : null;
            if (! ($attributes instanceof Node\Expr\Array_)) {
                continue;
            }
            foreach ($attributes->items as $item) {
                if (! ($item instanceof Node\Expr\ArrayItem)
                    || ! ($item->key instanceof String_)
                    || $item->key->value !== $key) {
                    continue;
                }
                $value = self::heldValue($item->value);
                if (! ($value instanceof Node\Expr\Array_)) {
                    $entries[] = $value;

                    continue;
                }
                foreach ($value->items as $listed) {
                    if ($listed instanceof Node\Expr\ArrayItem) {
                        $entries[] = self::heldValue($listed->value);
                    }
                }
            }
        }

        return $entries;
    }

    /**
     * Returns route files declared via withRouting(api: ...) in bootstrap/app.php.
     * Supports both a single path and an array of paths (e.g. versioned API files).
     *
     * @return array<string>
     */
    private function getFilesFromWithRoutingApiArg(): array
    {
        return $this->getFilesFromWithRoutingArg('api');
    }

    /**
     * Returns route files declared via withRouting(web: ...) in bootstrap/app.php.
     *
     * @return array<string>
     */
    private function getFilesFromWithRoutingWebArg(): array
    {
        return $this->getFilesFromWithRoutingArg('web');
    }

    /**
     * The existing route files bootstrap/app.php's withRouting() is given under web: or api:
     * ($argName), by name or by position, as normalized absolute paths, a variable holding
     * them read as its value (see {@see self::HELD_VALUE}).
     *
     * @return array<string>
     *
     * @internal An implementation detail of login-throttling and of this class itself, outside this package's backward-compatibility promise.
     */
    public function withRoutingFiles(string $argName): array
    {
        return $this->getFilesFromWithRoutingArg($argName);
    }

    /**
     * Parses bootstrap/app.php and extracts file paths from the withRouting() argument named
     * $argName, given by name or at its position in withRouting(?Closure $using, $web, $api,
     * ...). Supports both a single path expression and an array of path expressions, and a
     * variable holding either.
     *
     * @return array<string>
     */
    private function getFilesFromWithRoutingArg(string $argName): array
    {
        $bootstrapPath = $this->basePath.'/bootstrap/app.php';
        if (! file_exists($bootstrapPath)) {
            return [];
        }

        // The walk gives each variable it reads the value it holds
        $this->walkFile($bootstrapPath);
        $ast = $this->parser->parseFile($bootstrapPath);
        if (empty($ast)) {
            return [];
        }

        $bootstrapDir = dirname($bootstrapPath);
        $found = [];
        $position = ['web' => 1, 'api' => 2][$argName] ?? null;

        /** @var array<MethodCall> $calls findMethodCalls() matches only method calls */
        $calls = $this->parser->findMethodCalls($ast, 'withRouting');
        foreach ($calls as $call) {
            foreach ($call->args as $index => $arg) {
                if (! ($arg instanceof Node\Arg)) {
                    continue;
                }
                if ($arg->name instanceof Identifier ? $arg->name->name !== $argName : $index !== $position) {
                    continue;
                }
                $paths = $this->extractWithRoutingPaths($arg->value, $bootstrapDir);
                foreach ($paths as $path) {
                    $normalized = $this->normalizePath($path);
                    if ($normalized !== null && file_exists($normalized)) {
                        $found[] = $normalized;
                    }
                }
            }
        }

        return $found;
    }

    /**
     * Extracts file path strings from a withRouting argument value.
     * Handles both a single path expression and an array of path expressions, or a variable
     * holding either.
     *
     * @return array<string>
     */
    private function extractWithRoutingPaths(Node $expr, string $dir): array
    {
        $expr = $expr instanceof Node\Expr ? self::heldValue($expr) : $expr;

        if ($expr instanceof Node\Expr\Array_) {
            $paths = [];
            foreach ($expr->items as $item) {
                if ($item instanceof Node\Expr\ArrayItem) {
                    $resolved = $this->resolveWithRoutingPath(self::heldValue($item->value), $dir);
                    if ($resolved !== null) {
                        $paths[] = $resolved;
                    }
                }
            }

            return $paths;
        }

        $resolved = $this->resolveWithRoutingPath($expr, $dir);

        return $resolved !== null ? [$resolved] : [];
    }

    /**
     * Resolves a single withRouting path expression to a raw (un-normalized) path string.
     * Handles __DIR__.'/...' concat, base_path('...'), and bare string literals.
     */
    private function resolveWithRoutingPath(Node $expr, string $dir): ?string
    {
        // __DIR__.'/../routes/api.php'
        if ($expr instanceof Concat && $expr->left instanceof Dir && $expr->right instanceof String_) {
            return $dir.$expr->right->value;
        }

        // base_path('routes/api.php')
        $basePath = $this->extractBasePathArgument($expr);
        if ($basePath !== null) {
            return $basePath;
        }

        // Bare string literal
        if ($expr instanceof String_) {
            return str_starts_with($expr->value, '/') ? $expr->value : $dir.'/'.$expr->value;
        }

        return null;
    }

    /**
     * Normalizes a path by resolving '..' segments.
     * Uses realpath() when the file exists; falls back to manual segment resolution.
     */
    private function normalizePath(string $path): ?string
    {
        $real = realpath($path);
        if ($real !== false) {
            return str_replace('\\', '/', $real);
        }

        $parts = explode('/', str_replace('\\', '/', $path));
        $resolved = [];
        foreach ($parts as $part) {
            if ($part === '..') {
                array_pop($resolved);
            } elseif ($part !== '.') {
                $resolved[] = $part;
            }
        }

        return implode('/', $resolved) ?: null;
    }

    /**
     * Finds route files registered on a 'web' group inside bootstrap/app.php's
     * withRouting(then: ...) callback, in the forms
     * {@see self::getFilesRegisteredWithMiddlewareInFile()} reads.
     *
     * @return array<string>
     */
    private function getFilesRegisteredWithWebMiddlewareInBootstrap(): array
    {
        return $this->getFilesRegisteredWithMiddlewareInFile(
            $this->basePath.'/bootstrap/app.php', 'web'
        );
    }

    /**
     * Finds route files registered on an 'api' group inside bootstrap/app.php's
     * withRouting(then: ...) callback, in the forms
     * {@see self::getFilesRegisteredWithMiddlewareInFile()} reads.
     *
     * @return array<string>
     */
    private function getFilesRegisteredWithApiMiddlewareInBootstrap(): array
    {
        return $this->getFilesRegisteredWithMiddlewareInFile(
            $this->basePath.'/bootstrap/app.php', 'api'
        );
    }

    /**
     * Finds route files registered on a 'web' group in any PHP file under app/Providers/
     * (e.g. RouteServiceProvider, RoutingServiceProvider).
     *
     * @return array<string>
     */
    private function getFilesRegisteredWithWebMiddlewareInProvidersDir(): array
    {
        return $this->getFilesRegisteredWithMiddlewareInProvidersDir('web');
    }

    /**
     * Finds route files registered on an 'api' group in any PHP file under app/Providers/.
     *
     * @return array<string>
     */
    private function getFilesRegisteredWithApiMiddlewareInProvidersDir(bool $routesFrom = false): array
    {
        return $this->getFilesRegisteredWithMiddlewareInProvidersDir('api', $routesFrom);
    }

    /**
     * Scans all PHP files in app/Providers/ for groups that carry the given middleware name,
     * with $routesFrom reading their loadRoutesFrom() calls as {@see self::filesGroupsApply()} does.
     *
     * @return array<string>
     */
    private function getFilesRegisteredWithMiddlewareInProvidersDir(string $middlewareName, bool $routesFrom = false): array
    {
        $providersDir = $this->basePath.'/app/Providers';
        if (! is_dir($providersDir)) {
            return [];
        }

        $found = [];
        foreach (glob($providersDir.'/*.php') ?: [] as $file) {
            $found = array_merge($found, $this->getFilesRegisteredWithMiddlewareInFile($file, $middlewareName, $routesFrom));
        }

        return $found;
    }

    /**
     * Finds route files registered on a group carrying middlewareName in the given PHP file,
     * read as {@see self::filesGroupsApply()} reads them. Excluding the name, which Laravel
     * matches exactly, at any level wins.
     *
     * @return array<string>
     */
    private function getFilesRegisteredWithMiddlewareInFile(string $filePath, string $middlewareName, bool $routesFrom = false): array
    {
        return $this->filesGroupsApply(
            $filePath,
            fn (Node\Expr $entry): bool => $entry instanceof String_ && $entry->value === $middlewareName,
            $routesFrom,
        );
    }

    /**
     * The route files groups in $filePath load that $judge says their groups apply to them:
     * a group enclosing the load names a matching middleware in the last ->middleware(...)
     * call on its chain, or in its 'middleware' attribute. Laravel merges the middleware
     * down nested groups. A group that excludes a matching middleware through
     * ->withoutMiddleware(...) or its 'excluded_middleware' attribute drops the file. With
     * $routesFrom, $filePath is a service provider whose loadRoutesFrom() calls are read as
     * requires (see {@see self::providerGroupRegistrations()}).
     *
     * @param  Closure(Node\Expr): bool  $judge
     * @return array<string>
     */
    private function filesGroupsApply(string $filePath, Closure $judge, bool $routesFrom = false): array
    {
        $found = [];
        foreach ($routesFrom ? $this->providerGroupRegistrations($filePath) : $this->groupRegistrations($filePath) as $registration) {
            $applied = false;
            foreach ($registration['calls'] as $call) {
                if ($this->anyEntry($this->groupEntries($call, 'withoutmiddleware', 'excluded_middleware'), $judge)) {
                    continue 2;
                }
                $applied = $applied || $this->anyEntry($this->groupEntries($call, 'middleware', 'middleware'), $judge);
            }
            if ($applied) {
                $found[] = $registration['file'];
            }
        }

        return $found;
    }

    /**
     * The middleware a group call lists through its chain's ->$chainMethod(...) calls
     * (lowercase), read as {@see self::chainEntries()} reads them, and under $attributeKey
     * in its attribute array.
     *
     * @return array<Node\Expr>
     */
    private function groupEntries(MethodCall|StaticCall $call, string $chainMethod, string $attributeKey): array
    {
        return [
            ...($call instanceof MethodCall ? $this->chainEntries($call->var, $chainMethod) : []),
            ...$this->groupAttributeEntries($call->args, $attributeKey),
        ];
    }

    /**
     * The calls of the chain a call ends, root first, as they set the attributes of the
     * registrar its group() registers routes with: the chain as written, ending with the call,
     * continued, where a link is made on a variable holding a registrar, through the calls that
     * built that registrar and set its attributes, as the walk of the tree reads the variable
     * (see {@see self::HELD_VALUE}), less the group() calls earlier statements made, which
     * registered their own routes. The chain is continued that way only when it then starts at
     * the router (see {@see self::isRouteRoot()} and {@see self::HELD_ROUTER}), and then ends
     * at the last group() written in it, as a call after that changes the registrar only for
     * later groups. Each ->attribute(...) call is read as the call it stands for (see
     * {@see self::attributeStandIn()}). A variable is read only in a
     * tree this parser has walked: a file its other methods read, or a tree given to
     * {@see self::routerGroupRoutes()} or {@see self::routerGroupCalls()}.
     *
     * @return non-empty-list<MethodCall|StaticCall>
     *
     * @internal An implementation detail of authentication-authorization and csrf-protection, outside this package's backward-compatibility promise.
     */
    public function groupChain(MethodCall|StaticCall $call): array
    {
        $written = [$call];
        $node = $call;
        while ($node instanceof MethodCall && ($node->var instanceof MethodCall || $node->var instanceof StaticCall)) {
            $node = $node->var;
            array_unshift($written, $node);
        }

        $before = [];
        $held = false;
        $node = $written[0];
        while ($node instanceof MethodCall) {
            $value = self::heldValue($node->var);
            $held = $held || $value !== $node->var;
            if (! $value instanceof MethodCall && ! $value instanceof StaticCall) {
                break;
            }
            $node = $value;
            // A group() an earlier statement made registered its own routes
            if (! $node->name instanceof Identifier || $node->name->toLowerString() !== 'group') {
                array_unshift($before, $node);
            }
        }
        $root = $node instanceof MethodCall ? self::heldValue($node->var) : $node->class;
        if (! $held || ! ($this->isRouteRoot($root, []) || $root->getAttribute(self::HELD_ROUTER) === true)) {
            return array_map($this->attributeStandIn(...), $written);
        }

        // The group() the call registers runs with the attributes set before it; a call after
        // it changes the registrar for later groups only
        $last = count($written) - 1;
        foreach ($written as $index => $link) {
            if ($link->name instanceof Identifier && $link->name->toLowerString() === 'group') {
                $last = $index;
            }
        }

        return array_map($this->attributeStandIn(...), [...$before, ...array_slice($written, 0, $last + 1)]);
    }

    /**
     * The method-call chain a chain with nullsafe calls stands for: each ?-> read as ->, as on
     * a variable known to hold a route or a registrar it never short-circuits, so
     * $route?->middleware('web') reads as $route->middleware('web'). A chain with none is
     * returned as it is. The receiver and the arguments are the chain's own nodes, and the
     * same stand-in is returned for a call each time.
     *
     * @internal An implementation detail of csrf-protection and of this class itself, outside this package's backward-compatibility promise.
     */
    public function nullsafeStandIn(MethodCall|Node\Expr\NullsafeMethodCall $call): MethodCall
    {
        if (isset($this->nullsafeStandIns[$call])) {
            return $this->nullsafeStandIns[$call];
        }

        $var = $call->var instanceof MethodCall || $call->var instanceof Node\Expr\NullsafeMethodCall
            ? $this->nullsafeStandIn($call->var)
            : $call->var;
        $standIn = $call instanceof MethodCall && $var === $call->var
            ? $call
            : new MethodCall($var, $call->name, $call->args, $call->getAttributes());

        return $this->nullsafeStandIns[$call] = $standIn;
    }

    /**
     * The call an ->attribute($key, $value) call stands for, as RouteRegistrar::attribute()
     * sets the attribute the method of that name does: ->$key($value), so
     * ->attribute('middleware', ['auth']) reads as ->middleware(['auth']). The value is the
     * second argument, or the one named value:; any further argument is ignored, as PHP
     * ignores it. A call whose key is not a literal string, or whose arguments are unpacked,
     * stands for itself and is read as setting nothing. So does any other call. The same
     * stand-in is returned for a call each time.
     *
     * @internal An implementation detail of csrf-protection, login-throttling and of this class itself, outside this package's backward-compatibility promise.
     */
    public function attributeStandIn(MethodCall|StaticCall $call): MethodCall|StaticCall
    {
        if (! $call->name instanceof Identifier || $call->name->toLowerString() !== 'attribute') {
            return $call;
        }
        if (isset($this->standIns[$call])) {
            return $this->standIns[$call];
        }

        $arguments = [];
        foreach ($call->args as $position => $arg) {
            if (! $arg instanceof Node\Arg || $arg->unpack) {
                return $call;
            }
            $arguments[$arg->name !== null ? $arg->name->toString() : [0 => 'key', 1 => 'value'][$position] ?? ''] ??= $arg->value;
        }

        $key = $arguments['key'] ?? null;
        if (! $key instanceof String_) {
            return $call;
        }
        $args = isset($arguments['value']) ? [new Node\Arg($arguments['value'])] : [];
        $identifier = new Identifier($key->value, $call->name->getAttributes());

        return $this->standIns[$call] = $call instanceof MethodCall
            ? new MethodCall($call->var, $identifier, $args, $call->getAttributes())
            : new StaticCall($call->class, $identifier, $args, $call->getAttributes());
    }

    /**
     * Route files the groups in $source load, each with the group calls it inherits
     * middleware from, outermost first: a path argument, ->group(base_path('...')) or
     * ->group(__DIR__.'/...'), which Router::loadRoutes() requires, each such path in a
     * list read as {@see self::groupRoutes()} reads it, or a file
     * require'd/include'd inside a group's closure, at any depth of nested groups. Each
     * file is read once, with class names resolved for matching.
     *
     * @return list<array{file: string, calls: non-empty-list<MethodCall|StaticCall>}>
     */
    private function groupRegistrations(string $source): array
    {
        $registrations = [];
        foreach ($this->routeFileLoads($source) as $load) {
            if ($load['calls'] !== []) {
                $registrations[] = ['file' => $load['file'], 'calls' => $load['calls']];
            }
        }

        return $registrations;
    }

    /**
     * The registrations {@see self::groupRegistrations()} reads in a service provider, with
     * each $this->loadRoutesFrom(...) inside a group read as a require there, in the order
     * the walk meets them.
     *
     * @return list<array{file: string, calls: non-empty-list<MethodCall|StaticCall>}>
     */
    private function providerGroupRegistrations(string $source): array
    {
        $walk = $this->walkFile($source);
        $loads = [...$walk['loads'], ...$walk['routesFrom']];
        usort($loads, fn (array $a, array $b): int => $a['node']->getStartFilePos() <=> $b['node']->getStartFilePos());

        $registrations = [];
        foreach ($loads as $load) {
            if ($load['calls'] !== []) {
                $registrations[] = ['file' => $load['file'], 'calls' => $load['calls']];
            }
        }

        return $registrations;
    }

    /**
     * The route files $source loads: those {@see self::groupRegistrations()} reads, and
     * the files it require's/include's outside any group, with no group calls.
     *
     * @return list<array{file: string, calls: list<MethodCall|StaticCall>, node: Node}>
     */
    private function routeFileLoads(string $source): array
    {
        return $this->walkFile($source)['loads'];
    }

    /**
     * The group(...) calls in a tree that are made on the router (see
     * {@see self::isGroupCall()}), keyed by spl_object_id(), so a caller reading the same
     * tree can tell a route group from a group() on another object.
     *
     * @param  array<Node>  $ast
     * @param  ?string  $file  The file the tree is read from (see {@see self::routerGroupRoutes()})
     * @return array<int, true>
     *
     * @internal An implementation detail of login-throttling, outside this package's backward-compatibility promise.
     */
    public function routerGroupCalls(array $ast, ?string $file = null): array
    {
        return array_fill_keys(array_keys($this->routerGroupRoutes($ast, $file)), true);
    }

    /**
     * The routes each group(...) call {@see self::routerGroupCalls()} finds loads, keyed by
     * spl_object_id(), as {@see self::groupRoutes()} reads them, with a variable holding route
     * paths read as those paths (see {@see self::assignedPaths()}).
     *
     * @param  array<Node>  $ast
     * @param  ?string  $file  The file the tree is read from, whose variables are read up to a require only when no other scope may include it (see {@see self::pathBindings()}); unknown, they are not read past one
     * @return array<int, list<Node\Expr>>
     *
     * @internal An implementation detail of csrf-protection and of this class itself, outside this package's backward-compatibility promise.
     */
    public function routerGroupRoutes(array $ast, ?string $file = null): array
    {
        $walk = ['loads' => [], 'routesFrom' => [], 'closures' => [], 'groups' => [], 'stacks' => [], 'held' => [], 'unfollowed' => [], 'excluding' => [], 'bindings' => [], 'unread' => false];
        $routers = [];
        $paths = [];
        $values = [];
        $ast = $this->resolveNamesForMatching($ast);
        // A tree handed in is a route file's (see isRouteFile())
        $alone = $file !== null ? fn (): bool => ! $this->includedIntoAnotherScope($file) : false;
        $walk['bindings'] = $this->pathBindings($this->scopeStatements($ast), [], false, alone: $alone)['bindings'];
        foreach ($ast as $node) {
            $this->walkRouteNode($node, [], $routers, $paths, $values, null, $walk);
        }

        return $walk['groups'];
    }

    /**
     * The closures and arrow functions router group(...) calls run through a variable, one
     * entry per group that runs one, with that group call last in its calls, after the group
     * calls whose arrow function callbacks hold it in the same function scope, outermost first,
     * as those run it in turn, and with the lines of the closure whose routes are known to be
     * its own, which the groups that run it reach with their exclusions (see
     * {@see self::heldClosureLines()}). Only a variable
     * that only router groups run is read: its function scope assigns it once, a closure or an
     * arrow function, and every other read of it there is a group's routes argument (see
     * {@see self::routesArgument()}), or an item of a list given as one, made in that scope,
     * outside any arrow function but a group's callback, given the value the walk holds for it
     * (see {@see self::HELD_VALUE}), or, with $loops, for one a loop body assigns, in a later
     * statement of that body (see {@see self::LOOP_HELD_CLOSURE}), unless the tree or the
     * project excludes middleware this cannot read (see projectExcludesUnreadMiddleware()).
     * Any other read, such as a direct call, call_user_func(), another call's argument, a
     * copy, a use() capture or a read inside any other arrow function, may run it elsewhere,
     * and a scope that names a variable by an expression, such as \${'name'} or \$\$name, or
     * calls compact() or get_defined_vars(), may read any of its variables, so none of those
     * is returned. Nor is one more than MAX_HELD_RUNS groups run.
     *
     * Only a scope this follows is read: the file's, a closure a router group is given in a
     * scope this follows, and a closure returned here. Any other function, such as a declared
     * function, a method or a closure only called or passed on, may run anywhere, under any
     * group, so the closures held in its scope are not returned, and it is returned as
     * unfollowed, with each arrow function outside a group's callbacks, and each closure past
     * MAX_HELD_RUNS, when it holds a call that registers a route (see registeringCalls()): one
     * that registers none, such as a route's action, hides no route. Each node is read once.
     *
     * Without $fileScope, the file's own scope is not followed either, as another scope may
     * include the file and read its variables (see {@see self::includedIntoAnotherScope()}).
     * Given as a callable, it is asked only when the file's own scope holds a closure this
     * would otherwise return, so no other file is read for a file that holds none.
     * The last list is the lines the callbacks of groups that exclude middleware open and close
     * on, ascending, which no group running a held closure reaches (see heldClosureLines()).
     *
     * Reads the {@see self::HELD_VALUE} attributes, so a walk of this parser must have read the
     * same tree, such as {@see self::routerGroupRoutes()}.
     *
     * @param  array<Node>  $ast
     * @param  array<int, true>  $routerGroups  See {@see self::routerGroupCalls()}
     * @param  bool|(Closure(): bool)  $fileScope  Whether the file's own scope is followed
     * @param  bool  $loops  Whether a closure a loop body assigns and runs is read
     * @return array{runs: list<array{closure: Node\Expr\Closure|Node\Expr\ArrowFunction, calls: non-empty-list<MethodCall|StaticCall>, lines: list<array{start: int, end: int}>}>, unfollowed: list<Node\FunctionLike>, excluding: list<int>}
     *
     * @internal An implementation detail of login-throttling and of this class itself, outside this package's backward-compatibility promise.
     */
    public function groupHeldClosures(array $ast, array $routerGroups, bool|Closure $fileScope = true, bool $loops = false): array
    {
        $loops = $loops && $this->readsLoopHeldClosures($ast);
        $runs = [];
        $unfollowed = [];
        // The closures this reads as run: the groups' closure callbacks and the held closures
        $followed = [];
        // The callbacks of the groups that exclude middleware, which reaches only the lines
        // strictly inside them as login-throttling reads lines
        $excluding = [];
        // Each scope's statements, with the function whose body they are, null for the file's
        $scopes = [$this->scopeStatements($ast)];
        $owners = [null];
        while ($scopes !== []) {
            $statements = array_pop($scopes);
            $function = array_pop($owners);
            if ($function !== null && ! isset($followed[spl_object_id($function)])) {
                $unfollowed[] = $function;

                continue;
            }

            $assigned = [];
            $read = [];
            $grouped = [];
            $groupArguments = [];
            // The group calls each arrow function callback in this scope runs under
            $callbacks = [];
            $arrows = [];
            $opaque = false;
            // Each node with the group calls whose arrow function callbacks hold it, null inside
            // any other arrow function in this scope
            $pending = array_map(fn (Node $node): array => [$node, []], $statements);
            while ($pending !== []) {
                [$node, $calls] = array_pop($pending);
                if ($node instanceof Node\FunctionLike && ! $node instanceof Node\Expr\ArrowFunction) {
                    // A closure's use() captures are this scope's reads; its body is a scope of its own
                    foreach ($node instanceof Node\Expr\Closure ? $node->uses : [] as $use) {
                        $pending[] = [$use->var, $calls];
                    }
                    $scopes[] = $node->getStmts() ?? [];
                    $owners[] = $node;

                    continue;
                }
                if (($node instanceof FuncCall && $this->isFunction($node, ['compact', 'get_defined_vars']))
                    || ($node instanceof Node\Expr\Variable && ! is_string($node->name))) {
                    $opaque = true;
                }

                $children = $this->childNodes($node);
                $inner = $calls;
                if ($node instanceof Node\Expr\ArrowFunction) {
                    $inner = $callbacks[spl_object_id($node)] ?? null;
                    if ($inner === null) {
                        $arrows[] = $node;
                    }
                } elseif ($node instanceof Node\Expr\Assign && $node->var instanceof Node\Expr\Variable && is_string($node->var->name)) {
                    $assigned[$node->var->name][] = $node->expr;
                    $children = [$node->expr];
                } elseif ($node instanceof Node\Expr\Variable && is_string($node->name) && ! isset($groupArguments[spl_object_id($node)])) {
                    $read[$node->name] = true;
                } elseif (($node instanceof MethodCall || $node instanceof StaticCall) && isset($routerGroups[spl_object_id($node)])
                    && $this->groupEntries($node, 'withoutmiddleware', 'excluded_middleware') !== []) {
                    foreach ($this->routesEntries($node->args) as $entry) {
                        if ($entry instanceof Node\Expr\Closure || $entry instanceof Node\Expr\ArrowFunction) {
                            $excluding[] = $entry;
                        }
                    }
                }
                if (($node instanceof MethodCall || $node instanceof StaticCall) && $calls !== null && isset($routerGroups[spl_object_id($node)])) {
                    foreach ($this->routesEntries($node->args) as $entry) {
                        if ($entry instanceof Node\Expr\Variable && is_string($entry->name)) {
                            $grouped[$entry->name][] = [[...$calls, $node], $entry];
                            $groupArguments[spl_object_id($entry)] = true;
                        } elseif ($entry instanceof Node\Expr\ArrowFunction) {
                            $callbacks[spl_object_id($entry)] = [...$calls, $node];
                        } elseif ($entry instanceof Node\Expr\Closure) {
                            $followed[spl_object_id($entry)] = true;
                        }
                    }
                }

                foreach ($children as $child) {
                    $pending[] = [$child, $inner];
                }
            }

            foreach ($opaque ? [] : $grouped as $name => $reads) {
                $value = count($assigned[$name] ?? []) === 1 ? $assigned[$name][0] : null;
                if (isset($read[$name]) || ! ($value instanceof Node\Expr\Closure || $value instanceof Node\Expr\ArrowFunction)) {
                    continue;
                }
                foreach ($reads as [, $variable]) {
                    if ($variable->getAttribute(self::HELD_VALUE) !== $value && (! $loops || $variable->getAttribute(self::LOOP_HELD_CLOSURE) !== $value)) {
                        continue 2;
                    }
                }
                // Past MAX_HELD_RUNS groups, or with runs that may register the same routes and
                // disagree, the closure is left as written, as is one in a file's own scope that
                // another scope may include
                if (count($reads) > self::MAX_HELD_RUNS || $this->runsDisagree(array_column($reads, 0))) {
                    continue;
                }
                if ($function === null && $fileScope instanceof Closure) {
                    $fileScope = $fileScope();
                }
                if ($function === null && $fileScope === false) {
                    continue;
                }
                $followed[spl_object_id($value)] = true;
                foreach ($reads as [$calls]) {
                    $runs[] = ['closure' => $value, 'calls' => $calls];
                }
            }
            foreach ($arrows as $arrow) {
                if (! isset($followed[spl_object_id($arrow)])) {
                    $unfollowed[] = $arrow;
                }
            }
        }

        usort($unfollowed, fn (Node $a, Node $b): int => $a->getStartFilePos() <=> $b->getStartFilePos());
        $excludingLines = self::excludingLines($excluding);
        $registering = $this->registeringCalls($ast);
        // Only a function that registers routes itself can hide routes from the groups
        $registeringStarts = array_map(fn (Node $call): int => $call->getStartFilePos(), $registering);
        $unfollowed = array_values(array_filter($unfollowed, function (Node $function) use ($registering, $registeringStarts): bool {
            $at = self::firstAtOrAfter($registeringStarts, $function->getStartFilePos());

            return $at < count($registering) && $registering[$at]->getEndFilePos() <= $function->getEndFilePos();
        }));

        return ['runs' => $this->withHeldLines($runs, $unfollowed, $excludingLines, $registering), 'unfollowed' => $unfollowed, 'excluding' => $excludingLines];
    }

    /**
     * Each run with the lines of its closure whose routes are known to be its own (see
     * heldClosureLines()), worked out once per closure.
     *
     * @param  list<array{closure: Node\Expr\Closure|Node\Expr\ArrowFunction, calls: non-empty-list<MethodCall|StaticCall>}>  $runs
     * @param  list<Node\FunctionLike>  $unfollowed  The unfollowed functions that register routes, in file order
     * @param  list<int>  $excluding  The lines the callbacks of groups that exclude middleware open and close on, ascending (see excludingLines())
     * @param  list<MethodCall|StaticCall>  $registering  In file order (see registeringCalls())
     * @return list<array{closure: Node\Expr\Closure|Node\Expr\ArrowFunction, calls: non-empty-list<MethodCall|StaticCall>, lines: list<array{start: int, end: int}>}>
     */
    private function withHeldLines(array $runs, array $unfollowed, array $excluding, array $registering): array
    {
        // Each call on every line it spans, which its route may be read on
        $byLine = [];
        foreach ($registering as $call) {
            for ($line = $call->getStartLine(); $line <= $call->getEndLine(); $line++) {
                $byLine[$line][] = $call;
            }
        }
        $unfollowedStarts = array_map(fn (Node $function): int => $function->getStartFilePos(), $unfollowed);

        $lines = [];
        $withLines = [];
        foreach ($runs as $run) {
            $closure = $run['closure'];
            $lines[spl_object_id($closure)] ??= $this->heldClosureLines(
                $closure,
                self::nodesWithin($unfollowed, $unfollowedStarts, $closure),
                $excluding,
                $byLine,
            );
            $withLines[] = [...$run, 'lines' => $lines[spl_object_id($closure)]];
        }

        return $withLines;
    }

    /**
     * The lines of a closure a group runs through a variable whose routes are known to be its
     * own, so the groups that run it reach them, their exclusions included, as login-throttling
     * reads routes by line: all of them but those strictly inside a function in it this does not
     * follow that registers routes, which may run anywhere; those that open or close the closure
     * or such a function where a call that registers a route, spanning the line, is outside the
     * closure or inside such a function; and those that open or close a group's callback whose
     * group excludes middleware, in the closure or around it, which reaches only the lines
     * strictly inside that callback.
     *
     * @param  list<Node\FunctionLike>  $unfollowed  The unfollowed functions in the closure that register routes
     * @param  list<int>  $excluding  The lines the callbacks of groups that exclude middleware open and close on, ascending
     * @param  array<int, list<MethodCall|StaticCall>>  $registering  The calls that register routes, on each line they span
     * @return list<array{start: int, end: int}>
     */
    private function heldClosureLines(Node\Expr\Closure|Node\Expr\ArrowFunction $closure, array $unfollowed, array $excluding, array $registering): array
    {
        $spans = [];
        $boundaries = [$closure->getStartLine() => [], $closure->getEndLine() => []];
        foreach ($unfollowed as $function) {
            $spans[] = [$function->getStartLine() + 1, $function->getEndLine() - 1];
            $boundaries[$function->getStartLine()][] = $function;
            $boundaries[$function->getEndLine()][] = $function;
        }
        for ($at = self::firstAtOrAfter($excluding, $closure->getStartLine()); $at < count($excluding) && $excluding[$at] <= $closure->getEndLine(); $at++) {
            $spans[] = [$excluding[$at], $excluding[$at]];
        }

        $within = fn (Node $node, Node $outer): bool => $node->getStartFilePos() >= $outer->getStartFilePos() && $node->getEndFilePos() <= $outer->getEndFilePos();
        foreach ($boundaries as $line => $functions) {
            foreach ($registering[$line] ?? [] as $call) {
                if (! $within($call, $closure) || array_filter($functions, fn (Node $function): bool => $within($call, $function)) !== []) {
                    $spans[] = [$line, $line];

                    break;
                }
            }
        }
        sort($spans);

        return self::withoutSpans([['start' => $closure->getStartLine(), 'end' => $closure->getEndLine()]], $spans);
    }

    /**
     * The nodes among these, in file order, that sit inside $outer, found by where they start.
     *
     * @template T of Node
     *
     * @param  list<T>  $nodes  In file order
     * @param  list<int>  $starts  Where each of them starts
     * @return list<T>
     */
    private static function nodesWithin(array $nodes, array $starts, Node $outer): array
    {
        $within = [];
        for ($at = self::firstAtOrAfter($starts, $outer->getStartFilePos()); $at < count($nodes) && $starts[$at] <= $outer->getEndFilePos(); $at++) {
            if ($nodes[$at] !== $outer) {
                $within[] = $nodes[$at];
            }
        }

        return $within;
    }

    /**
     * The calls in a tree that may register a route, in file order: a route registration (see
     * ROUTE_REGISTRATIONS), controller(), redirect(), permanentRedirect(), view() or fallback()
     * on anything, and Auth::routes(), read once each.
     *
     * @param  array<Node>  $ast
     * @return list<MethodCall|StaticCall>
     */
    private function registeringCalls(array $ast): array
    {
        $names = [...self::ROUTE_REGISTRATIONS, 'controller', 'redirect', 'permanentredirect', 'view', 'fallback'];
        $calls = [];
        $pending = $ast;
        while ($pending !== []) {
            $node = array_pop($pending);
            if (($node instanceof MethodCall || $node instanceof StaticCall) && $node->name instanceof Identifier
                && (in_array($node->name->toLowerString(), $names, true)
                    || ($node instanceof StaticCall && $node->name->toLowerString() === 'routes' && $node->class instanceof Node\Name && strcasecmp($node->class->getLast(), 'Auth') === 0))) {
                $calls[] = $node;
            }
            array_push($pending, ...$this->childNodes($node));
        }
        usort($calls, fn (Node $a, Node $b): int => $a->getStartFilePos() <=> $b->getStartFilePos());

        return $calls;
    }

    /**
     * The lines these callbacks open and close on, ascending, each once.
     *
     * @param  list<Node\Expr\Closure|Node\Expr\ArrowFunction>  $callbacks
     * @return list<int>
     */
    private static function excludingLines(array $callbacks): array
    {
        $lines = [];
        foreach ($callbacks as $callback) {
            $lines[$callback->getStartLine()] = true;
            $lines[$callback->getEndLine()] = true;
        }
        $lines = array_keys($lines);
        sort($lines);

        return $lines;
    }

    /**
     * Whether two of these runs of one closure may register the same routes, under the same
     * prefix and domain as far as their group calls show, or one this cannot read, and apply
     * them differently: one throttles and the other does not, or they exclude different
     * middleware. Laravel keeps the last route registered for a method and URI, so which run
     * a route keeps is not read, and the closure is left as written.
     *
     * @param  list<non-empty-list<MethodCall|StaticCall>>  $runs  The group calls of each run, ending with the one that runs the closure
     */
    private function runsDisagree(array $runs): bool
    {
        $printer = new Standard;
        $signatures = [];
        $unread = [];
        foreach ($runs as $calls) {
            $excluded = [];
            foreach ($calls as $call) {
                foreach ($this->groupEntries($call, 'withoutmiddleware', 'excluded_middleware') as $entry) {
                    $excluded[] = $printer->prettyPrintExpr($entry);
                }
            }
            sort($excluded);
            $signature = serialize([$this->groupsThrottle($calls), $excluded]);
            $scope = $this->runScope($calls);
            if ($scope === null) {
                $unread[$signature] = true;
            } else {
                $signatures[$scope][$signature] = true;
            }
        }

        // A run whose scope is not read may share it with any other
        foreach ($signatures as $scoped) {
            if (count($scoped + $unread) > 1) {
                return true;
            }
        }

        return count($unread) > 1;
    }

    /**
     * The prefix and domain one run's group calls give the routes, as written, or null when one
     * of them cannot be read: a value other than a string literal, an attribute array this
     * cannot read, or a chain that starts at a variable whose value is not known.
     *
     * @param  non-empty-list<MethodCall|StaticCall>  $calls
     */
    private function runScope(array $calls): ?string
    {
        $parts = [];
        foreach ($calls as $call) {
            foreach ($call->args as $index => $arg) {
                if ($arg instanceof Node\Arg && ($arg->name !== null ? $arg->name->toString() === 'attributes' : $index === 0 && count($call->args) > 1)
                    && ! self::heldValue($arg->value) instanceof Node\Expr\Array_) {
                    return null;
                }
            }
            $root = $call instanceof MethodCall ? self::heldValue($call->var) : null;
            while ($root instanceof MethodCall) {
                $root = self::heldValue($root->var);
            }
            if ($root instanceof Node\Expr\Variable) {
                return null;
            }
            foreach (['prefix', 'domain'] as $attribute) {
                $entries = [
                    ...($call instanceof MethodCall ? $this->chainEntries($call->var, $attribute) : []),
                    ...$this->groupAttributeEntries($call->args, $attribute),
                ];
                foreach ($entries as $entry) {
                    if (! $entry instanceof String_) {
                        return null;
                    }
                    $parts[] = $attribute.':'.$entry->value;
                }
            }
        }

        return implode('|', $parts);
    }

    /**
     * The entries of a group's routes argument (see {@see self::routesArgument()}), as
     * Router::group() reads it through Arr::wrap(): each item of a list, other than one spread
     * or taken by reference, or the value itself.
     *
     * @param  array<Node>  $args  Raw argument list; only plain Args carry a value.
     * @return list<Node\Expr>
     */
    private function routesEntries(array $args): array
    {
        $routes = $this->routesArgument($args)?->value;
        if (! $routes instanceof Node\Expr\Array_) {
            return $routes !== null ? [$routes] : [];
        }

        $entries = [];
        foreach ($routes->items as $item) {
            if ($item instanceof Node\Expr\ArrayItem && ! $item->unpack && ! $item->byRef) {
                $entries[] = $item->value;
            }
        }

        return $entries;
    }

    /**
     * Whether a file may run inside another file's scope, sharing its variables: a require or
     * include in a route file, bootstrap/app.php or any file under app/ resolves to it, or one
     * there names a file this cannot read, or a file there that names require or include does
     * not parse, or a file or a folder there cannot be read. A route file Laravel loads itself,
     * through a group given its path, withRouting() or loadRoutesFrom(), runs in a method of its
     * own. The files are read once per instance, only those whose text names require or
     * include, and with a parser of their own, so a file the analysis does not read leaves no
     * parse failure in the shared log.
     *
     * @internal An implementation detail of login-throttling and of this class itself, outside this package's backward-compatibility promise.
     */
    public function includedIntoAnotherScope(string $path): bool
    {
        if ($this->includes === null) {
            $targets = [];
            $unread = false;
            $parser = (new ParserFactory)->createForNewestSupportedVersion();
            $files = [$this->basePath.'/bootstrap/app.php'];
            foreach (['routes', 'app'] as $folder) {
                try {
                    array_push($files, ...$this->phpFilesUnder($folder));
                } catch (UnexpectedValueException) {
                    // A folder it cannot open may hold a file that includes any of them
                    $unread = true;
                }
            }
            foreach ($files as $file) {
                if (is_file($file) && ! is_readable($file)) {
                    $unread = true;

                    continue;
                }
                $code = is_file($file) ? file_get_contents($file) : false;
                if ($code === false || preg_match('/\b(?:require|include)(?:_once)?\b/i', $code) !== 1) {
                    continue;
                }
                try {
                    $pending = $parser->parse($code) ?? [];
                } catch (Error) {
                    $unread = true;

                    continue;
                }
                while ($pending !== []) {
                    $node = array_pop($pending);
                    if ($node instanceof Include_) {
                        $target = $this->includedFile($node, dirname($file));
                        if ($target !== null) {
                            $targets[$target] = true;
                        } else {
                            $unread = true;
                        }
                    }
                    array_push($pending, ...$this->childNodes($node));
                }
            }
            $this->includes = [$targets, $unread];
        }

        $normalized = $this->normalizePath($path);

        return $this->includes[1] || ($normalized !== null && isset($this->includes[0][$normalized]));
    }

    /**
     * Whether a file is a route file, one under routes/: Laravel requires it inside
     * RouteFileRegistrar::register(), so its variables are that method's locals, which neither
     * \$GLOBALS nor a global statement reaches, as they reach those of bootstrap/app.php.
     */
    private function isRouteFile(string $path): bool
    {
        $routes = realpath($this->basePath.'/routes');
        $real = realpath($path);

        return $routes !== false && $real !== false && str_starts_with($real, $routes.DIRECTORY_SEPARATOR);
    }

    /**
     * One walk of a file, with class names resolved for matching, read once per file. A
     * route file's own variables are no globals (see {@see self::isRouteFile()}).
     *
     * @return RouteFileWalk
     */
    private function walkFile(string $path): array
    {
        if (! isset($this->walks[$path])) {
            $walk = ['loads' => [], 'routesFrom' => [], 'closures' => [], 'groups' => [], 'stacks' => [], 'held' => [], 'unfollowed' => [], 'excluding' => [], 'bindings' => [], 'unread' => false];
            $routers = [];
            $paths = [];
            $values = [];
            if (file_exists($path)) {
                $ast = $this->resolveNamesForMatching($this->parser->parseFile($path));
                $this->annotateComputedPaths($ast);
                $globals = ! $this->isRouteFile($path);
                $walk['bindings'] = $globals && $this->touchesGlobals($ast) ? [] : $this->pathBindings($this->scopeStatements($ast), [], $globals, true, alone: fn (): bool => ! $this->includedIntoAnotherScope($path))['bindings'];
                foreach ($ast as $node) {
                    $this->walkRouteNode($node, [], $routers, $paths, $values, dirname($path), $walk);
                }
                [$walk['held'], $walk['unfollowed'], $walk['excluding']] = $this->heldClosureRuns($ast, $walk['stacks'], fn (): bool => ! $this->includedIntoAnotherScope($path));
            }
            $this->walks[$path] = $walk;
        }

        return $this->walks[$path];
    }

    /**
     * Walk one node, recording into $walk the route files it loads (a require/include, or
     * a group path argument), each with the group calls enclosing the load, which may be
     * none; each group closure with the group calls enclosing it, ending with its own; and
     * each group call made on the router.
     *
     * Variables that hold the router are tracked per function scope, in the order the code
     * runs: see {@see self::functionRouters()}, and a variable assigned the router, or a
     * call chain on it, holds it until it is assigned something else. Variables that hold
     * route paths are tracked per function scope too (see {@see self::functionVariables()}), but
     * only through the assignments {@see self::pathBindings()} finds: a group given one
     * loads the paths last assigned to it before the call. Each variable those assignments
     * set is read the same way, and a read of it is given the value as its
     * {@see self::HELD_VALUE} attribute. None of them is known from a statement that requires
     * or includes a file on (see {@see self::pathBindings()}).
     *
     * @param  list<MethodCall|StaticCall>  $groups  The group calls enclosing $node, outermost first
     * @param  array<string, RouterHold>  $routers  Variables that hold the router in this function scope (see {@see self::routerHold()}), null for one the scope assigned something else, which isset() skips as it skips an absent one
     * @param  array<string, non-empty-list<Node\Expr>>  $paths  Variables that hold route paths in this function scope
     * @param  array<string, Node\Expr>  $values  Variables whose value is known in this function scope
     * @param  ?string  $dir  The directory of the file being walked; null records no loads
     * @param  bool  $callback  Whether $node is a group call's callback, which Laravel calls with the router
     * @param  RouteFileWalk  $walk
     */
    private function walkRouteNode(Node $node, array $groups, array &$routers, array &$paths, array &$values, ?string $dir, array &$walk, bool $callback = false): void
    {
        if ($node instanceof Node\FunctionLike) {
            $scope = $this->functionRouters($node, $routers, $callback);
            $scopePaths = $this->functionVariables($node, $paths);
            $scopeValues = $this->functionVariables($node, $values);
            if (! $node instanceof Node\Expr\ArrowFunction) {
                // An imported variable the function writes any other way is not read either
                $writes = $this->pathBindings($node->getStmts() ?? [], $this->references($node), routers: $scope, unread: $walk['unread']);
                $walk['bindings'] += $writes['bindings'];
                $scopePaths = $writes['disabled'] ? [] : array_diff_key($scopePaths, $writes['untracked']);
                $scopeValues = $writes['disabled'] ? [] : array_diff_key($scopeValues, $writes['untracked']);
            }
            foreach ($this->childNodes($node) as $child) {
                $this->walkRouteNode($child, $groups, $scope, $scopePaths, $scopeValues, $dir, $walk);
            }

            return;
        }

        if ($node instanceof Node\Expr\Variable && is_string($node->name) && isset($values[$node->name])) {
            $node->setAttribute(self::HELD_VALUE, $values[$node->name]);
        }

        if ($node instanceof Node\Expr\Assign && $node->var instanceof Node\Expr\Variable && is_string($node->var->name)) {
            $routers[$node->var->name] = $this->routerHold($node->expr, $routers);
        } else {
            // Bound any other way, such as by foreach, list(), ??=, a reference, catch, global
            // or static, a variable is no longer known to hold the router, though its name
            // may still make it one (see isRouteRoot())
            foreach ($this->writtenVariables($node, $routers) as $variable) {
                if (is_string($variable->name) && isset($routers[$variable->name])) {
                    $routers[$variable->name] = self::HOLDS_NAME;
                }
            }
        }

        if ($node instanceof MethodCall && $node->name instanceof Identifier && $node->name->toLowerString() !== 'group'
            && in_array($node->name->toLowerString(), self::REGISTRAR_READS, true)) {
            $hold = $this->routerHold($node->var, $routers, rootOnly: true);
            $node->setAttribute(self::ROUTE_ON_ROUTER, $hold === self::HOLDS_ROUTER || $hold === self::HOLDS_REGISTRAR ? $hold === self::HOLDS_ROUTER : null);
        }

        // The value is read before the variable is written
        $bound = null;
        if ($node instanceof Node\Stmt\Expression && isset($walk['bindings'][spl_object_id($node)])) {
            $value = $node->expr instanceof Node\Expr\Assign
                ? $this->routerChainValue($node->expr->expr, $routers) ?? $node->expr->expr
                : ($this->registrarUpdate($node->expr)[1] ?? $node->expr);
            $bound = [$walk['bindings'][spl_object_id($node)], $this->assignedPaths($value, $paths), $value];
        }

        // A file it requires or includes may write any variable of the scope, so none is
        // known to hold the router past it, nor a value or route paths, as pathBindings() reads
        // none from there; from the start of the statement running it, as what the statement
        // reads before it, such as the receiver of a call it is an argument of, or a loop body
        // the next iteration runs after it, may run after it
        if ($node instanceof Include_ || ($node instanceof Node\Stmt && ! $node instanceof Node\Stmt\Namespace_ && $this->runsInclude([$node]))) {
            foreach ($routers as $name => $hold) {
                if ($hold !== null) {
                    $routers[$name] = self::HOLDS_NAME;
                }
            }
            $paths = [];
            $values = [];
        }

        if ($node instanceof Include_ && $dir !== null) {
            $path = $this->includedFile($node, $dir);
            if ($path !== null) {
                $walk['loads'][] = ['file' => $path, 'calls' => $groups, 'node' => $node];
            }
        }

        // ServiceProvider::loadRoutesFrom() requires the file where it is called, kept apart
        // from the loads so only getExternalRouteFileLoads() and, when asked to,
        // getGroupRegisteredRouteFiles() and getApiRegisteredRouteFiles() read it
        if ($dir !== null && $this->isLoadRoutesFrom($node)) {
            $first = $this->firstArgument($node);
            $path = $first !== null ? $this->groupRouteFile($first, $dir) : null;
            if ($path !== null) {
                $walk['routesFrom'][] = ['file' => $path, 'calls' => $groups, 'node' => $node];
            }
        }

        // What a group on a registrar variable the walk does not read gives its routes is not known
        $around = $walk['unread'];
        $walk['unread'] = $around || ($node instanceof MethodCall && $node->name instanceof Identifier && $node->name->toLowerString() === 'group' && $this->isUnreadChain($node, $routers, $values));

        if ($this->isGroupCall($node, $routers)) {
            $routes = $this->resolvedRoutes($node->args, $paths);
            $walk['groups'][spl_object_id($node)] = $routes;
            $inner = [...$groups, $node];
            $walk['stacks'][spl_object_id($node)] = $inner;
            foreach ($this->closureArguments($node->args) as $closure) {
                $walk['closures'][] = ['closure' => $closure, 'calls' => $inner];
            }
            foreach ($routes as $entry) {
                $path = $dir !== null ? $this->groupRouteFile($entry, $dir) : null;
                if ($path !== null) {
                    // The group call, not the path, as a path held in a variable was written elsewhere
                    $walk['loads'][] = ['file' => $path, 'calls' => $inner, 'node' => $node];
                } else {
                    $isCallback = $entry instanceof Node\Expr\Closure || $entry instanceof Node\Expr\ArrowFunction;
                    $this->walkRouteNode($entry, $inner, $routers, $paths, $values, $dir, $walk, $isCallback);
                }
            }
            $children = [$node instanceof MethodCall ? $node->var : $node->class];
        } else {
            $children = $this->childNodes($node);
        }

        foreach ($children as $child) {
            $this->walkRouteNode($child, $groups, $routers, $paths, $values, $dir, $walk);
        }
        $walk['unread'] = $around;

        if ($bound !== null) {
            [$name, $assigned, $values[$name]] = $bound;
            if ($assigned !== null) {
                $paths[$name] = $assigned;
            } else {
                unset($paths[$name]);
            }
        }

        // A variable a loop body binds holds the last iteration's value after the loop, which
        // pathBindings() does not read
        if ($node instanceof Node\Stmt\Foreach_ || $node instanceof Node\Stmt\For_ || $node instanceof Node\Stmt\While_ || $node instanceof Node\Stmt\Do_) {
            foreach ($node->stmts as $statement) {
                $name = $walk['bindings'][spl_object_id($statement)] ?? null;
                if ($name !== null) {
                    unset($values[$name], $paths[$name]);
                }
            }
        }
    }

    /**
     * Gives each $this->method('...') call in a class the path the method builds from that
     * string as its {@see self::HELD_VALUE} attribute, when the class declares the method to
     * take one parameter and return nothing but base_path() of a string made of string
     * literals and that parameter, such as base_path("routes/{$name}.php"), as a route
     * service provider may compute the file it registers.
     *
     * @param  array<Node>  $ast
     */
    private function annotateComputedPaths(array $ast): void
    {
        // A provider declares its class at the top of the file or of its namespace block
        foreach ($this->scopeStatements($ast) as $class) {
            if (! $class instanceof Node\Stmt\Class_) {
                continue;
            }

            $templates = [];
            foreach ($class->getMethods() as $method) {
                $template = $this->pathTemplate($method);
                if ($template !== null) {
                    $templates[$method->name->toLowerString()] = $template;
                }
            }

            foreach ($templates === [] ? [] : $this->parser->findNodes($class->stmts, MethodCall::class) as $call) {
                $argument = $call instanceof MethodCall && count($call->args) === 1 ? $this->firstArgument($call) : null;
                if ($call instanceof MethodCall && $argument instanceof String_
                    && $call->var instanceof Node\Expr\Variable && $call->var->name === 'this'
                    && $call->name instanceof Identifier && isset($templates[$call->name->toLowerString()])) {
                    $path = implode('', array_map(fn (?string $part): string => $part ?? $argument->value, $templates[$call->name->toLowerString()]));
                    $call->setAttribute(self::HELD_VALUE, new FuncCall(new Node\Name('base_path'), [new Node\Arg(new String_($path))]));
                }
            }
        }
    }

    /**
     * The string a method returns base_path() of, as its parts in order, null standing for
     * its one parameter, or null when the method is not of that form (see
     * {@see self::annotateComputedPaths()}).
     *
     * @return list<string|null>|null
     */
    private function pathTemplate(Node\Stmt\ClassMethod $method): ?array
    {
        $params = $method->getParams();
        $stmts = $method->getStmts() ?? [];
        $param = $params[0]->var ?? null;
        $return = $stmts[0] ?? null;
        if (count($params) !== 1 || count($stmts) !== 1 || ! $param instanceof Node\Expr\Variable || ! is_string($param->name)
            || ! $return instanceof Node\Stmt\Return_ || ! $return->expr instanceof FuncCall || ! $this->isFunction($return->expr, ['base_path'])) {
            return null;
        }

        $argument = $this->firstArgument($return->expr);

        return $argument === null ? null : $this->templateParts($argument, $param->name);
    }

    /**
     * The parts of a string made of string literals and the variable $param, null standing
     * for the variable, or null when it holds anything else.
     *
     * @return list<string|null>|null
     */
    private function templateParts(Node\Expr $expr, string $param): ?array
    {
        if ($expr instanceof String_) {
            return [$expr->value];
        }

        if ($expr instanceof Node\Expr\Variable) {
            return $expr->name === $param ? [null] : null;
        }

        if ($expr instanceof Concat) {
            $left = $this->templateParts($expr->left, $param);
            $right = $this->templateParts($expr->right, $param);

            return $left === null || $right === null ? null : [...$left, ...$right];
        }

        if ($expr instanceof Node\Scalar\InterpolatedString) {
            $parts = [];
            foreach ($expr->parts as $part) {
                $read = $part instanceof Node\InterpolatedStringPart ? [$part->value] : $this->templateParts($part, $param);
                if ($read === null) {
                    return null;
                }
                array_push($parts, ...$read);
            }

            return $parts;
        }

        return null;
    }

    /**
     * The routes a group() call loads, as {@see self::groupRoutes()} reads them, with each
     * variable that holds route paths in this scope read as those paths, and each
     * $this->method('...') call whose path {@see self::annotateComputedPaths()} reads as it.
     *
     * @param  array<Node>  $args  Raw argument list; only plain Args carry a value.
     * @param  array<string, non-empty-list<Node\Expr>>  $paths
     * @return list<Node\Expr>
     */
    private function resolvedRoutes(array $args, array $paths): array
    {
        $routes = [];
        foreach ($this->groupRoutes($args) as $entry) {
            $computed = $entry instanceof MethodCall ? $entry->getAttribute(self::HELD_VALUE) : null;
            if ($entry instanceof Node\Expr\Variable && is_string($entry->name) && isset($paths[$entry->name])) {
                array_push($routes, ...$paths[$entry->name]);
            } elseif ($computed instanceof Node\Expr) {
                $routes[] = $computed;
            } else {
                $routes[] = $entry;
            }
        }

        return $routes;
    }

    /**
     * The route paths a variable assigned $expr holds: a path {@see self::groupRouteFile()}
     * reads, a variable holding paths, or a non-empty list of them, each kept once. Null for
     * anything else, which leaves the variable unread.
     *
     * @param  array<string, non-empty-list<Node\Expr>>  $paths
     * @return non-empty-list<Node\Expr>|null
     */
    private function assignedPaths(Node\Expr $expr, array $paths): ?array
    {
        $entries = [$expr];
        if ($expr instanceof Node\Expr\Array_) {
            $entries = [];
            foreach ($expr->items as $item) {
                if (! $item instanceof Node\Expr\ArrayItem || $item->unpack || $item->byRef) {
                    return null;
                }
                $entries[] = $item->value;
            }
        }

        $found = [];
        foreach ($entries as $entry) {
            if ($entry instanceof Node\Expr\Variable && is_string($entry->name) && isset($paths[$entry->name])) {
                foreach ($paths[$entry->name] as $path) {
                    $found[spl_object_id($path)] = $path;
                }
            } elseif (! $entry instanceof String_ && $this->resolveWithRoutingPath($entry, '') !== null) {
                // The directory only completes a path, so any reads its form
                $found[spl_object_id($entry)] = $entry;
            } else {
                return null;
            }
        }

        return $found === [] ? null : array_values($found);
    }

    /**
     * The tracked variables inside a function, such as those that hold route paths: those a
     * closure imports by value through use(), or, in an arrow function, its parent's, as PHP
     * binds them by value, less any parameter of the same name. A variable imported by
     * reference may be written whenever the closure runs, so it is not read.
     *
     * @template T
     *
     * @param  array<string, T>  $outer  The variables of the enclosing scope
     * @return array<string, T>
     */
    private function functionVariables(Node\FunctionLike $function, array $outer): array
    {
        $paths = $function instanceof Node\Expr\ArrowFunction ? $outer : [];
        if ($function instanceof Node\Expr\Closure) {
            foreach ($function->uses as $use) {
                if (! $use->byRef && is_string($use->var->name) && isset($outer[$use->var->name])) {
                    $paths[$use->var->name] = $outer[$use->var->name];
                }
            }
        }

        foreach ($function->getParams() as $param) {
            if ($param->var instanceof Node\Expr\Variable && is_string($param->var->name)) {
                unset($paths[$param->var->name]);
            }
        }

        return $paths;
    }

    /**
     * Marks a group callback's router {@see self::HELD_ROUTER} where a scope assigns a variable
     * a chain on it, when the scope does not write the router and hands on no variable it
     * assigns, as other code may then change what that holds. A call that sets an attribute on
     * the router makes a fresh registrar, so it writes neither.
     *
     * @param  array<Node>  $statements
     * @param  array<int, string>  $candidates
     * @param  array<int, Node\Expr>  $assigned
     * @param  array<string, mixed>  $entry  Variables that hold the router or a registrar on entry
     * @param  callable(array<string, true>): (array<string, true>|null)  $written  The variables the scope writes, given those that hold the router itself, or null when it may write any
     */
    private function markCallbackRouter(array $statements, array $candidates, array $assigned, array $entry, callable $written): void
    {
        $given = array_fill_keys(array_diff(array_keys($entry, self::HOLDS_ROUTER, true), $candidates), true);
        $roots = array_filter(array_map($this->chainRoot(...), $assigned), fn (Node $root): bool => $root instanceof Node\Expr\Variable && is_string($root->name) && isset($given[$root->name]));
        $writes = $roots !== [] ? $written($given) : null;
        if ($writes === null || $this->aliasedVariables($statements, array_fill_keys($candidates, true), false, $candidates, array_diff_key($given, $writes)) !== []) {
            return;
        }
        foreach ($roots as $root) {
            if ($root instanceof Node\Expr\Variable && is_string($root->name) && ! isset($writes[$root->name])) {
                $root->setAttribute(self::HELD_ROUTER, true);
            }
        }
    }

    /**
     * Whether a chain is on a variable that does not hold the router, and groupChain() does not
     * read it to the router: the walk reads no value for it, or one that starts at a router
     * markCallbackRouter() left unmarked.
     *
     * @param  array<string, RouterHold>  $routers
     * @param  array<string, Node\Expr>  $values
     */
    private function isUnreadChain(MethodCall $chain, array $routers, array $values): bool
    {
        $root = $this->chainRoot($chain);
        if (! $root instanceof Node\Expr\Variable || ! is_string($root->name) || (! isset($values[$root->name]) && ($routers[$root->name] ?? null) === self::HOLDS_ROUTER)) {
            return false;
        }
        $root = $this->chainRoot($values[$root->name] ?? $root);
        while (($value = self::heldValue($root)) !== $root) {
            $root = $this->chainRoot($value);
        }

        return $root instanceof Node\Expr\Variable && $root->name !== 'router' && $root->getAttribute(self::HELD_ROUTER) !== true;
    }

    /** What a chain of method calls starts at. */
    private function chainRoot(Node\Expr $node): Node\Expr
    {
        while ($node instanceof MethodCall) {
            $node = $node->var;
        }

        return $node;
    }

    /**
     * The statements a function scope runs in order: the file's, including those of a
     * namespace block, or a function's body.
     *
     * @param  array<Node>  $ast
     * @return array<Node>
     */
    private function scopeStatements(array $ast): array
    {
        $statements = [];
        foreach ($ast as $node) {
            array_push($statements, ...$node instanceof Node\Stmt\Namespace_ ? $node->stmts : [$node]);
        }

        return $statements;
    }

    /**
     * The assignments in one function scope that set a variable the walk reads as route
     * paths, keyed by spl_object_id() of their statement: a `$var = ...;` statement among
     * the scope's own statements, outside any branch or loop, for a variable the scope writes
     * no other way. Any other write, anywhere in the scope, including inside an expression,
     * an arrow function or a branch, or the reference a nested closure imports, leaves the
     * variable unread. So does the whole scope when it can write variables it does not name:
     * through extract(), parse_str() with one argument, eval(), a variable variable,
     * \$GLOBALS, goto, any reference (a by-reference foreach value, array item or
     * destructuring, `=&`, or a closure importing by reference), or a function declared in it
     * that reads a global. Each node is read once by its own scope, and a declared function's
     * body once more for its global statements.
     *
     * A file the scope requires or includes may write any of its variables too, from where it
     * runs, so no assignment from the first statement running one on is read, nor one in a loop
     * running one, and the walk reads no variable from there (see {@see self::walkRouteNode()}).
     * The file may also read any of them, so one holding a route or a closure there, or one a
     * closure or an arrow function made before it reads, is not read at all, as the file may
     * change the route or the registrar, or run the closure's routes elsewhere. A file's own
     * scope whose variables are globals, such as bootstrap/app.php's, is not read at all when
     * it requires or includes a file, nor is that of a file another scope may include, as a
     * reference that scope made may then reach a variable from the file's own require on.
     *
     * A `$var->middleware(...);` statement, a chain of calls that only set registrar
     * attributes (see {@see self::REGISTRAR_ATTRIBUTES}), is read as `$var = $var->...;`, as
     * the registrar returns itself, when $var was last assigned a registrar or a route (see
     * {@see self::registrarChain()}). Such a call anywhere else, or on anything else, such as
     * the router itself, whose middleware() returns a new registrar, leaves the variable
     * unread, as does any other call on the variable but one that only registers routes (see
     * {@see self::mayChangeReceiver()}). So does handing a variable that holds a registrar or
     * a route on to other code (see {@see self::aliasedVariables()}), as they are objects it
     * can change.
     *
     * A variable passed to a call on the router or on the application builder is only read,
     * as none of their methods takes an argument by reference; a variable the scope assigns
     * nothing but a chain on the router counts as the router for this.
     *
     * @param  array<Node>  $statements
     * @param  array<string, true>  $references  Variables that are references on entry, which a callee may write
     * @param  bool  $globals  Whether \$GLOBALS or a function declared in the scope may reach its variables as globals, as they may a file's own unless the file is a route file
     * @param  bool  $fileScope  Whether the scope is a file's own, whose variables \$GLOBALS anywhere in it may reach
     * @param  array<string, mixed>  $routers  Variables that hold the router or a registrar on entry, such as a group callback's router (see {@see self::functionRouters()})
     * @param  bool  $unread  Whether the scope is in a group on a registrar variable that is not read
     * @param  bool|(Closure(): bool)  $alone  Whether no other scope may run the scope's file, sharing its variables (see {@see self::includedIntoAnotherScope()}), as a function's own scope never does; asked only when the scope requires a file
     * @return array{bindings: array<int, string>, untracked: array<string, true>, disabled: bool}
     */
    private function pathBindings(array $statements, array $references = [], bool $globals = true, bool $fileScope = false, array $routers = [], bool $unread = false, bool|Closure $alone = true): array
    {
        $requires = $this->runsInclude($statements);
        if ($requires && (($globals && $fileScope) || ! (is_bool($alone) ? $alone : $alone()))) {
            return ['bindings' => [], 'untracked' => [], 'disabled' => true];
        }
        $entry = $routers;
        // The variables holding the router or a registrar so far, in statement order, so a
        // route or registrar made off one is read as one (see registrarChain())
        $known = $routers;
        $candidates = [];
        $assigned = [];
        $updates = [];
        $direct = [];
        $holdsRegistrar = [];
        // Variables a statement changes as they are read is not read for: one whose loop body
        // changes it before assigning it, which may change another iteration's route, and one
        // holding a route that a statement which may leave the scope, or the iteration that
        // made the route, came between, as the route is registered before it leaves
        $conflicted = [];
        // Per variable, the loop bodies (see loopBodyStatements()) that assigned it so far
        $assignedIn = [];
        // Variables holding a route, and those of them a statement that may leave came after
        $holdsRoute = [];
        $exited = [];
        // Per variable a loop body assigned a route, that loop: after it, the variable holds
        // the last iteration's route, so a statement outside the loop that touches it, other
        // than one assigning it afresh, leaves it unread
        $loopBound = [];
        // Each closure or arrow function a loop body assigns a variable (see markLoopHeldClosures())
        $loopClosures = [];
        // Variables holding a closure, those a closure or an arrow function so far reads, and
        // the assignments from the first statement running a required file on, by
        // spl_object_id() of their statement
        $holdsClosure = [];
        $captured = [];
        $required = false;
        $late = [];
        foreach ($this->loopBodyStatements($statements) as [$statement, $body, $loops]) {
            if ($requires && ! $required) {
                $captured += $this->capturedVariables($statement);
                if ($this->runsInclude([$statement])) {
                    $required = true;
                    $conflicted += array_filter($holdsRoute) + array_filter($holdsClosure) + $captured;
                }
            }
            if ($required) {
                $late[spl_object_id($statement)] = true;
            }
            foreach (array_intersect_key($loopBound, $loopBound !== [] ? $this->namedVariables($statement) : []) as $name => $loop) {
                if (in_array($loop, $loops, true)) {
                    continue;
                }
                $fresh = $statement instanceof Node\Stmt\Expression && $statement->expr instanceof Node\Expr\Assign
                    && $statement->expr->var instanceof Node\Expr\Variable && $statement->expr->var->name === $name;
                if (! $fresh || array_key_exists($name, $this->namedVariables($statement->expr->expr))) {
                    $conflicted[$name] = true;
                }
                unset($loopBound[$name]);
            }

            $value = $statement instanceof Node\Stmt\Expression && $statement->expr instanceof Node\Expr\Assign
                ? $this->routerChainValue($statement->expr->expr, $known)
                : null;
            if ($value !== null && $statement instanceof Node\Stmt\Expression && $statement->expr instanceof Node\Expr\Assign
                && $statement->expr->var instanceof Node\Expr\Variable && is_string($statement->expr->var->name)
                && ($body === 0 || $this->routeChain($value))) {
                $name = $statement->expr->var->name;
                $candidates[spl_object_id($statement)] = $name;
                $assigned[spl_object_id($statement)] = $value;
                $direct[spl_object_id($statement->expr)] = true;
                $assignedIn[$name][$body] = true;
                $holdsRegistrar[$name] = $this->registrarChain($value, $known);
                $holdsRoute[$name] = $this->routeChain($value);
                $holdsClosure[$name] = false;
                unset($exited[$name]);
                if ($body !== 0) {
                    // A route made in a loop body holds no router a later statement makes routes off
                    $loopBound[$name] = $body;
                } elseif ($this->chainOnRouter($value, $known)) {
                    $known[$name] = true;
                } else {
                    unset($known[$name]);
                }
            } elseif ($statement instanceof Node\Stmt\Expression && ($update = $this->registrarUpdate($statement->expr)) !== null
                && $update[0]->var instanceof Node\Expr\Variable && is_string($update[0]->var->name) && ($holdsRegistrar[$update[0]->var->name] ?? false)) {
                // $r->middleware(...); changes the registrar $r holds, as if it were
                // $r = $r->middleware(...);
                $name = $update[0]->var->name;
                $candidates[spl_object_id($statement)] = $name;
                $assigned[spl_object_id($statement)] = $update[1];
                $updates[spl_object_id($statement)] = true;
                $direct[spl_object_id($update[0])] = true;
                if (($body !== 0 && ! isset($assignedIn[$name][$body])) || isset($exited[$name])) {
                    $conflicted[$name] = true;
                }
            } elseif ($statement instanceof Node\Stmt\Expression && $statement->expr instanceof Node\Expr\Assign
                && $statement->expr->var instanceof Node\Expr\Variable && is_string($statement->expr->var->name)) {
                // Assigned anything else, such as a value off a chain that is not the router
                $name = $statement->expr->var->name;
                $candidates[spl_object_id($statement)] = $name;
                $assigned[spl_object_id($statement)] = $statement->expr->expr;
                $direct[spl_object_id($statement->expr)] = true;
                $holdsRegistrar[$name] = false;
                $holdsRoute[$name] = false;
                $holdsClosure[$name] = $statement->expr->expr instanceof Node\Expr\Closure || $statement->expr->expr instanceof Node\Expr\ArrowFunction;
                unset($exited[$name]);
                if ($body === 0) {
                    unset($known[$name]);
                } else {
                    // Only a route is read in a loop body
                    $conflicted[$name] = true;
                    if ($statement->expr->expr instanceof Node\Expr\Closure || $statement->expr->expr instanceof Node\Expr\ArrowFunction) {
                        $loopClosures[] = [$statement, $name, $statement->expr->expr];
                    }
                }
            }

            if ($this->mayLeaveScope($statement)) {
                foreach (array_keys(array_filter($holdsRoute)) as $name) {
                    $exited[$name] = true;
                }
            }
            if ($loops !== [] && ($levels = $this->leavesIteration([$statement])) > 0) {
                $exited += array_fill_keys(array_keys(array_intersect($loopBound, array_slice($loops, -$levels))), true);
            }
        }

        // The variables assigned nothing but chains on the router, and written no other way,
        // hold it. Reading what is passed to it untracks fewer variables, so this starts
        // from the router variables found with none untracked and reads the scope again only
        // when one of them turns out untracked, which leaves fewer each time, so it ends.
        $untracked = [];
        do {
            $routers = $this->routerVariables($candidates, $assigned, $untracked);
            // A variable assigned nothing but the router itself: each call on it that sets an
            // attribute makes a fresh registrar (Router::__call()), so none changes it
            $itself = $routers;
            foreach ($candidates as $id => $name) {
                if (isset($updates[$id]) || ! $this->isRouterItself($assigned[$id], $routers)) {
                    unset($itself[$name]);
                }
            }
            $untracked = $this->untrackedVariables($statements, $direct, $references, $routers, $globals, $itself);
            if ($untracked === null) {
                return ['bindings' => [], 'untracked' => [], 'disabled' => true];
            }
            $written = $untracked;
            $untracked += $conflicted;
        } while (array_intersect_key($routers, $untracked) !== []);
        // A scope that may touch any of its variables some other way is not read for these
        if ($loopClosures !== [] && ! $this->scopeMayTouchAnyVariable($statements)) {
            $this->markLoopHeldClosures($statements, $loopClosures, $candidates, $written);
        }
        if (! $unread) {
            $this->markCallbackRouter($statements, $candidates, $assigned, $entry, fn (array $given): ?array => $this->untrackedVariables($statements, $direct, $references, $routers, $globals, $itself + $given));
        }
        if ($routers !== []) {
            // The router a group callback is given, while the scope writes it no way
            $callbackRouters = array_diff_key(array_filter($entry, fn (mixed $hold): bool => $hold === self::HOLDS_ROUTER), array_flip($candidates), $untracked);
            $untracked += $this->aliasedVariables($statements, $routers, $globals && $fileScope, $candidates, $callbackRouters);
        }

        return ['bindings' => array_diff_key(array_diff($candidates, array_keys($untracked)), $late), 'untracked' => $untracked, 'disabled' => false];
    }

    /**
     * Marks each read of a variable a loop body assigns a closure or an arrow function with
     * {@see self::LOOP_HELD_CLOSURE}, when that assignment is the scope's only write of the
     * variable and the read is in a later statement of the same body, outside any closure
     * declared there: every iteration that reaches the read has just assigned it, as
     * straight-line code would. A read before the assignment, which may see an earlier
     * iteration's value, in the loop's own header, in an inner loop's body around the
     * assignment, or after the loop is not marked.
     *
     * @param  array<Node>  $statements  The scope's own statements
     * @param  list<array{Node\Stmt\Expression, string, Node\Expr\Closure|Node\Expr\ArrowFunction}>  $loopClosures  Each assignment in a loop body, with the variable and the value
     * @param  array<int, string>  $candidates  The variable each direct assignment of the scope sets (see pathBindings())
     * @param  array<string, true>  $written  The variables the scope writes other than through its direct assignments
     */
    private function markLoopHeldClosures(array $statements, array $loopClosures, array $candidates, array $written): void
    {
        // The assignments to read, by the statement they are (see pathBindings())
        $assignments = array_count_values($candidates);
        $held = [];
        foreach ($loopClosures as [$statement, $name, $value]) {
            if (($assignments[$name] ?? 0) === 1 && ! isset($written[$name])) {
                $held[spl_object_id($statement)] = [$name, $value];
            }
        }
        if ($held === []) {
            return;
        }

        // The scope is read once, inner loop bodies with the rest, each node with the closures
        // the statements before it in the loop bodies around it assigned
        $pending = array_map(fn (Node $node): array => [$node, []], $statements);
        while ($pending !== []) {
            [$node, $active] = array_pop($pending);
            if ($node instanceof Node\FunctionLike && ! $node instanceof Node\Expr\ArrowFunction) {
                continue;
            }
            if ($active !== [] && $node instanceof Node\Expr\Variable && is_string($node->name) && isset($active[$node->name])) {
                $node->setAttribute(self::LOOP_HELD_CLOSURE, $active[$node->name]);
            }
            if (! $node instanceof Node\Stmt\Foreach_ && ! $node instanceof Node\Stmt\For_ && ! $node instanceof Node\Stmt\While_ && ! $node instanceof Node\Stmt\Do_) {
                foreach ($this->childNodes($node) as $child) {
                    $pending[] = [$child, $active];
                }

                continue;
            }
            $body = array_flip(array_map(spl_object_id(...), $node->stmts));
            foreach ($this->childNodes($node) as $child) {
                if (! isset($body[spl_object_id($child)])) {
                    // The loop's own header, which an earlier iteration's value may reach
                    $pending[] = [$child, $active];
                }
            }
            $inner = $active;
            foreach ($node->stmts as $statement) {
                $pending[] = [$statement, $inner];
                if (isset($held[spl_object_id($statement)])) {
                    [$name, $value] = $held[spl_object_id($statement)];
                    $inner[$name] = $value;
                }
            }
        }
    }

    /**
     * A scope's own statements, each with 0, in order, and in their place the statements of
     * each loop body among them, recursively, each with spl_object_id() of its loop: the
     * statements one iteration runs in order, unless a break or a continue ends it sooner (see
     * {@see self::leavesIteration()}).
     *
     * Each statement also carries the loops whose bodies hold it, outermost first.
     *
     * @param  array<Node>  $statements
     * @param  list<int>  $loops
     * @return list<array{Node, int, list<int>}>
     */
    private function loopBodyStatements(array $statements, int $loop = 0, array $loops = []): array
    {
        $sequence = [];
        foreach ($statements as $statement) {
            $sequence[] = [$statement, $loop, $loops];
            if ($this->readsLoopBody($statement)) {
                $id = spl_object_id($statement);
                array_push($sequence, ...$this->loopBodyStatements($statement->stmts, $id, [...$loops, $id]));
            }
        }

        return $sequence;
    }

    /**
     * Whether a statement is a loop whose body loopBodyStatements() reads as statements of
     * its own.
     *
     * @phpstan-assert-if-true Node\Stmt\Foreach_|Node\Stmt\For_|Node\Stmt\While_|Node\Stmt\Do_ $statement
     */
    private function readsLoopBody(Node $statement): bool
    {
        return $statement instanceof Node\Stmt\Foreach_ || $statement instanceof Node\Stmt\For_
            || $statement instanceof Node\Stmt\While_ || $statement instanceof Node\Stmt\Do_;
    }

    /**
     * Whether some nodes require or include a file outside the functions in them but arrow
     * functions, whose variables the file may read and write. Each node's answer is kept as its
     * {@see self::RUNS_INCLUDE} attribute, so a tree is read once however deep it nests.
     *
     * @param  array<Node>  $nodes
     */
    private function runsInclude(array $nodes): bool
    {
        foreach ($nodes as $root) {
            $pending = [[$root, false]];
            while ($pending !== []) {
                [$node, $read] = array_pop($pending);
                if (is_bool($node->getAttribute(self::RUNS_INCLUDE))) {
                    continue;
                }
                $children = $node instanceof Node\FunctionLike && ! $node instanceof Node\Expr\ArrowFunction ? [] : $this->childNodes($node);
                if (! $read) {
                    $pending[] = [$node, true];
                    foreach ($children as $child) {
                        $pending[] = [$child, false];
                    }

                    continue;
                }
                $runs = $node instanceof Include_;
                foreach ($children as $child) {
                    $runs = $runs || $child->getAttribute(self::RUNS_INCLUDE) === true;
                }
                $node->setAttribute(self::RUNS_INCLUDE, $runs);
            }
            if ($root->getAttribute(self::RUNS_INCLUDE) === true) {
                return true;
            }
        }

        return false;
    }

    /**
     * The variables of the scope the closures and arrow functions in a statement read: those
     * a closure imports, and every variable an arrow function names.
     *
     * @return array<string, true>
     */
    private function capturedVariables(Node $statement): array
    {
        $captured = [];
        $pending = [[$statement, false]];
        while ($pending !== []) {
            [$node, $arrow] = array_pop($pending);
            if ($node instanceof Node\Expr\Closure) {
                foreach ($node->uses as $use) {
                    if (is_string($use->var->name)) {
                        $captured[$use->var->name] = true;
                    }
                }

                continue;
            }
            if ($arrow && $node instanceof Node\Expr\Variable && is_string($node->name)) {
                $captured[$node->name] = true;
            }
            if (! $node instanceof Node\FunctionLike || $node instanceof Node\Expr\ArrowFunction) {
                foreach ($this->childNodes($node) as $child) {
                    $pending[] = [$child, $arrow || $node instanceof Node\Expr\ArrowFunction];
                }
            }
        }

        return $captured;
    }

    /**
     * The variables a statement reads or writes, outside the body of a loop
     * loopBodyStatements() reads statement by statement, which it reads there instead.
     *
     * @return array<string, true>
     */
    private function namedVariables(Node $statement): array
    {
        $names = [];
        $pending = $this->readsLoopBody($statement)
            ? array_values(array_filter($this->childNodes($statement), fn (Node $child): bool => ! $child instanceof Node\Stmt))
            : [$statement];
        while ($pending !== []) {
            $node = array_pop($pending);
            if ($node instanceof Node\Expr\Variable && is_string($node->name)) {
                $names[$node->name] = true;
            }
            array_push($pending, ...$this->childNodes($node));
        }

        return $names;
    }

    /**
     * How many of the loops around some statements a break or a continue in them may end the
     * iteration of: the furthest any reaches, its level, 1 unless written, less the loops and
     * switches among them that hold it, so break 2 in a switch leaves one. One whose level is
     * not a literal counts as leaving them all. A function declared in them is not read.
     *
     * @param  array<Node>  $statements
     */
    private function leavesIteration(array $statements): int
    {
        $levels = 0;
        $pending = array_map(fn (Node $node): array => [$node, 0], $statements);
        while ($pending !== []) {
            [$node, $depth] = array_pop($pending);
            if ($node instanceof Node\Stmt\Break_ || $node instanceof Node\Stmt\Continue_) {
                $level = $node->num === null ? 1 : ($node->num instanceof Node\Scalar\Int_ ? $node->num->value : PHP_INT_MAX);
                $levels = max($levels, $level - $depth);
            }
            if ($node instanceof Node\FunctionLike) {
                continue;
            }
            $inner = $node instanceof Node\Stmt\Foreach_ || $node instanceof Node\Stmt\For_ || $node instanceof Node\Stmt\While_
                || $node instanceof Node\Stmt\Do_ || $node instanceof Node\Stmt\Switch_ ? $depth + 1 : $depth;
            foreach ($this->childNodes($node) as $child) {
                $pending[] = [$child, $inner];
            }
        }

        return $levels;
    }

    /**
     * The value an assignment gives a variable, as pathBindings() reads it: a chain on the
     * router with nullsafe calls read as plain ones (see {@see self::nullsafeStandIn()}), so
     * $route = $r?->post(...) holds the route; null for an assignment of anything else at
     * the top of the scope and in a loop body alike, which is then read as it is written.
     *
     * @param  array<string, mixed>  $routers
     */
    private function routerChainValue(Node\Expr $expr, array $routers): ?Node\Expr
    {
        $value = $expr instanceof MethodCall || $expr instanceof Node\Expr\NullsafeMethodCall ? $this->nullsafeStandIn($expr) : $expr;

        return $this->chainOnRouter($value, $routers) ? $value : null;
    }

    /**
     * Whether a statement may leave the scope it runs in: it holds a return, a throw or an
     * exit outside any function declared in it.
     */
    private function mayLeaveScope(Node $statement): bool
    {
        $pending = [$statement];
        while ($pending !== []) {
            $node = array_pop($pending);
            if ($node instanceof Node\Stmt\Return_ || $node instanceof Node\Expr\Throw_ || $node instanceof Node\Expr\Exit_) {
                return true;
            }
            if (! $node instanceof Node\FunctionLike) {
                array_push($pending, ...$this->childNodes($node));
            }
        }

        return false;
    }

    /**
     * Whether a chain on the router (as {@see self::routerChainValue()} returns one) is a
     * route or a pending resource registration the router hands back: it holds a route verb
     * or a resource registration (see {@see self::ROUTE_REGISTRATIONS}).
     */
    private function routeChain(Node\Expr $expr): bool
    {
        $node = $expr;
        while ($node instanceof MethodCall || $node instanceof StaticCall) {
            if ($node->name instanceof Identifier && in_array($node->name->toLowerString(), self::ROUTE_REGISTRATIONS, true)) {
                return true;
            }
            if (! $node instanceof MethodCall) {
                break;
            }
            $node = $node->var;
        }

        return false;
    }

    /**
     * The variables among $candidates that hold the router: every assignment of one, in
     * order, is a chain on the router, and it is not in $untracked.
     *
     * @param  array<int, string>  $candidates
     * @param  array<int, Node\Expr>  $assigned
     * @param  array<string, true>  $untracked
     * @return array<string, true>
     */
    private function routerVariables(array $candidates, array $assigned, array $untracked): array
    {
        $routers = [];
        $notRouters = [];
        foreach ($candidates as $id => $name) {
            if (! isset($untracked[$name]) && ! isset($notRouters[$name]) && $this->chainOnRouter($assigned[$id], $routers)) {
                $routers[$name] = true;
            } else {
                $notRouters[$name] = true;
                unset($routers[$name]);
            }
        }

        return $routers;
    }

    /**
     * Which of $names, variables holding a registrar or a route, an object other code can
     * change, the scope hands on: anywhere it reads one other than to call a method on it
     * or to assign it, such as $b = $a, a closure's use ($a) or a list holding it, or a chain
     * on it whose value is the registrar again, such as $b = $a->group(...), unless a
     * statement drops that value. That chain still reads the registrar, so it hands the
     * variable on only when the variable is read again after it, in a later statement or
     * elsewhere in the same one. A variable variable, compact() or get_defined_vars() may
     * read any of them, and so may \$GLOBALS or a global statement anywhere in a file whose
     * own scope this is, when $globals says its variables are globals.
     *
     * With byValueCaptures, a closure's use ($a) hands $a on only when the closure may
     * change the registrar (see {@see self::closureOnlyRegistersOn()}), or the scope writes
     * $a in or after the statement making the closure, by one of $candidates or a
     * $a->middleware(...); update, as the closure holds the same object and runs later.
     * A write in a later statement leaves it read when the closure is a callback of a
     * group(...) call on the router (see {@see self::groupCallbacks()}) that is the whole
     * statement making it, or a whole statement of an if, elseif or else body of it, as
     * Laravel runs the callback there, before the write.
     *
     * @param  array<Node>  $statements
     * @param  array<string, true>  $names
     * @param  array<int, string>  $candidates  The scope's direct writes, by spl_object_id() of their statement (see {@see self::pathBindings()})
     * @param  array<string, mixed>  $routers  Variables that hold the router throughout the scope, such as a group callback's router the scope never writes
     * @return array<string, true>
     */
    private function aliasedVariables(array $statements, array $names, bool $globals = false, array $candidates = [], array $routers = []): array
    {
        if ($globals && $this->namesGlobals($statements)) {
            return $names;
        }

        // The index of the last statement writing each variable directly
        $lastWrite = [];
        foreach ($statements as $index => $statement) {
            if (isset($candidates[spl_object_id($statement)])) {
                $lastWrite[$candidates[spl_object_id($statement)]] = $index;
            }
        }

        $receivers = [];
        $aliased = [];
        $dropped = [];
        $links = [];
        // Per statement of the scope, the chains on each name whose value escapes and every read of each name
        $escapes = [];
        $reads = [];
        // The group callbacks among the closures, by spl_object_id()
        $callbacks = [];
        foreach ($statements as $index => $statement) {
            $pending = [$statement];
            while ($pending !== []) {
                $node = array_pop($pending);
                $callbacks += $this->groupCallbacks($node, $routers);
                if (($node instanceof Node\Expr\Variable && ! is_string($node->name))
                    || ($node instanceof FuncCall && $this->isFunction($node, ['compact', 'get_defined_vars']))) {
                    return $names;
                }
                if ($node instanceof Node\Stmt\Expression) {
                    $dropped[spl_object_id($node->expr)] = true;
                }
                if (($node instanceof MethodCall || $node instanceof Node\Expr\NullsafeMethodCall) && ! isset($links[spl_object_id($node)])) {
                    // The outermost call of a chain: any call but group() and those that set an
                    // attribute returns something else than the registrar it is made on
                    $root = $node;
                    $keeps = true;
                    while ($root instanceof MethodCall || $root instanceof Node\Expr\NullsafeMethodCall) {
                        $links[spl_object_id($root)] = true;
                        $keeps = $keeps && ($this->changesHeldValue($root) || ($root->name instanceof Identifier && $root->name->toLowerString() === 'group'));
                        $root = $root->var;
                    }
                    if ($keeps && ! isset($dropped[spl_object_id($node)]) && $root instanceof Node\Expr\Variable && is_string($root->name) && isset($names[$root->name])) {
                        $escapes[$root->name][$index] = ($escapes[$root->name][$index] ?? 0) + 1;
                    }
                }
                if ($node instanceof MethodCall || $node instanceof Node\Expr\NullsafeMethodCall || ($node instanceof Node\Expr\Assign && $node->var instanceof Node\Expr\Variable)) {
                    $receivers[spl_object_id($node->var)] = true;
                }
                if ($node instanceof Node\Expr\Variable && is_string($node->name) && isset($names[$node->name])) {
                    $reads[$node->name][$index] = ($reads[$node->name][$index] ?? 0) + 1;
                    if (! isset($receivers[spl_object_id($node)])) {
                        $aliased[$node->name] = true;
                    }
                }

                if ($node instanceof Node\Expr\Closure) {
                    // A group callback the statement itself makes, or a statement of an if,
                    // elseif or else body of it, runs before any later statement
                    $ranAtOnce = false;
                    foreach ($this->branchStatements($statement) as $made) {
                        $ranAtOnce = $ranAtOnce || ($made instanceof Node\Stmt\Expression && isset($this->groupCallbacks($made->expr, $routers)[spl_object_id($node)]));
                    }
                    foreach ($node->uses as $use) {
                        // Imported by value, the registrar is read where the closure is made
                        if ($this->byValueCaptures && ! $use->byRef && is_string($use->var->name) && isset($names[$use->var->name])
                            && (($lastWrite[$use->var->name] ?? -1) < $index || $ranAtOnce)
                            && $this->closureOnlyRegistersOn($node, $use->var->name, isset($callbacks[spl_object_id($node)]))) {
                            $receivers[spl_object_id($use->var)] = true;
                        }
                        $pending[] = $use->var;
                    }
                } elseif (! $node instanceof Node\FunctionLike || $node instanceof Node\Expr\ArrowFunction) {
                    array_push($pending, ...$this->childNodes($node));
                }
            }
        }

        // An escaped registrar may change before any later read, or before another read in the
        // same statement, which may run again; the chain it escapes from reads it first
        foreach ($escapes as $name => $indexes) {
            foreach ($indexes as $index => $count) {
                foreach ($reads[$name] as $at => $read) {
                    if ($at > $index || ($at === $index && $read > $count)) {
                        $aliased[$name] = true;
                    }
                }
            }
        }

        return $aliased;
    }

    /**
     * Whether the node may read or write variables it does not name: a require or include,
     * eval(), a variable variable, extract(), compact(), get_defined_vars() or parse_str().
     */
    private function mayTouchAnyVariable(Node $node): bool
    {
        return $node instanceof Include_ || $node instanceof Node\Expr\Eval_
            || ($node instanceof Node\Expr\Variable && ! is_string($node->name))
            || ($node instanceof FuncCall && $this->isFunction($node, ['extract', 'compact', 'get_defined_vars', 'parse_str']));
    }

    /**
     * Whether any of these statements, outside the functions declared in them, may read or
     * write variables it does not name (see mayTouchAnyVariable()).
     *
     * @param  array<Node>  $statements
     */
    private function scopeMayTouchAnyVariable(array $statements): bool
    {
        $pending = $statements;
        while ($pending !== []) {
            $node = array_pop($pending);
            if ($node instanceof Node\FunctionLike && ! $node instanceof Node\Expr\ArrowFunction) {
                continue;
            }
            if ($this->mayTouchAnyVariable($node)) {
                return true;
            }
            array_push($pending, ...$this->childNodes($node));
        }

        return false;
    }

    /**
     * Whether groupHeldClosures() reads the closures loop bodies in the tree assign and run
     * (see {@see self::LOOP_HELD_CLOSURE}): only when a read in it carries one, once the walk
     * has read the tree (see {@see self::routerGroupCalls()}), and neither the tree nor the
     * project excludes middleware this cannot read (see projectExcludesUnreadMiddleware()).
     * False otherwise, as groupHeldClosures() then reads them as it does without $loops.
     *
     * @param  array<Node>  $ast
     *
     * @internal An implementation detail of login-throttling and of this class itself, outside this package's backward-compatibility promise.
     */
    public function readsLoopHeldClosures(array $ast): bool
    {
        return (new NodeFinder)->findFirst($ast, fn (Node $node): bool => $node->hasAttribute(self::LOOP_HELD_CLOSURE)) !== null
            && ! $this->projectExcludesUnreadMiddleware() && ! $this->excludesUnreadMiddleware($ast);
    }

    /**
     * Whether a file the project registers routes from, a route file, bootstrap/app.php, a
     * provider or app/Http/Kernel.php, excludes middleware this cannot read (see
     * {@see self::excludesUnreadMiddleware()}), read once.
     */
    private function projectExcludesUnreadMiddleware(): bool
    {
        if ($this->excludesUnread === null) {
            $this->excludesUnread = false;
            foreach ([...$this->phpFilesUnder('routes'), $this->basePath.'/bootstrap/app.php', ...$this->phpFilesUnder('app/Providers'), $this->basePath.'/app/Http/Kernel.php'] as $path) {
                if (file_exists($path) && $this->excludesUnreadMiddleware($this->parser->parseFile($path))) {
                    $this->excludesUnread = true;

                    break;
                }
            }
        }

        return $this->excludesUnread;
    }

    /**
     * Whether the tree, in any function, excludes middleware this cannot read: anything but
     * string literals, ::class names or lists of them given to a withoutMiddleware() call, on
     * the facade, the router, a registrar or a route, to an ->attribute() call setting
     * withoutMiddleware or excluded_middleware, or as an excluded_middleware array key; an
     * ->attribute() call whose name is not a string literal; or the attributes a group(...)
     * call is given ahead of its routes when they are not an array literal with string keys
     * and no spread, such as a variable, which may exclude anything.
     *
     * @param  array<Node>  $ast
     */
    private function excludesUnreadMiddleware(array $ast): bool
    {
        $literal = fn (?Node $value): bool => $value instanceof String_
            || ($value instanceof Node\Expr\ClassConstFetch && $value->name instanceof Identifier && $value->name->toLowerString() === 'class');
        $readable = function (?Node $value) use ($literal): bool {
            if (! $value instanceof Node\Expr\Array_) {
                return $literal($value);
            }
            foreach ($value->items as $item) {
                if (! $item instanceof Node\Expr\ArrayItem || $item->unpack || ! $literal($item->value)) {
                    return false;
                }
            }

            return true;
        };
        $argument = fn (?Node $arg): ?Node\Expr => $arg instanceof Node\Arg && ! $arg->unpack ? $arg->value : null;

        $pending = $ast;
        while ($pending !== []) {
            $node = array_pop($pending);
            array_push($pending, ...$this->childNodes($node));
            if ($node instanceof Node\Expr\ArrayItem && $node->key instanceof String_ && strtolower($node->key->value) === 'excluded_middleware' && ! $readable($node->value)) {
                return true;
            }
            if (! ($node instanceof MethodCall || $node instanceof StaticCall || $node instanceof Node\Expr\NullsafeMethodCall) || ! $node->name instanceof Identifier) {
                continue;
            }
            $name = $node->name->toLowerString();
            if ($name === 'withoutmiddleware') {
                foreach ($node->args as $arg) {
                    if (! $readable($argument($arg))) {
                        return true;
                    }
                }
            } elseif ($name === 'attribute') {
                $key = $argument($node->args[0] ?? null);
                if (! $key instanceof String_ || (in_array(strtolower($key->value), ['withoutmiddleware', 'excluded_middleware'], true) && ! $readable($argument($node->args[1] ?? null)))) {
                    return true;
                }
            } elseif ($name === 'group' && count($node->args) > 1) {
                $attributes = $argument($node->args[0]);
                if (! $attributes instanceof Node\Expr\Array_) {
                    return true;
                }
                foreach ($attributes->items as $item) {
                    if (! $item instanceof Node\Expr\ArrayItem || $item->unpack || ! $item->key instanceof String_) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /**
     * Whether a closure reads the variable $name only to register routes on the registrar
     * it holds, so it neither changes the registrar nor hands it on: each read, in its own
     * scope or an arrow function's in it, is the receiver of a route verb, or of a group()
     * whose value a statement drops, as group() returns the registrar, or the import of a
     * group callback, passed to a group(...) call on the router or on the registrar itself
     * (see {@see self::groupCallbacks()}), that imports it by value and itself only
     * registers on it.
     * A nested closure importing it otherwise, or anything that may read or write variables
     * the closure does not name, such as a require or include, eval(), a variable variable,
     * extract(), compact() or get_defined_vars(), makes it false.
     *
     * With $callback, the closure is a group callback, whose first parameter, taken by value
     * and written nowhere in it, holds the router Laravel calls it with.
     */
    private function closureOnlyRegistersOn(Node\Expr\Closure $closure, string $name, bool $callback = false): bool
    {
        $routers = [];
        $first = $closure->params[0] ?? null;
        if ($callback && $first !== null && ! $first->byRef && ! $first->variadic && $first->var instanceof Node\Expr\Variable && is_string($first->var->name)
            && ! $this->writesVariable($closure->stmts, $first->var->name)) {
            $routers[$first->var->name] = self::HOLDS_ROUTER;
        }

        $registers = [];
        $callbacks = [];
        $pending = $closure->stmts;
        while ($pending !== []) {
            $node = array_pop($pending);
            // A group on the registrar itself, which the closure never writes when it only registers on it
            $callbacks += $this->groupCallbacks($node, $routers + [$name => self::HOLDS_REGISTRAR]);
            if ($this->mayTouchAnyVariable($node)) {
                return false;
            }

            $call = $node instanceof Node\Stmt\Expression ? $node->expr : $node;
            if ($call instanceof MethodCall && $call->var instanceof Node\Expr\Variable && $call->var->name === $name
                && $call->name instanceof Identifier && in_array($call->name->toLowerString(), self::REGISTRAR_READS, true)
                && ($call->name->toLowerString() !== 'group' || $node instanceof Node\Stmt\Expression)) {
                $registers[spl_object_id($call->var)] = true;
            }
            if ($node instanceof Node\Expr\Variable && $node->name === $name && ! isset($registers[spl_object_id($node)])) {
                return false;
            }

            if ($node instanceof Node\Expr\Closure) {
                foreach ($node->uses as $use) {
                    // A group callback holding the same registrar, which runs it at once
                    if (! $use->byRef && $use->var->name === $name && isset($callbacks[spl_object_id($node)]) && $this->closureOnlyRegistersOn($node, $name, true)) {
                        continue;
                    }
                    $pending[] = $use->var;
                }
            } elseif (! $node instanceof Node\FunctionLike || $node instanceof Node\Expr\ArrowFunction) {
                if (! $node instanceof Node\Stmt\ClassLike) {
                    array_push($pending, ...$this->childNodes($node));
                }
            }
        }

        return true;
    }

    /**
     * The closures a group(...) call on the router (see {@see self::isGroupCall()}) is given
     * as arguments, by spl_object_id(): its callbacks, which Laravel runs at once. None when
     * the node is not such a call, or when the call is made on the router only by name (see
     * {@see self::routerHold()}), such as on a $router variable that may hold anything.
     *
     * @param  array<string, mixed>  $routers  Variables that hold the router
     * @return array<int, true>
     */
    private function groupCallbacks(Node $node, array $routers): array
    {
        $callbacks = [];
        if ($this->isGroupCall($node, $routers) && ! $node->isFirstClassCallable()
            && in_array($this->routerHold($node instanceof MethodCall ? $node->var : $node, $routers), [self::HOLDS_ROUTER, self::HOLDS_REGISTRAR], true)) {
            foreach ($node->getArgs() as $arg) {
                if ($arg->value instanceof Node\Expr\Closure && ! $arg->unpack) {
                    $callbacks[spl_object_id($arg->value)] = true;
                }
            }
        }

        return $callbacks;
    }

    /**
     * A statement and, for an if, the statements directly in its if, elseif and else
     * bodies, each of which runs, if at all, before any statement after it.
     *
     * @return list<Node>
     */
    private function branchStatements(Node $statement): array
    {
        if (! $statement instanceof Node\Stmt\If_) {
            return [$statement];
        }

        $bodies = [$statement->stmts, ...array_map(fn (Node\Stmt\ElseIf_ $elseif): array => $elseif->stmts, $statement->elseifs)];
        if ($statement->else !== null) {
            $bodies[] = $statement->else->stmts;
        }

        return array_values(array_merge([$statement], ...$bodies));
    }

    /**
     * Whether a function body writes the variable $name in its own scope: assigns it, or
     * writes it any other way {@see self::writtenVariables()} reads, such as passing it to
     * a call or a closure importing it by reference.
     *
     * @param  array<Node>  $statements
     */
    private function writesVariable(array $statements, string $name): bool
    {
        $pending = $statements;
        while ($pending !== []) {
            $node = array_pop($pending);
            $written = $this->writtenVariables($node, [$name => self::HOLDS_ROUTER]);
            if ($node instanceof Node\Expr\Assign && $node->var instanceof Node\Expr\Variable) {
                $written[] = $node->var;
            }
            foreach ($written as $variable) {
                if ($variable->name === $name) {
                    return true;
                }
            }
            if (! $node instanceof Node\FunctionLike || $node instanceof Node\Expr\ArrowFunction) {
                array_push($pending, ...$this->childNodes($node));
            }
        }

        return false;
    }

    /**
     * Whether an expression is the router itself, not a registrar or a route it hands back:
     * a root {@see self::isRouteRoot()} knows, such as app('router') or a variable holding
     * the router, or Route::getFacadeRoot().
     *
     * @param  array<string, mixed>  $routers
     */
    private function isRouterItself(Node\Expr $expr, array $routers): bool
    {
        return $this->isRouteRoot($expr, $routers)
            || ($expr instanceof StaticCall && $expr->class instanceof Node\Name && strcasecmp($this->resolvedLast($expr->class), 'Route') === 0
                && $expr->name instanceof Identifier && $expr->name->toLowerString() === 'getfacaderoot');
    }

    /**
     * Whether an expression is a registrar or a route the router hands back: a chain on the
     * router (see {@see self::chainOnRouter()}) with a call that sets a registrar attribute
     * (see {@see self::REGISTRAR_ATTRIBUTES}) or registers a route, such as
     * Route::middleware(...) or Route::post(...), not the router itself. A variable among
     * $routers is the router for this, such as a group callback's router or one assigned
     * app('router') earlier in the scope, so $route = $r->post(...) holds a route.
     *
     * @param  array<string, mixed>  $routers
     */
    private function registrarChain(Node\Expr $expr, array $routers = []): bool
    {
        if (! $this->chainOnRouter($expr, $routers)) {
            return false;
        }

        $node = $expr;
        while ($node instanceof MethodCall || $node instanceof StaticCall) {
            $name = $node->name instanceof Identifier ? $node->name->toLowerString() : '';
            if (in_array($name, self::REGISTRAR_ATTRIBUTES, true) || (in_array($name, self::REGISTRAR_READS, true) && $name !== 'group')) {
                return true;
            }
            if (! $node instanceof MethodCall) {
                break;
            }
            $node = $node->var;
        }

        return false;
    }

    /**
     * The calls of a statement's chain on a variable that set attributes of the registrar it
     * holds: the innermost call, made on the variable, and the last call before the chain
     * leaves the registrar, such as $r->middleware('auth')->prefix('x'), whose value is then
     * the registrar. A group() returns the registrar too, so
     * $r->middleware('auth')->group(...) sets the attribute and registers routes with it, and
     * a route verb leaves it, so in $r->middleware('auth')->get(...)->name('x') only the
     * middleware() call reaches the registrar. A call a route makes and returns itself from
     * (see {@see self::ROUTE_MUTATORS}), or a where*() constraint, counts as one that sets an
     * attribute, as on a variable holding a route it changes the route. A nullsafe call reads
     * as a plain one, and the last call is returned as the chain it stands for (see
     * {@see self::nullsafeStandIn()}). Null when no call sets an attribute before the
     * chain leaves the registrar, or the chain does not start at a variable.
     *
     * @return array{MethodCall|Node\Expr\NullsafeMethodCall, MethodCall}|null
     */
    private function registrarUpdate(Node\Expr $expr): ?array
    {
        $links = [];
        while ($expr instanceof MethodCall || $expr instanceof Node\Expr\NullsafeMethodCall) {
            array_unshift($links, $expr);
            $expr = $expr->var;
        }
        if ($links === [] || ! $expr instanceof Node\Expr\Variable) {
            return null;
        }

        $end = null;
        foreach ($links as $link) {
            if ($this->changesHeldValue($link)) {
                $end = $link;
            } elseif (! $link->name instanceof Identifier || $link->name->toLowerString() !== 'group') {
                break;
            }
        }

        return $end === null ? null : [$links[0], $this->nullsafeStandIn($end)];
    }

    /**
     * Whether a method call sets a registrar attribute on what it is called on (see
     * {@see self::REGISTRAR_ATTRIBUTES}), or attribute(), which sets one by name, so on a
     * variable holding a registrar it changes the registrar. $this is never a registrar.
     */
    private function setsAttributeOn(MethodCall|Node\Expr\NullsafeMethodCall $call): bool
    {
        return $call->name instanceof Identifier
            && (in_array($call->name->toLowerString(), self::REGISTRAR_ATTRIBUTES, true) || $call->name->toLowerString() === 'attribute')
            && ! ($call->var instanceof Node\Expr\Variable && $call->var->name === 'this');
    }

    /**
     * Whether a method call changes a registrar or a route it is made on and returns it: one
     * that sets a registrar attribute (see {@see self::setsAttributeOn()}), a route's own
     * (see {@see self::ROUTE_MUTATORS}) or a where*() constraint. $this is never either.
     */
    private function changesHeldValue(MethodCall|Node\Expr\NullsafeMethodCall $call): bool
    {
        if ($this->setsAttributeOn($call)) {
            return true;
        }
        $name = $call->name instanceof Identifier ? $call->name->toLowerString() : null;

        return $name !== null && (in_array($name, self::ROUTE_MUTATORS, true) || str_starts_with($name, 'where'))
            && ! ($call->var instanceof Node\Expr\Variable && $call->var->name === 'this');
    }

    /**
     * Whether a node is a method call that may change the object it is called on, so on a
     * variable holding a registrar it may change the registrar: any call but those that
     * only register routes (see {@see self::REGISTRAR_READS}), a call by a computed name
     * or attribute() among them. $this is never a registrar.
     *
     * @phpstan-assert-if-true MethodCall|Node\Expr\NullsafeMethodCall $node
     */
    private function mayChangeReceiver(Node $node): bool
    {
        return ($node instanceof MethodCall || $node instanceof Node\Expr\NullsafeMethodCall)
            && ! ($node->var instanceof Node\Expr\Variable && $node->var->name === 'this')
            && ! ($node->name instanceof Identifier && in_array($node->name->toLowerString(), self::REGISTRAR_READS, true));
    }

    /**
     * The variables one function scope writes other than through its direct assignments (see
     * {@see self::pathBindings()}), with $references, or null when it can write variables it
     * does not name.
     *
     * @param  array<Node>  $statements
     * @param  array<int, true>  $direct  The direct assignments, by spl_object_id()
     * @param  array<string, true>  $references
     * @param  array<string, true>  $routers  Variables that hold the router
     * @param  bool  $globals  Whether \$GLOBALS or a function declared in the scope may reach its variables
     * @param  array<string, true>  $itself  Variables that hold the router itself, which no call on them changes
     * @return array<string, true>|null
     */
    private function untrackedVariables(array $statements, array $direct, array $references, array $routers, bool $globals, array $itself = []): ?array
    {
        $untracked = $references;
        $pending = $statements;
        while ($pending !== []) {
            $node = array_pop($pending);
            if ($node instanceof Node\Stmt\Goto_ || $node instanceof Node\Stmt\Label
                || $node instanceof Node\Expr\Eval_ || $node instanceof Node\Expr\AssignRef
                || ($node instanceof Node\Stmt\Foreach_ && $node->byRef)
                || ($node instanceof Node\Expr\ArrayItem && $node->byRef)
                || ($node instanceof Node\Expr\Closure && array_filter($node->uses, fn (Node\ClosureUse $use): bool => $use->byRef) !== [])
                || ($node instanceof Node\Stmt\Function_ && $globals && $this->readsGlobals($node))
                || ($node instanceof FuncCall && ($this->isFunction($node, ['extract']) || ($this->isFunction($node, ['parse_str']) && count($node->args) === 1)))) {
                return null;
            }

            $written = $this->writtenVariables($node, $routers);
            if (($node instanceof Node\Expr\Assign || $this->mayChangeReceiver($node)) && $node->var instanceof Node\Expr\Variable && ! isset($direct[spl_object_id($node)])
                && ($node instanceof Node\Expr\Assign || ! is_string($node->var->name) || ! isset($itself[$node->var->name]))) {
                $written[] = $node->var;
            }
            foreach ($written as $variable) {
                if (! is_string($variable->name) || ($globals && $variable->name === 'GLOBALS')) {
                    return null;
                }
                $untracked[$variable->name] = true;
            }

            if (! $node instanceof Node\FunctionLike || $node instanceof Node\Expr\ArrowFunction) {
                array_push($pending, ...$this->childNodes($node));
            }
        }

        return $untracked;
    }

    /**
     * The variables a function receives as references: those a closure imports by reference
     * and its by-reference parameters.
     *
     * @return array<string, true>
     */
    private function references(Node\FunctionLike $function): array
    {
        $references = [];
        foreach ($function instanceof Node\Expr\Closure ? $function->uses : [] as $use) {
            if ($use->byRef && is_string($use->var->name)) {
                $references[$use->var->name] = true;
            }
        }
        foreach ($function->getParams() as $param) {
            if ($param->byRef && $param->var instanceof Node\Expr\Variable && is_string($param->var->name)) {
                $references[$param->var->name] = true;
            }
        }

        return $references;
    }

    /**
     * Whether anything in a file, at any depth, declares a global or writes \$GLOBALS, so a
     * variable of the file's own scope may change without being named there.
     *
     * @param  array<Node>  $ast
     */
    private function touchesGlobals(array $ast): bool
    {
        $pending = $ast;
        while ($pending !== []) {
            $node = array_pop($pending);
            if ($node instanceof Node\Stmt\Global_) {
                return true;
            }
            $written = $this->writtenVariables($node);
            if ($node instanceof Node\Expr\Assign && $node->var instanceof Node\Expr\Variable) {
                $written[] = $node->var;
            }
            foreach ($written as $variable) {
                if ($variable->name === 'GLOBALS') {
                    return true;
                }
            }
            array_push($pending, ...$this->childNodes($node));
        }

        return false;
    }

    /**
     * Whether anything among some nodes, at any depth, holds a global statement or names
     * \$GLOBALS.
     *
     * @param  array<Node>  $ast
     */
    private function namesGlobals(array $ast): bool
    {
        $pending = $ast;
        while ($pending !== []) {
            $node = array_pop($pending);
            if ($node instanceof Node\Stmt\Global_ || ($node instanceof Node\Expr\Variable && $node->name === 'GLOBALS')) {
                return true;
            }
            array_push($pending, ...$this->childNodes($node));
        }

        return false;
    }

    /**
     * Whether a function body, outside the functions declared in it, holds a global statement.
     */
    private function readsGlobals(Node\Stmt\Function_ $function): bool
    {
        $pending = $function->stmts;
        while ($pending !== []) {
            $node = array_pop($pending);
            if ($node instanceof Node\Stmt\Global_) {
                return true;
            }
            if (! $node instanceof Node\FunctionLike) {
                array_push($pending, ...$this->childNodes($node));
            }
        }

        return false;
    }

    /**
     * The variables a node writes other than by a plain assignment to a variable: the
     * targets of a foreach, of destructuring, of a reference assignment on either side, of a
     * compound assignment, an increment or an array write, a static, global or catch
     * variable, an unset() variable, a variable a closure imports by reference, and a
     * variable passed to a call, which may take it by reference. The arguments of a call on
     * the router or the application builder (see {@see self::callTakesValues()}) are only
     * read.
     *
     * @param  array<string, mixed>  $routers  Variables that hold the router
     * @return list<Node\Expr\Variable>
     */
    private function writtenVariables(Node $node, array $routers = []): array
    {
        $targets = match (true) {
            $node instanceof Node\Expr\Assign => $node->var instanceof Node\Expr\Variable ? [] : [$node->var],
            $node instanceof Node\Expr\AssignRef => [$node->var, $node->expr],
            $node instanceof Node\Expr\AssignOp, $node instanceof Node\Expr\PreInc, $node instanceof Node\Expr\PostInc,
            $node instanceof Node\Expr\PreDec, $node instanceof Node\Expr\PostDec => [$node->var],
            $node instanceof Node\Stmt\Foreach_ => [$node->keyVar, $node->valueVar],
            $node instanceof Node\Stmt\Static_ => array_map(fn (Node\StaticVar $static): Node => $static->var, $node->vars),
            $node instanceof Node\Stmt\Global_, $node instanceof Node\Stmt\Unset_ => $node->vars,
            $node instanceof Node\Stmt\Catch_ => [$node->var],
            $node instanceof Node\Expr\Closure => array_map(
                fn (Node\ClosureUse $use): Node => $use->var,
                array_values(array_filter($node->uses, fn (Node\ClosureUse $use): bool => $use->byRef)),
            ),
            default => [],
        };

        if ($node instanceof Node\Expr\CallLike && ! $node->isFirstClassCallable() && ! $this->callTakesValues($node, $routers)) {
            foreach ($node->getArgs() as $arg) {
                $targets[] = $arg->value;
            }
        }

        $variables = [];
        while ($targets !== []) {
            $target = array_pop($targets);
            if ($target instanceof Node\Expr\Variable) {
                $variables[] = $target;
            } elseif ($target instanceof Node\Expr\List_ || $target instanceof Node\Expr\Array_) {
                foreach ($target->items as $item) {
                    if ($item instanceof Node\Expr\ArrayItem) {
                        $targets[] = $item->value;
                    }
                }
            } elseif ($target instanceof Node\Expr\ArrayDimFetch) {
                $targets[] = $target->var;
            }
        }

        return $variables;
    }

    /**
     * Whether a call takes its arguments by value, as every method of the router, its
     * registrar and a route does: one made on the router (see {@see self::chainOnRouter()}),
     * or on the application builder Application::configure() starts.
     *
     * @param  array<string, mixed>  $routers
     */
    private function callTakesValues(Node\Expr\CallLike $call, array $routers): bool
    {
        if (! $call instanceof MethodCall && ! $call instanceof StaticCall) {
            return false;
        }

        $root = $call;
        while ($root instanceof MethodCall) {
            $root = $root->var;
        }
        if ($root instanceof StaticCall && $root->class instanceof Node\Name && $root->name instanceof Identifier
            && strcasecmp($this->resolvedLast($root->class), 'Application') === 0 && $root->name->toLowerString() === 'configure') {
            return true;
        }

        return $this->chainOnRouter($call instanceof MethodCall ? $call->var : $call, $routers);
    }

    /**
     * Whether a node is $this->loadRoutesFrom(...), as a service provider calls it. The name
     * is matched case-insensitively, as PHP calls methods.
     *
     * @phpstan-assert-if-true MethodCall $node
     */
    private function isLoadRoutesFrom(Node $node): bool
    {
        return $node instanceof MethodCall
            && $node->var instanceof Node\Expr\Variable
            && $node->var->name === 'this'
            && $node->name instanceof Identifier
            && $node->name->toLowerString() === 'loadroutesfrom';
    }

    /**
     * @return list<Node>
     */
    private function childNodes(Node $node): array
    {
        $children = [];
        foreach ($node->getSubNodeNames() as $name) {
            foreach (is_array($node->$name) ? $node->$name : [$node->$name] as $child) {
                if ($child instanceof Node) {
                    $children[] = $child;
                }
            }
        }

        return $children;
    }

    /**
     * The variables that hold the router inside a function: parameters typed Router or
     * Registrar, the first parameter of a group callback, which Laravel calls with the
     * router, and router variables a closure captures through use(). An arrow function
     * sees its parent's variables by value. Each holds what {@see self::routerHold()}
     * says: the parameters the router itself, a captured variable what it held outside,
     * and an arrow function's variable another parameter shadows the router by name only.
     *
     * @param  array<string, RouterHold>  $outer  The router variables of the enclosing scope
     * @return array<string, RouterHold>
     */
    private function functionRouters(Node\FunctionLike $function, array $outer, bool $callback): array
    {
        $routers = $function instanceof Node\Expr\ArrowFunction ? $outer : [];
        if ($function instanceof Node\Expr\Closure) {
            foreach ($function->uses as $use) {
                if (is_string($use->var->name) && array_key_exists($use->var->name, $outer)) {
                    $routers[$use->var->name] = $outer[$use->var->name];
                }
            }
        }

        foreach ($function->getParams() as $index => $param) {
            if ($param->var instanceof Node\Expr\Variable && is_string($param->var->name)) {
                if (($index === 0 && $callback) || $this->namesRouterClass($param->type)) {
                    $routers[$param->var->name] = self::HOLDS_ROUTER;
                } elseif (isset($routers[$param->var->name])) {
                    // Any other parameter shadows the variable an arrow function sees
                    $routers[$param->var->name] = self::HOLDS_NAME;
                }
            }
        }

        return $routers;
    }

    /**
     * Whether a type or class name is one the container resolves the router as, or a
     * nullable, union or intersection type naming one.
     */
    private function namesRouterClass(?Node $name): bool
    {
        if ($name instanceof Node\NullableType) {
            return $this->namesRouterClass($name->type);
        }

        if ($name instanceof Node\UnionType || $name instanceof Node\IntersectionType) {
            foreach ($name->types as $type) {
                if ($this->namesRouterClass($type)) {
                    return true;
                }
            }

            return false;
        }

        if (! $name instanceof Node\Name) {
            return false;
        }
        $resolved = $name->getAttribute('resolvedName');

        return in_array(($resolved instanceof Node\Name ? $resolved : $name)->toString(), self::ROUTER_CLASSES, true);
    }

    /**
     * The existing route file a group argument names by path, __DIR__.'/...' or
     * base_path('...'), or null. A bare string is not read: Router::loadRoutes()
     * requires it from the include path, not the declaring file's directory.
     *
     * @internal An implementation detail of csrf-protection and of this class itself, outside this package's backward-compatibility promise.
     */
    public function groupRouteFile(Node\Expr $expr, string $dir): ?string
    {
        $path = $expr instanceof String_ ? null : $this->resolveWithRoutingPath($expr, $dir);
        $normalized = $path === null ? null : $this->normalizePath($path);

        return $normalized !== null && file_exists($normalized) ? $normalized : null;
    }

    /**
     * Whether a node is a group(...) call on the router: Route::group(...), or ->group(...)
     * at the end of a chain the router starts (see {@see self::chainOnRouter()}). The name
     * is matched case-insensitively, as PHP calls methods.
     *
     * @param  array<string, mixed>  $routers  Variables that hold the router in this scope
     *
     * @phpstan-assert-if-true MethodCall|StaticCall $node
     */
    private function isGroupCall(Node $node, array $routers): bool
    {
        return ($node instanceof MethodCall || $node instanceof StaticCall)
            && $node->name instanceof Identifier
            && $node->name->toLowerString() === 'group'
            && $this->chainOnRouter($node instanceof MethodCall ? $node->var : $node, $routers);
    }

    /**
     * Whether a call chain is made on the router: one of its links, or the class of a
     * static call it starts at, is the router (see {@see self::isRouteRoot()}). A chain
     * on Route::middleware(...) holds the router's registrar, whose calls register routes.
     *
     * @param  array<string, mixed>  $routers
     */
    private function chainOnRouter(Node $node, array $routers): bool
    {
        return $this->routerHold($node, $routers) !== null;
    }

    /**
     * What a call chain made on the router (see {@see self::chainOnRouter()}) holds, from
     * evidence only: the router itself, a root {@see self::isRouterItself()} knows other
     * than by a name, such as app('router') or $this->app['router'], or a variable the walk
     * recorded as the router, such as a group callback's first parameter or one assigned
     * app('router'), with no call made on it; a registrar, such as Route::middleware(...),
     * $r->middleware(...) or a variable recorded as one; or the router only by the name
     * isRouteRoot() reads it by, a $router or $this->router the walk recorded no value for,
     * which group detection reads as the router and the route verbs a walk marks do not.
     * Null when the chain is not made on the router. With $rootOnly, what its root holds,
     * whatever calls are made on it.
     *
     * @param  array<string, mixed>  $routers
     * @return RouterHold
     */
    private function routerHold(Node $node, array $routers, bool $rootOnly = false): ?string
    {
        $called = false;
        $other = false;
        while (true) {
            if ($this->isRouteRoot($node, $routers)) {
                // A call that hands back anything but a registrar, such as getRoutes(), leaves the router
                if ($other) {
                    return self::HOLDS_NAME;
                }
                $hold = match (true) {
                    $node instanceof Node\Expr\Variable => is_string($node->name) ? ($routers[$node->name] ?? self::HOLDS_NAME) : self::HOLDS_NAME,
                    $node instanceof Node\Expr\PropertyFetch && $node->var instanceof Node\Expr\Variable && $node->var->name === 'this' => self::HOLDS_NAME,
                    default => self::HOLDS_ROUTER,
                };
                $hold = in_array($hold, [self::HOLDS_ROUTER, self::HOLDS_REGISTRAR], true) ? $hold : self::HOLDS_NAME;

                return $called && ! $rootOnly && $hold === self::HOLDS_ROUTER ? self::HOLDS_REGISTRAR : $hold;
            }
            if ($node instanceof MethodCall) {
                $other = $other || ! $this->returnsRegistrar($node);
                $node = $node->var;
                $called = true;

                continue;
            }

            if (! $node instanceof StaticCall || ! $this->isRouteRoot($node->class, $routers)) {
                return null;
            }
            if ($other) {
                return self::HOLDS_NAME;
            }
            if ($this->isRouterItself($node, $routers)) {
                return $called && ! $rootOnly ? self::HOLDS_REGISTRAR : self::HOLDS_ROUTER;
            }

            return $this->returnsRegistrar($node) ? self::HOLDS_REGISTRAR : self::HOLDS_NAME;
        }
    }

    /**
     * Whether a call on the router or a registrar hands back a registrar: one that sets a
     * registrar attribute (see {@see self::REGISTRAR_ATTRIBUTES}), a where...() constraint,
     * attribute() or group(), as RouteRegistrar and Router::__call() return it.
     */
    private function returnsRegistrar(MethodCall|StaticCall $call): bool
    {
        $name = $call->name instanceof Identifier ? $call->name->toLowerString() : '';

        return in_array($name, self::REGISTRAR_ATTRIBUTES, true) || in_array($name, ['attribute', 'group'], true) || str_starts_with($name, 'where');
    }

    /**
     * Whether a node is the router: the Route facade, by the name as written or the name
     * an import resolves it to, so an aliased import counts; a $router variable or one of
     * $routers; $this->router; or the container's router, reached as app('router'),
     * resolve(Router::class), App::make('router'), or on the container ($this->app, $app,
     * app() or Container::getInstance()) through ['router'], ->router, ->make(...),
     * ->get(...) or ->makeWith(...), given 'router', Router::class or Registrar::class.
     *
     * @param  array<string, mixed>  $routers
     */
    private function isRouteRoot(Node $root, array $routers): bool
    {
        if ($root instanceof Node\Name) {
            $resolved = $root->getAttribute('resolvedName');

            return strcasecmp($root->getLast(), 'Route') === 0
                || ($resolved instanceof Node\Name && strcasecmp($resolved->getLast(), 'Route') === 0);
        }

        if ($root instanceof Node\Expr\Variable) {
            return is_string($root->name) && ($root->name === 'router' || isset($routers[$root->name]));
        }

        if ($root instanceof Node\Expr\PropertyFetch) {
            return $root->name instanceof Identifier && $root->name->toLowerString() === 'router'
                && (($root->var instanceof Node\Expr\Variable && $root->var->name === 'this') || $this->isContainer($root->var));
        }

        if ($root instanceof Node\Expr\ArrayDimFetch) {
            return $this->isContainer($root->var) && $this->namesRouter($root->dim);
        }

        if ($root instanceof FuncCall) {
            return $this->isFunction($root, ['app', 'resolve']) && $this->namesRouter($this->firstArgument($root));
        }

        $resolves = ($root instanceof MethodCall || $root instanceof StaticCall)
            && $root->name instanceof Identifier
            && in_array($root->name->toLowerString(), ['make', 'get', 'makewith'], true)
            && $this->namesRouter($this->firstArgument($root));

        return $resolves && (($root instanceof MethodCall && $this->isContainer($root->var))
            || ($root instanceof StaticCall && $root->class instanceof Node\Name && strcasecmp($this->resolvedLast($root->class), 'App') === 0));
    }

    /**
     * Whether an expression is the application container: $this->app, $this->container,
     * $app, $container, app() or Container::getInstance().
     */
    private function isContainer(Node $expr): bool
    {
        if ($expr instanceof Node\Expr\Variable) {
            return in_array($expr->name, ['app', 'container'], true);
        }

        if ($expr instanceof Node\Expr\PropertyFetch) {
            return $expr->var instanceof Node\Expr\Variable && $expr->var->name === 'this'
                && $expr->name instanceof Identifier && in_array($expr->name->toLowerString(), ['app', 'container'], true);
        }

        if ($expr instanceof FuncCall) {
            return $this->isFunction($expr, ['app']) && $expr->args === [];
        }

        return $expr instanceof StaticCall && $expr->class instanceof Node\Name
            && strcasecmp($this->resolvedLast($expr->class), 'Container') === 0
            && $expr->name instanceof Identifier && $expr->name->toLowerString() === 'getinstance';
    }

    /**
     * The last segment of a class name as an import resolves it, or as written.
     */
    private function resolvedLast(Node\Name $name): string
    {
        $resolved = $name->getAttribute('resolvedName');

        return ($resolved instanceof Node\Name ? $resolved : $name)->getLast();
    }

    /**
     * @param  list<string>  $names  Lowercase function names
     */
    private function isFunction(FuncCall $call, array $names): bool
    {
        return $call->name instanceof Node\Name && in_array(ltrim($call->name->toLowerString(), '\\'), $names, true);
    }

    private function firstArgument(FuncCall|MethodCall|StaticCall $call): ?Node\Expr
    {
        $first = $call->args[0] ?? null;

        return $first instanceof Node\Arg ? $first->value : null;
    }

    /**
     * Whether a value is the router's container binding: 'router', Router::class or
     * Registrar::class.
     */
    private function namesRouter(?Node\Expr $value): bool
    {
        if ($value instanceof String_) {
            return $value->value === 'router' || in_array(ltrim($value->value, '\\'), self::ROUTER_CLASSES, true);
        }

        return $value instanceof Node\Expr\ClassConstFetch
            && $value->name instanceof Identifier && $value->name->toLowerString() === 'class'
            && $this->namesRouterClass($value->class);
    }

    /**
     * The normalized absolute path of an existing file a require/include in $dir loads,
     * or null when the path cannot be read or the file does not exist.
     *
     * @internal An implementation detail of csrf-protection and of this class itself, outside this package's backward-compatibility promise.
     */
    public function includedFile(Include_ $include, string $dir): ?string
    {
        $path = $this->resolveIncludePath($include->expr, $dir);

        return $path !== null && file_exists($path) ? $this->normalizePath($path) : null;
    }

    /**
     * Finds route files registered with a throttle middleware on their group
     * inside bootstrap/app.php.
     *
     * @return array<string>
     */
    private function getFilesRegisteredWithThrottleMiddlewareInBootstrap(): array
    {
        return $this->getFilesRegisteredWithThrottleMiddlewareInFile(
            $this->basePath.'/bootstrap/app.php'
        );
    }

    /**
     * Finds route files registered with a throttle middleware on their group
     * in any PHP file under app/Providers/.
     *
     * @return array<string>
     */
    private function getFilesRegisteredWithThrottleMiddlewareInProvidersDir(): array
    {
        $providersDir = $this->basePath.'/app/Providers';
        if (! is_dir($providersDir)) {
            return [];
        }

        $found = [];
        foreach (glob($providersDir.'/*.php') ?: [] as $file) {
            $found = array_merge($found, $this->getFilesRegisteredWithThrottleMiddlewareInFile($file));
        }

        return $found;
    }

    /**
     * Finds route files registered with a throttle middleware on their group in the
     * given PHP file, as {@see self::groupRegistrations()} reads them, unless the groups
     * exclude it (see {@see self::groupsThrottle()}).
     *
     * @return array<string>
     */
    private function getFilesRegisteredWithThrottleMiddlewareInFile(string $filePath): array
    {
        $found = [];
        foreach ($this->groupRegistrations($filePath) as $registration) {
            if ($this->groupsThrottle($registration['calls'])) {
                $found[] = $registration['file'];
            }
        }

        return $found;
    }

    /**
     * The middleware the ->$method(...) calls (lowercase) in a group's registrar chain
     * apply, such as ->middleware('web'), ->middleware('auth', 'web') or
     * ->withoutMiddleware(['web']), which reads only its first argument. Every
     * ->withoutMiddleware() call counts, as RouteRegistrar merges them; only the last
     * ->middleware() call does, as each middleware() call replaces the last. Walking the
     * chain inward, that is the first one met. A registrar held in a variable continues the
     * chain it holds, and a variable among the entries is read as the value it holds (see
     * {@see self::HELD_VALUE}).
     *
     * @return array<Node\Expr>
     */
    private function chainEntries(Node $node, string $method): array
    {
        $entries = [];
        $node = $node instanceof Node\Expr ? self::heldValue($node) : $node;
        while ($node instanceof MethodCall || $node instanceof StaticCall) {
            $call = $this->attributeStandIn($node);
            if ($call->name instanceof Identifier && $call->name->toLowerString() === $method) {
                if ($method !== 'withoutmiddleware') {
                    return self::heldEntries($this->middlewareEntries($call));
                }
                array_push($entries, ...self::heldEntries($this->excludedEntries($call)));
            }
            if (! $node instanceof MethodCall) {
                break;
            }
            $node = self::heldValue($node->var);
        }

        return $entries;
    }

    /**
     * Middleware entries with a variable read as the value it holds, a list it holds read
     * as its items.
     *
     * @param  array<Node\Expr>  $entries
     * @return list<Node\Expr>
     *
     * @internal An implementation detail of csrf-protection and of this class itself, outside this package's backward-compatibility promise.
     */
    public static function heldEntries(array $entries): array
    {
        $held = [];
        foreach ($entries as $entry) {
            $value = self::heldValue($entry);
            if ($value instanceof Node\Expr\Array_ && $value !== $entry) {
                foreach ($value->items as $item) {
                    if ($item instanceof Node\Expr\ArrayItem) {
                        $held[] = self::heldValue($item->value);
                    }
                }
            } else {
                $held[] = $value;
            }
        }

        return $held;
    }

    /**
     * The value a variable holds where it is read (see {@see self::HELD_VALUE}), or the
     * expression itself.
     *
     * @internal An implementation detail of csrf-protection and of this class itself, outside this package's backward-compatibility promise.
     */
    public static function heldValue(Node\Expr $node): Node\Expr
    {
        $value = $node instanceof Node\Expr\Variable ? $node->getAttribute(self::HELD_VALUE) : null;

        return $value instanceof Node\Expr ? $value : $node;
    }

    /**
     * The middleware a ->withoutMiddleware(...) call excludes: its first argument, a list or
     * one middleware, as Route::withoutMiddleware() wraps it and RouteRegistrar passes it on.
     * Later arguments are dropped.
     *
     * @return array<Node\Expr>
     */
    private function excludedEntries(StaticCall|MethodCall $call): array
    {
        $first = $call->args[0] ?? null;
        if (! $first instanceof Node\Arg) {
            return [];
        }

        if (! $first->value instanceof Node\Expr\Array_) {
            return [$first->value];
        }

        $entries = [];
        foreach ($first->value->items as $item) {
            if ($item instanceof Node\Expr\ArrayItem) {
                $entries[] = $item->value;
            }
        }

        return $entries;
    }

    /**
     * The middleware a ->middleware(...) call registers, read as Laravel's Router and
     * RouteRegistrar read their arguments: a leading array is the whole list and any
     * later arguments are dropped; otherwise every argument is one middleware.
     *
     * @return array<Node\Expr>
     *
     * @internal An implementation detail of csrf-protection and of this class itself, outside this package's backward-compatibility promise.
     */
    public function middlewareEntries(StaticCall|MethodCall $call): array
    {
        $firstArg = $call->args[0] ?? null;
        if ($firstArg instanceof Node\Arg && $firstArg->value instanceof Node\Expr\Array_) {
            $entries = [];
            foreach ($firstArg->value->items as $item) {
                if ($item instanceof Node\Expr\ArrayItem) {
                    $entries[] = $item->value;
                }
            }

            return $entries;
        }

        $entries = [];
        foreach ($call->args as $arg) {
            if ($arg instanceof Node\Arg) {
                $entries[] = $arg->value;
            }
        }

        return $entries;
    }

    /**
     * Extracts the file path from a base_path('routes/X.php') expression.
     */
    private function extractBasePathArgument(Node $node): ?string
    {
        if (! ($node instanceof FuncCall)) {
            return null;
        }

        $name = $node->name;
        if (! ($name instanceof Node\Name) || (string) $name !== 'base_path') {
            return null;
        }

        $firstArg = $node->args[0] ?? null;
        if (! ($firstArg instanceof Node\Arg)) {
            return null;
        }

        $arg = $firstArg->value;
        if (! ($arg instanceof String_)) {
            return null;
        }

        return $this->basePath.'/'.ltrim($arg->value, '/');
    }

    /**
     * Resolves a require/include expression to an absolute path.
     * Handles __DIR__ . '/file.php', base_path('routes/file.php') and bare 'file.php' patterns.
     */
    private function resolveIncludePath(Node $expr, string $dir): ?string
    {
        // __DIR__ . '/auth.php'
        if ($expr instanceof Concat && $expr->left instanceof Dir && $expr->right instanceof String_) {
            return $dir.$expr->right->value;
        }

        // base_path('routes/auth.php')
        $basePath = $this->extractBasePathArgument($expr);
        if ($basePath !== null) {
            return $basePath;
        }

        // 'auth.php' (bare relative string)
        if ($expr instanceof String_) {
            $value = $expr->value;

            return str_starts_with($value, '/') ? $value : $dir.'/'.$value;
        }

        return null;
    }
}
