<?php

declare(strict_types=1);

namespace ShieldCI\Analyzers\Security;

use PhpParser\Node;
use PhpParser\Node\ArrayItem;
use PhpParser\Node\Expr;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\String_;
use PhpParser\Node\Stmt;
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

/**
 * Detects missing CSRF protection vulnerabilities.
 *
 * Checks for:
 * - Forms without @csrf directive
 * - AJAX requests without CSRF token
 * - Routes without CSRF middleware (VerifyCsrfToken in Laravel 9/10, ValidateCsrfToken in Laravel 11/12,
 *   PreventRequestForgery in Laravel 13+)
 * - Overly broad CSRF exceptions in middleware $except array (Laravel 9/10)
 * - Overly broad CSRF exceptions in validateCsrfTokens() / preventRequestForgery() (Laravel 11+)
 * - Explicitly disabled CSRF protection in bootstrap/app.php (Laravel 11+), read through the AST:
 *   - $middleware->web(remove: [...]) or removeFromGroup('web', ...) naming the CSRF middleware
 *     the web group holds for the installed Laravel version
 *   - $middleware->group('web', [...]) without CSRF middleware
 *   - $middleware->web(replace: [...]) or replaceInGroup('web', ...) swapping CSRF middleware out
 *   - validateCsrfTokens(except: ['*']) / preventRequestForgery(except: ['*'])
 *
 * @phpstan-type CsrfState array{group: bool, applied: list<string>, excluded: list<string|null>, api: bool, unread: bool}
 * @phpstan-type RouteLoad array{state: CsrfState, known: bool, proven: bool, once: bool, apiFile: bool}
 * @phpstan-type GroupChanges array{entries: list<string|null>|null, line: int, replacements: array<string, list<string|null>>, replacementLines: array<string, int>, removals: array<string, int>, additions: list<string|null>, unreadable: bool, removalsUnknown: bool}
 * @phpstan-type MiddlewareMaps array{aliases: array<string, list<string|null>>, groups: array<string, list<string|null>>}
 * @phpstan-type MiddlewareCall Expr\MethodCall|Expr\StaticCall
 * @phpstan-type ActionMiddleware array{middleware: list<string|null>|null, excluded: list<string|null>|null, dropsRegistrar: bool}
 * @phpstan-type BladeLayers array{masked: string, opaque: string, escaped: string, literal: string, plain: string, directives: string, elsewhere: list<array{int, int, string|null, string|null}>}
 * @phpstan-type ComponentUsage array{offset: int, view: string, label: string, start: int, end: int|null, include?: true}
 * @phpstan-type RouteWalk array{
 *     routes: array<int, array{line: int, method: string, states: non-empty-list<CsrfState>, closures: list<int>}>,
 *     groups: array<int, non-empty-list<array{state: CsrfState, closures: list<int>}>>,
 *     variables: array<string, int>,
 *     resolved: array<int, list<Expr>>,
 *     includes: list<array{include: Expr\Include_, closures: list<int>}>,
 *     paths: list<array{path: Expr, state: CsrfState, closures: list<int>}>,
 *     routers: array<int, array<string, true>>,
 *     callbacks: array<int, true>,
 *     late: bool,
 * }
 */
class CsrfAnalyzer extends AbstractFileAnalyzer
{
    use DetectsLaravelVersion;
    use MatchesProjectPaths;
    use ReadsMiddlewareConfigurator;
    use ResolvesClassNames;

    /**
     * Middleware methods that take CSRF exceptions, lowercased. Laravel 13 deprecated
     * validateCsrfTokens() in favour of preventRequestForgery().
     *
     * @var array<int, string>
     */
    private const CSRF_EXCEPT_METHODS = ['validatecsrftokens', 'preventrequestforgery'];

    /**
     * CSRF middleware names an application may register. Laravel 13 renamed ValidateCsrfToken to
     * PreventRequestForgery and keeps the old names as subclasses, so any of them may appear.
     *
     * @var array<int, string>
     */
    private const CSRF_MIDDLEWARE = ['VerifyCsrfToken', 'ValidateCsrfToken', 'PreventRequestForgery'];

    /**
     * Maps that register nothing: the api group Laravel always defines, here with the one entry
     * it always holds.
     *
     * @var MiddlewareMaps
     */
    private const NO_MAPS = ['aliases' => [], 'groups' => ['api' => ['Illuminate\\Routing\\Middleware\\SubstituteBindings']]];

    /**
     * Stands among what an alias may name for whatever is registered under a name that cannot be
     * read, which may be that alias.
     */
    private const UNNAMED = '?';

    /**
     * The configurator methods that change the group their first argument names, lowercased.
     *
     * @var list<string>
     */
    private const GROUP_METHODS = [
        'group', 'appendtogroup', 'prependtogroup', 'removefromgroup', 'replaceingroup',
        'insertbeforeingroup', 'insertafteringroup',
    ];

    /**
     * The Kernel and router methods that set or drop every alias or group at once, lowercased.
     *
     * @var list<string>
     */
    private const NAME_SETTERS = ['setmiddlewarealiases', 'setmiddlewaregroups', 'flushmiddlewaregroups'];

    /**
     * The CSRF state of a chain that applies and excludes nothing.
     *
     * @var array{group: false, applied: list<string>, excluded: list<string|null>, api: false, unread: false}
     */
    private const NO_CSRF = ['group' => false, 'applied' => [], 'excluded' => [], 'api' => false, 'unread' => false];

    /**
     * What an action that names no middleware gives a route (see routeActionMiddleware()).
     *
     * @var ActionMiddleware
     */
    private const NO_ACTION_MIDDLEWARE = ['middleware' => null, 'excluded' => null, 'dropsRegistrar' => false];

    /**
     * The most registrations of one route statesReaching() follows, one per group() call that
     * runs each reused group callback around it; the walk stops once it has this many. Also the
     * most loads of one route file addLoad() keeps.
     */
    private const MAX_REGISTRATIONS = 64;

    /**
     * A CSRF token Blade emits from a directive or helper: the csrf directive, which Blade
     * compiles in any case since it finds the compile method case-insensitively, standing
     * alone as Blade requires, so neither `admin@csrf.example.com`, a longer `@csrfToken`
     * nor an escaped `@@csrf` counts; the x-csrf component; or the csrf_field() helper.
     */
    private const CSRF_DIRECTIVE_PATTERN = '/(?<![\w@])(?i:@csrf)\b|<x-csrf\s*\/?>|csrf_field\(\)/';

    /**
     * A FormData built from a form element, which carries the form's _token field. An empty
     * new FormData() holds only what is appended to it, so it is not credited.
     */
    private const FORM_DATA_OF_FORM = '/\bnew\s+FormData\s*\(\s*[^\s)]/';

    /**
     * A hidden token input written out by hand: an input named _token, whose other
     * attributes may hold a `>` inside a quoted value. The quote-aware alternative only
     * repeats possessive runs, stopping at an `n` that starts the token name, so a long
     * attribute run is consumed in a few steps rather than one backtracking frame per byte.
     */
    private const CSRF_INPUT_PATTERN = '/<input[^<>]*name\s*=\s*["\']_token["\']'
        .'|<input(?:[^"\'<>n]++|n(?!ame\s*=\s*["\']_token["\'])|"[^"]*+"|\'[^\']*+\')*+name\s*=\s*["\']_token["\']/';

    /**
     * An echo of a component's default slot, escaped or raw, optionally with a `??` default.
     */
    private const SLOT_ECHO_PATTERN = '/\{\{\s*\$slot\s*(?:\?\?[^}]*)?\}\}|\{!!\s*\$slot\s*(?:\?\?[^!]*)?!!\}/';

    /**
     * The include, includeIf and component directives, in any case as Blade compiles them,
     * with a quoted view name in group 2 and an optional data argument after it.
     */
    private const INCLUDE_PATTERN = '/(?<![\w@])@(?:include(?:if)?|component)\s*\(\s*(["\'])([^"\']*)\1\s*[,)]/i';

    /**
     * The includeFirst directive with a literal array of view names in group 1.
     */
    private const INCLUDE_FIRST_PATTERN = '/(?<![\w@])@includefirst\s*\(\s*\[([^\]]*)\]/i';

    /**
     * An anonymous component tag, `<x-name` or `<x:name`, with the name in group 1, as
     * Blade's ComponentTagCompiler reads one. Whitespace, `/` or `>` must follow, so
     * `<x-form` does not match the start of `<x-form-input`.
     */
    private const COMPONENT_TAG_PATTERN = '/<x[-:]([\w\-:.]+)(?=[\s\/>])/';

    /**
     * The most bytes directiveArguments() reads for one directive's argument list.
     */
    private const MAX_DIRECTIVE_ARGUMENTS = 1000;

    /**
     * The RouteRegistrar attribute methods, lowercased: calls a chain makes before it registers
     * a route or group. The where*() constraint helpers stay on the registrar too.
     *
     * @var list<string>
     */
    private const REGISTRAR_ATTRIBUTES = [
        'as', 'can', 'controller', 'domain', 'metadata', 'middleware', 'missing', 'name',
        'namespace', 'prefix', 'scopebindings', 'where', 'withoutmiddleware', 'withoutscopedbindings',
    ];

    /**
     * The methods, lowercase, that register a route or open a group on the router or a
     * registrar, besides the resource registrations (see RESOURCE_REGISTRATIONS).
     */
    private const ROUTE_REGISTRATIONS = ['get', 'post', 'put', 'patch', 'delete', 'options', 'any', 'match', 'group'];

    /**
     * The framework's VerifyCsrfToken, which an application's own CSRF middleware extends.
     */
    private const FRAMEWORK_VERIFY_CSRF = 'Illuminate\\Foundation\\Http\\Middleware\\VerifyCsrfToken';

    /**
     * Router methods that register resource routes, lowercased, each with the method label its
     * findings carry and whether it is a plural form that takes a list of resources.
     *
     * @var array<string, array{string, bool}>
     */
    private const RESOURCE_REGISTRATIONS = [
        'resource' => ['RESOURCE', false],
        'apiresource' => ['RESOURCE', false],
        'resources' => ['RESOURCE', true],
        'apiresources' => ['RESOURCE', true],
        'softdeletableresources' => ['RESOURCE', true],
        'singleton' => ['SINGLETON', false],
        'apisingleton' => ['SINGLETON', false],
        'singletons' => ['SINGLETON', true],
        'apisingletons' => ['SINGLETON', true],
    ];

    /**
     * The classes the container resolves the router as, besides its 'router' binding.
     *
     * @var list<string>
     */
    private const ROUTER_CLASSES = ['Illuminate\Routing\Router', 'Illuminate\Contracts\Routing\Registrar'];

    /**
     * The CSRF middleware the web group holds, as modelled from app/Http/Kernel.php (see
     * kernelWebGroupCsrf()) or bootstrap/app.php, or null when it is not modelled: the
     * application has neither file, the Kernel's web group cannot be settled, withMiddleware()
     * is not given a closure, or a group, append, remove or replace list cannot be read. An
     * alias or nested group is held as the classes it resolves to, which exclusions name.
     *
     * @var list<string>|null
     */
    private ?array $webGroupCsrf = null;

    /**
     * All CSRF middleware the web group may hold, which excluding 'web' removes, or null when
     * that cannot be read.
     *
     * @var list<string>|null
     */
    private ?array $webGroupMayHold = null;

    /**
     * The CSRF middleware a bootstrap/app.php web group surely keeps when it is not modelled only
     * because an append or prepend list cannot be read. Appends and prepends only add entries
     * (Middleware::getMiddlewareGroups()), so the default or readable group's CSRF entries left
     * after replacements and removals still run. Null otherwise.
     *
     * @var list<string>|null
     */
    private ?array $webGroupCsrfKept = null;

    /**
     * The middleware aliases and groups bootstrap/app.php and the providers register: what is
     * surely registered, with null for an alias that is not settled, then all that may be under
     * a name that is read (see readMiddlewareMaps()). Neither holds any beside an
     * app/Http/Kernel.php.
     *
     * @var array{MiddlewareMaps, MiddlewareMaps}
     */
    private array $bootstrapMaps = [self::NO_MAPS, self::NO_MAPS];

    /**
     * What each middleware name a route applies (0) or excludes (1) resolves to, for this run (see
     * routeMiddleware()).
     *
     * @var array<int, array<string, list<string>>>
     */
    private array $routeNames = [];

    /**
     * Whether each middleware name is CSRF middleware, for this run (see namesCsrfMiddleware()).
     *
     * @var array<string, bool>
     */
    private array $csrfNames = [];

    /**
     * Whether the Kernel's global $middleware runs CSRF middleware, as read from a Kernel the
     * application uses and nothing may change. withoutMiddleware() and excluded_middleware filter
     * route middleware only, so no route exclusion removes that check.
     */
    private bool $globalCsrf = false;

    /**
     * Whether rendering a view emits a CSRF token, by the view name an include gives, for
     * the views included from form bodies during this run (see viewEmitsCsrfToken()).
     *
     * @var array<string, bool>
     */
    private array $viewTokens = [];

    /**
     * What each view read for an include holds, by view name: whether its own text holds a
     * CSRF token and the views it renders, or null when the view has no readable file.
     *
     * @var array<string, array{bool, list<string>}|null>
     */
    private array $viewContents = [];

    /**
     * The file each view name renders, or null when it has none, for this run (see viewPath()).
     *
     * @var array<string, string|null>
     */
    private array $viewPaths = [];

    /**
     * The view each anonymous component tag name renders, or null, for this run (see componentView()).
     *
     * @var array<string, string|null>
     */
    private array $componentViews = [];

    public function __construct(
        private AstParser $parser
    ) {}

    protected function metadata(): AnalyzerMetadata
    {
        return new AnalyzerMetadata(
            id: 'csrf-protection',
            name: 'CSRF Protection Analyzer',
            description: 'Detects missing CSRF (Cross-Site Request Forgery) protection',
            category: Category::Security,
            severity: Severity::Critical,
            tags: ['csrf', 'cross-site-request-forgery', 'security', 'forms'],
            timeToFix: 20
        );
    }

    public function shouldRun(): bool
    {
        // Check if there are any files to analyze
        $hasBladeFiles = ! empty($this->getBladeFiles());
        $hasJsFiles = ! empty($this->getJavaScriptFiles());
        $hasRoutes = ! empty($this->getRouteFiles());

        $hasMiddleware = $this->csrfMiddlewareFile() !== null;

        $kernelFile = $this->buildPath('app', 'Http', 'Kernel.php');
        $bootstrapApp = $this->buildPath('bootstrap', 'app.php');
        $hasKernelOrBootstrap = file_exists($kernelFile) || file_exists($bootstrapApp);

        return $hasBladeFiles || $hasJsFiles || $hasRoutes || $hasMiddleware || $hasKernelOrBootstrap;
    }

    public function getSkipReason(): string
    {
        return 'No Blade templates, JavaScript files, routes, or CSRF middleware found to analyze';
    }

    protected function runAnalysis(): ResultInterface
    {
        $issues = [];
        $this->webGroupCsrf = null;
        $this->webGroupMayHold = null;
        $this->webGroupCsrfKept = null;
        $this->bootstrapMaps = [self::NO_MAPS, self::NO_MAPS];
        $this->routeNames = [];
        $this->csrfNames = [];
        $this->globalCsrf = false;
        $this->viewTokens = [];
        $this->viewContents = [];
        $this->viewPaths = [];
        $this->componentViews = [];

        // Check Blade templates for forms without @csrf
        $bladeFiles = $this->getBladeFiles();
        $jsFiles = $this->getJavaScriptFiles();
        $jqueryCsrf = $this->ajaxSetupSendsCsrfHeader([...$bladeFiles, ...$jsFiles, ...$this->frontendEntryFiles($jsFiles)]);
        $slotForms = [];
        $forwards = [];
        $rendered = [];
        foreach ($bladeFiles as $file) {
            $this->checkBladeFormsForCsrf($file, $issues, $slotForms, $forwards, $rendered);
            $this->checkAjaxRequestsForCsrf($file, $issues, $jqueryCsrf);
        }

        // Forms that render a view's slot are judged where the view is used
        $this->checkComponentCallersForCsrf($bladeFiles, $slotForms, $forwards, $rendered, $issues);

        // Check JavaScript files for AJAX without CSRF token
        foreach ($jsFiles as $file) {
            $this->checkJavaScriptAjaxForCsrf($file, $issues, $jqueryCsrf);
        }

        // Check VerifyCsrfToken middleware for overly broad exceptions
        $this->checkCsrfMiddlewareExceptions($issues);

        // Check VerifyCsrfToken middleware registration
        $this->checkCsrfMiddlewareRegistration($issues);

        // Compute route files covered by web/API middleware via external registration
        // (require from web.php/api.php, or Route::middleware()->group() in bootstrap/app.php)
        $bootstrapParser = new BootstrapRouteParser($this->getBasePath(), $this->parser);
        $webProtectedFiles = $bootstrapParser->getWebProtectedRouteFiles();
        $apiRegisteredFiles = $bootstrapParser->getApiRegisteredRouteFiles();

        // Check route files for routes that should have CSRF protection
        $this->checkRoutesForCsrfMiddleware($this->getRouteFiles(), $issues, $bootstrapParser, $webProtectedFiles, $apiRegisteredFiles);

        $summary = empty($issues)
            ? 'No CSRF protection issues detected'
            : sprintf('Found %d potential CSRF protection issue%s', count($issues), count($issues) === 1 ? '' : 's');

        return $this->resultBySeverity($summary, $issues);
    }

    /**
     * Check Blade templates for forms without @csrf directive.
     *
     * ALL forms in Blade templates require CSRF protection - no exceptions.
     * Blade templates are web views; if building an API, use JSON responses instead of forms.
     *
     * Accepts multiple CSRF protection patterns, in the form body or in a view the body
     * renders (see spanEmitsCsrfToken()):
     * - @csrf or @csrf() - Blade directive, in any case
     * - <x-csrf /> or <x-csrf/> - Blade component
     * - csrf_field() - Helper function
     * - <input name="_token" ... /> - Manual token input
     *
     * Scans the form body up to its </form>, never past the next <form>, with Blade and
     * HTML comments blanked, so a token or a closing tag that is commented out does not count.
     *
     * A form in a view under resources/views that has no token but renders the slot is
     * not reported here: the token may come from whatever a caller passes in. It is
     * recorded under the view name, and checkComponentCallersForCsrf() judges it at its
     * callers, or in place when it has none. So is a usage in a view that passes the view's
     * own slot on without a token, as an edge from that view to the one it uses.
     *
     * @param  array<int, Issue>  &$issues
     * @param  array<string, array{file: string, forms: non-empty-list<array{int, string}>, ids: array<string, true>}>  &$slotForms  Each view's file, the line and method of each slot form, and the literal ids in those forms
     * @param  list<array{owner: string, target: string, file: string, line: int, label: string}>  &$forwards
     * @param  array<string, array<string, true>>  &$rendered  Each file with a component usage and the views its usages render
     */
    private function checkBladeFormsForCsrf(string $file, array &$issues, array &$slotForms, array &$forwards, array &$rendered): void
    {
        $content = FileParser::readFile($file);
        if ($content === null || ! $this->mayHoldFormsOrUsages($content)) {
            return;
        }

        $layers = $this->bladeLayers($content);
        $view = $this->viewName($file);

        foreach ($this->mutatingForms($layers) as [$lineNumber, $method, $start, $end, $tagStart]) {
            if ($this->spanEmitsCsrfToken($layers, $start, $end, $tagStart)) {
                continue;
            }

            if ($view !== null && $this->spanEchoesSlot($layers, $start, $end)) {
                $forms = $slotForms[$view]['forms'] ?? [];
                $forms[] = [$lineNumber + 1, $method];

                // A caller's slot may teleport into the form by its own id or one in its body
                $ids = ($slotForms[$view]['ids'] ?? []) + ($this->idsIn(substr($layers['opaque'], $tagStart, $end - $tagStart)) ?? []);
                $slotForms[$view] = ['file' => $file, 'forms' => $forms, 'ids' => $ids];

                continue;
            }

            $issues[] = $this->unprotectedFormIssue($file, $lineNumber + 1, $method);
        }

        $lineNumber = 1;
        $countedTo = 0;

        foreach ($this->componentUsages($layers) as $usage) {
            $rendered[$file][$usage['view']] = true;

            if ($view === null || ! $this->usageForwardsSlot($layers, $usage)) {
                continue;
            }

            $lineNumber += substr_count($layers['plain'], "\n", $countedTo, $usage['offset'] - $countedTo);
            $countedTo = $usage['offset'];
            $forwards[] = ['owner' => $view, 'target' => $usage['view'], 'file' => $file, 'line' => $lineNumber, 'label' => $usage['label']];
        }
    }

    /**
     * Judge the slot forms checkBladeFormsForCsrf() set aside. Every usage of such a view,
     * a component tag or a component directive, is reported at the caller's line when the
     * slot it passes holds no token either; a self-closing usage passes no slot, so it is
     * always reported.
     *
     * A view that passes its own slot on to such a view without a token, or includes it,
     * which shares its `$slot`, renders it in that form too, so it is judged at its callers
     * in turn, through any number of wrappers: the set of slot views grows until no edge
     * adds one, which also ends on views that pass their slots to each other.
     *
     * The callers are the analyzed Blade files, of which only those whose usages render a
     * slot view (see checkBladeFormsForCsrf()) are read again. A slot view none of them
     * uses, as when it is rendered by a class-based or dynamic component, or only from files
     * excluded_paths covers, is reported in place: each of its slot forms, and each usage
     * or include through which it passes its slot on. An include from a file outside
     * resources/views has no view to forward through, so it is judged as a caller with no
     * slot.
     *
     * @param  list<string>  $bladeFiles
     * @param  array<string, array{file: string, forms: non-empty-list<array{int, string}>, ids: array<string, true>}>  $slotForms
     * @param  list<array{owner: string, target: string, file: string, line: int, label: string}>  $forwards
     * @param  array<string, array<string, true>>  $rendered
     * @param  array<int, Issue>  &$issues
     */
    private function checkComponentCallersForCsrf(array $bladeFiles, array $slotForms, array $forwards, array $rendered, array &$issues): void
    {
        $slotViews = array_map(static fn (array $view): string => $view['forms'][0][1], $slotForms);
        $slotIds = array_map(static fn (array $view): array => $view['ids'], $slotForms);

        do {
            $grew = false;

            foreach ($forwards as $forward) {
                if (isset($slotViews[$forward['target']]) && ! isset($slotViews[$forward['owner']])) {
                    $slotViews[$forward['owner']] = $slotViews[$forward['target']];
                    $slotIds[$forward['owner']] = $slotIds[$forward['target']] ?? [];
                    $grew = true;
                }
            }
        } while ($grew);

        if ($slotViews === []) {
            return;
        }

        $used = [];

        foreach ($bladeFiles as $file) {
            if (array_intersect_key($rendered[$file] ?? [], $slotViews) === []) {
                continue;
            }

            $content = FileParser::readFile($file);
            if ($content === null) {
                continue;
            }

            $layers = $this->bladeLayers($content);
            $isView = $this->viewName($file) !== null;
            $lineNumber = 1;
            $countedTo = 0;

            foreach ($this->componentUsages($layers) as $usage) {
                if (! isset($slotViews[$usage['view']])) {
                    continue;
                }

                $used[$usage['view']] = true;

                // Usages come in source order, so the lines are counted once across the file
                $lineNumber += substr_count($layers['plain'], "\n", $countedTo, $usage['offset'] - $countedTo);
                $countedTo = $usage['offset'];

                // A view passing its own slot on, by an include or a slot echo, is judged at its own callers
                if ($isView && isset($usage['include'])) {
                    continue;
                }

                if ($usage['end'] !== null
                    && ($this->spanEmitsCsrfToken($layers, $usage['start'], $usage['end'], null, $slotIds[$usage['view']] ?? [])
                        || ($isView && $this->spanEchoesSlot($layers, $usage['start'], $usage['end'])))) {
                    continue;
                }

                $issues[] = $this->unprotectedFormIssue($file, $lineNumber, $slotViews[$usage['view']], ['component' => $usage['label']]);
            }
        }

        foreach ($slotForms as $view => ['file' => $file, 'forms' => $forms]) {
            foreach (isset($used[$view]) ? [] : $forms as [$line, $method]) {
                $issues[] = $this->unprotectedFormIssue($file, $line, $method);
            }
        }

        foreach ($forwards as $forward) {
            if (isset($slotViews[$forward['target']]) && ! isset($used[$forward['owner']])) {
                $issues[] = $this->unprotectedFormIssue($forward['file'], $forward['line'], $slotViews[$forward['target']], ['component' => $forward['label']]);
            }
        }
    }

    /**
     * Whether a template may hold a form or a component usage at all. Blanking only removes
     * text, so a template without `<form`, a component tag opener, the component directive
     * or an include has neither, and its layers need not be built.
     */
    private function mayHoldFormsOrUsages(string $content): bool
    {
        return stripos($content, '<form') !== false || preg_match('/<x[-:]|@component|@include/i', $content) === 1;
    }

    /**
     * Whether a usage in a view passes the view's own slot on without a token. An include
     * always does: the included view shares the includer's variables, so it renders the
     * same `$slot`, and data passed to the include, even `['slot' => ...]`, is not read.
     *
     * @param  BladeLayers  $layers
     * @param  ComponentUsage  $usage
     */
    private function usageForwardsSlot(array $layers, array $usage): bool
    {
        // An include shares the includer's variables, $slot among them
        if (isset($usage['include'])) {
            return true;
        }

        return $usage['end'] !== null
            && $this->spanEchoesSlot($layers, $usage['start'], $usage['end'])
            && ! $this->spanEmitsCsrfToken($layers, $usage['start'], $usage['end']);
    }

    /**
     * The finding for a mutating form that emits no CSRF token.
     *
     * @param  array<string, string>  $metadata  Extra metadata
     */
    private function unprotectedFormIssue(string $file, int $line, string $method, array $metadata = []): Issue
    {
        return $this->createIssueWithSnippet(
            message: 'Form without CSRF protection - missing @csrf directive',
            filePath: $file,
            lineNumber: $line,
            severity: Severity::High,
            recommendation: 'Add the @csrf Blade directive inside the form tag to include a hidden CSRF token field.',
            metadata: [
                'file' => basename($file),
                'form_method' => $method,
                'line' => $line,
            ] + $metadata
        );
    }

    /**
     * The view name of a Blade file under resources/views, such as components.forms.post,
     * or null for any other file.
     */
    private function viewName(string $file): ?string
    {
        $path = $this->projectPath($file);
        $prefix = '/resources/views/';
        if (! str_starts_with($path, $prefix) || ! str_ends_with($path, '.blade.php')) {
            return null;
        }

        return str_replace('/', '.', substr($path, strlen($prefix), -strlen('.blade.php')));
    }

    /**
     * The view an anonymous component tag name renders, as Laravel looks it up: x-forms is
     * components.forms, else components.forms.index, else components.forms.forms, the
     * first whose file exists. Null for a namespaced name, a named slot, the dynamic
     * component, or a name with no such file.
     */
    private function componentView(string $name): ?string
    {
        if (array_key_exists($name, $this->componentViews)) {
            return $this->componentViews[$name];
        }

        $view = null;
        if (! str_contains($name, ':') && $name !== 'slot' && $name !== 'dynamic-component') {
            $base = 'components.'.$name;
            $last = substr((string) strrchr('.'.$name, '.'), 1);

            foreach ([$base, $base.'.index', $base.'.'.$last] as $candidate) {
                if ($this->viewPath($candidate) !== null) {
                    $view = $candidate;

                    break;
                }
            }
        }

        return $this->componentViews[$name] = $view;
    }

    /**
     * The file a view name renders under resources/views, the .blade.php file before a plain
     * .php one as Laravel's finder tries them, or null when it has neither or the name is
     * not a plain dotted one.
     */
    private function viewPath(string $view): ?string
    {
        if (array_key_exists($view, $this->viewPaths)) {
            return $this->viewPaths[$view];
        }

        $path = null;
        if ($this->isPlainViewName($view)) {
            $base = $this->buildPath('resources', 'views', str_replace('.', '/', $view));

            foreach (['.blade.php', '.php'] as $extension) {
                if (is_file($base.$extension)) {
                    $path = $base.$extension;

                    break;
                }
            }
        }

        return $this->viewPaths[$view] = $path;
    }

    /**
     * Every usage of an anonymous component in a template, in source order: its byte
     * offset, the component view it renders, a label for the finding, and the span of the
     * slot it passes, whose end is null for a self-closing tag or one never closed.
     *
     * A usage is a tag (see COMPONENT_TAG_PATTERN), a component directive naming a view,
     * whose slot runs to its matching endcomponent, or a literal include, includeIf or
     * includeFirst, which renders the view with no slot. View names are normalized from
     * slashes to dots, as Laravel does. Both are found with comments, verbatim
     * blocks, escapes and echoes blanked (see bladeLayers()), since Blade outputs those as
     * text. A tag ends at the first `>` outside a quoted attribute value or the balanced
     * parentheses of a directive attribute such as `@class(['wide' => $wide])`, so an
     * arrow inside either does not end it early.
     *
     * A tag's slot runs to the nearest closing tag of the same name, written with `x-` or
     * `x:`. A component nested in one of the same name therefore lends the outer usage only
     * the text up to the inner closing tag, and both usages share that closing tag. The next
     * closing tag of each name is remembered and only searched for again once a usage starts
     * past it (see componentCloser()), so the pass stays linear in the file size.
     *
     * @param  BladeLayers  $layers
     * @return list<ComponentUsage>
     */
    private function componentUsages(array $layers): array
    {
        $plain = $layers['plain'];
        $usages = [];
        $closerAt = [];
        $offset = 0;

        while (preg_match(self::COMPONENT_TAG_PATTERN, $plain, $open, PREG_OFFSET_CAPTURE, $offset) === 1) {
            [$opener, $start] = $open[0];
            $name = $open[1][0];
            $offset = $start + strlen($opener);

            $view = $this->componentView($name);
            if ($view === null) {
                continue;
            }

            // Echoes are already blanked; a directive attribute such as @class([...]) is skipped
            // with its balanced parentheses, as ComponentTagCompiler does
            if (preg_match('/\G(?:[^>"\'@]++|"[^"]*+"|\'[^\']*+\'|@\w++(\((?:[^()]++|(?1))*+\))?+|@)*+>/', $plain, $tag, 0, $offset) === 1) {
                $tagEnd = $offset + strlen($tag[0]);
            } else {
                // The quotes or parentheses do not pair up, so they cannot be skipped either.
                $bare = strpos($plain, '>', $offset);
                if ($bare === false) {
                    break;
                }

                $tagEnd = $bare + 1;
            }

            $end = $plain[$tagEnd - 2] !== '/' ? $this->componentCloser($plain, $name, $tagEnd, $closerAt) : null;

            $usages[] = ['offset' => $start, 'view' => $view, 'label' => 'x-'.$name, 'start' => $tagEnd, 'end' => $end];
            $offset = $tagEnd;
        }

        // Each component directive still open; a componentFirst or one naming a computed view
        // is kept unjudged (null) so that its endcomponent does not close an enclosing block
        $blocks = [];
        $offset = 0;
        while (preg_match('/(?<![\w@])@(?:component\s*\((?:\s*(["\'])([^"\']*)\1\s*[,)])?|componentfirst\s*\(|endcomponent(?:first)?\b)/i', $plain, $directive, PREG_OFFSET_CAPTURE, $offset) === 1) {
            [$text, $start] = $directive[0];
            $offset = $start + strlen($text);

            if (stripos($text, '@end') !== 0) {
                // Laravel normalizes a slash-separated view name to dots
                $blocks[] = isset($directive[2])
                    ? ['offset' => $start, 'view' => str_replace('/', '.', $directive[2][0]), 'label' => $directive[2][0], 'start' => $offset, 'end' => null]
                    : null;

                continue;
            }

            $block = array_pop($blocks);
            if ($block !== null) {
                $block['end'] = $start;
                $usages[] = $block;
            }
        }

        // A component directive never closed passes no slot
        array_push($usages, ...array_filter($blocks));

        // An include renders the view with no slot, as a self-closing tag does
        preg_match_all('/(?<![\w@])@include(?:if)?\s*\(\s*(["\'])([^"\']*)\1\s*[,)]/i', $plain, $includes, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);
        foreach ($includes as $include) {
            $usages[] = ['offset' => $include[0][1], 'view' => str_replace('/', '.', $include[2][0]), 'label' => $include[2][0], 'start' => $include[0][1], 'end' => null, 'include' => true];
        }

        preg_match_all(self::INCLUDE_FIRST_PATTERN, $plain, $firsts, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);
        foreach ($firsts as $first) {
            $view = $this->firstExistingView($first[1][0]);
            if ($view !== null) {
                $usages[] = ['offset' => $first[0][1], 'view' => str_replace('/', '.', $view), 'label' => $view, 'start' => $first[0][1], 'end' => null, 'include' => true];
            }
        }

        $usages = array_values(array_filter($usages, fn (array $usage): bool => $this->viewPath($usage['view']) !== null));

        usort($usages, static fn (array $a, array $b): int => $a['offset'] <=> $b['offset']);

        return $usages;
    }

    /**
     * The offset of the nearest closing tag of a component, `</x-name>` or `</x:name>` with
     * optional whitespace after the slash as Blade allows, at or
     * after the given offset, or null when there is none. Each name's next closing tag is
     * remembered and only searched for again once a usage starts past it, and a name found
     * without one is never searched for again.
     *
     * @param  array<string, int|false>  $closerAt
     */
    private function componentCloser(string $plain, string $name, int $offset, array &$closerAt): ?int
    {
        if (! array_key_exists($name, $closerAt) || ($closerAt[$name] !== false && $closerAt[$name] < $offset)) {
            $closerAt[$name] = preg_match('/<\/\s*x[-:]'.preg_quote($name, '/').'\s*>/', $plain, $closer, PREG_OFFSET_CAPTURE, $offset) === 1
                ? $closer[0][1]
                : false;
        }

        return $closerAt[$name] !== false ? $closerAt[$name] : null;
    }

    /**
     * The literal stack names the stack directive renders in a text, as a set, or null
     * when the match fails, such as on a PCRE limit.
     *
     * @return array<string, true>|null
     */
    private function stacksIn(string $directives): ?array
    {
        if (preg_match_all('/(?<![\w@])@stack\s*\(\s*(["\'])([^"\']*)\1/i', $directives, $matches) === false) {
            return null;
        }

        return array_fill_keys($matches[2], true);
    }

    /**
     * The id attribute values of the tags in a text, as a set. Each tag is read whole, so an
     * id written inside another attribute's quoted value does not count. Null when a match
     * fails, such as on a PCRE limit.
     *
     * @return array<string, true>|null
     */
    private function idsIn(string $opaque): ?array
    {
        $ids = [];
        if (preg_match_all('/<[a-zA-Z][\w:.\-]*+((?:[^>"\']++|"[^"]*+"|\'[^\']*+\')*+)>/', $opaque, $tags) === false) {
            return null;
        }

        foreach ($tags[1] as $attributes) {
            if (preg_match_all('/"[^"]*+"|\'[^\']*+\'|(?<![\w:.-])id\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s"\'>]+))/i', $attributes, $matches, PREG_SET_ORDER | PREG_UNMATCHED_AS_NULL) === false) {
                return null;
            }

            foreach ($matches as $match) {
                $id = $match[1] ?? $match[2] ?? $match[3] ?? null;
                if ($id !== null) {
                    $ids[$id] = true;
                }
            }
        }

        return $ids;
    }

    /**
     * Whether a span of a template echoes the component's slot, outside comments, verbatim
     * blocks and escaped echoes, which Blade prints as text.
     *
     * @param  BladeLayers  $layers
     */
    private function spanEchoesSlot(array $layers, int $start, int $end): bool
    {
        return preg_match(self::SLOT_ECHO_PATTERN, $this->spanText($layers['literal'], $start, $end, $this->elsewhereRanges($layers, $start, $end))) === 1;
    }

    /**
     * Whether a span of a template emits a CSRF token, itself (see spanHoldsCsrfToken()) or
     * through a view it includes or a component it renders. A form body passes its tag's
     * start as $context, so a teleport into the form's own id counts as inside it, and a
     * caller's slot passes the ids of the form it renders in as $targets.
     *
     * @param  BladeLayers  $layers
     * @param  array<string, true>  $targets
     */
    private function spanEmitsCsrfToken(array $layers, int $start, int $end, ?int $context = null, array $targets = []): bool
    {
        $ranges = $this->elsewhereRanges($layers, $start, $end, $context, $targets);

        if ($this->spanHoldsCsrfToken($layers, $start, $end, $ranges)) {
            return true;
        }

        foreach ($this->renderedViews($this->spanText($layers['plain'], $start, $end, $ranges)) as $view) {
            if ($this->viewEmitsCsrfToken($view)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether a span of a template holds a CSRF token of its own. The directive and helper
     * are looked for outside verbatim blocks and escapes, which Blade prints as text, and a
     * hand-written input both with echoes kept and with them blanked, so an attribute bag
     * echo holding `=>` does not cut the tag short. A regex that fails rather than answers
     * counts as a token, so an error never turns into a finding.
     *
     * @param  BladeLayers  $layers
     * @param  list<array{int, int}>  $ranges  The ranges elsewhereRanges() gives for the span
     */
    private function spanHoldsCsrfToken(array $layers, int $start, int $end, array $ranges): bool
    {
        // A match that fails, such as on a PCRE limit, counts as a token rather than a finding
        return preg_match(self::CSRF_DIRECTIVE_PATTERN, $this->spanText($layers['literal'], $start, $end, $ranges)) !== 0
            || preg_match(self::CSRF_INPUT_PATTERN, $this->spanText($layers['masked'], $start, $end, $ranges)) !== 0
            || preg_match(self::CSRF_INPUT_PATTERN, $this->spanText($layers['opaque'], $start, $end, $ranges)) !== 0;
    }

    /**
     * The ranges of a span to blank because the blocks there render elsewhere (see
     * elsewhereSpans()), each from where the block starts inside the span, in order and
     * never overlapping. A block that opens before the span encloses it, so the span renders
     * there along with its own tokens and is kept. Also kept:
     * - a stack entry whose stack the span itself renders with the stack directive
     * - a teleport whose `#id` target is an element inside the span or, for a form body,
     *   the form tag itself, whose start $context gives, or one of the $targets ids, which
     *   a caller's slot gets from the form that renders it
     * - either kind of block when reading the span's stacks or ids fails, such as on a PCRE
     *   limit, as a failed token match counts as a token
     *
     * Computed once per span and applied to each layer with spanText().
     *
     * @param  BladeLayers  $layers
     * @param  array<string, true>  $targets
     * @return list<array{int, int}>
     */
    private function elsewhereRanges(array $layers, int $start, int $end, ?int $context = null, array $targets = []): array
    {
        $blocks = $layers['elsewhere'];

        // The first block starting at or after the span, by binary search over the sorted starts
        $low = 0;
        $high = count($blocks);
        while ($low < $high) {
            $middle = intdiv($low + $high, 2);
            if ($blocks[$middle][0] < $start) {
                $low = $middle + 1;
            } else {
                $high = $middle;
            }
        }

        // Where the span itself renders a stack or holds a teleport target, read once per span
        $stacks = null;
        $ids = null;
        $idsFrom = $context ?? $start;

        $ranges = [];
        $coveredTo = $start;
        for ($i = $low; $i < count($blocks) && $blocks[$i][0] < $end; $i++) {
            [$blockStart, $blockEnd, $stack, $target] = $blocks[$i];

            // A block whose content renders back inside the span stays
            if ($stack !== null) {
                $stacks ??= $this->stacksIn(substr($layers['directives'], $start, $end - $start)) ?? false;
                if ($stacks === false || isset($stacks[$stack])) {
                    continue;
                }
            }

            if ($target !== null && ! isset($targets[$target])) {
                $ids ??= $this->idsIn(substr($layers['opaque'], $idsFrom, $end - $idsFrom)) ?? false;
                if ($ids === false || isset($ids[$target])) {
                    continue;
                }
            } elseif ($target !== null) {
                continue;
            }

            // A block nested in one already blanked adds only what extends past it
            $blockStart = max($blockStart, $coveredTo);
            $blockEnd = min($blockEnd, $end);
            if ($blockEnd > $blockStart) {
                $ranges[] = [$blockStart, $blockEnd];
                $coveredTo = $blockEnd;
            }
        }

        return $ranges;
    }

    /**
     * A span of one layer with the given ranges blanked, keeping every newline. Built from
     * pieces, so blanking many ranges stays linear in the span length.
     *
     * @param  list<array{int, int}>  $ranges
     */
    private function spanText(string $source, int $start, int $end, array $ranges): string
    {
        if ($ranges === []) {
            return substr($source, $start, $end - $start);
        }

        $pieces = [];
        $copiedTo = $start;
        foreach ($ranges as [$from, $to]) {
            $pieces[] = substr($source, $copiedTo, $from - $copiedTo);
            $pieces[] = $this->blankText(substr($source, $from, $to - $from));
            $copiedTo = $to;
        }

        $pieces[] = substr($source, $copiedTo, $end - $copiedTo);

        return implode('', $pieces);
    }

    /**
     * The byte spans, ordered by start, of the blocks whose output a browser does not place
     * where they are written, so a token inside one never joins the form around it:
     * - a stack entry: push, pushOnce, pushIf, prepend or prependOnce up to its matching end
     *   directive, in any case as Blade dispatches them
     * - an Alpine `<template x-teleport>` element, which renders its content elsewhere in
     *   the page, up to its balanced `</template>`
     *
     * Stack directives are read from text with Blade comments, verbatim blocks, escapes,
     * php blocks and echoes blanked but HTML comments kept, since Blade compiles a directive
     * inside an HTML comment too. Every entry pushes onto the one stack Blade's push and
     * prepend share, and any end directive pops it, so nested entries pair by depth and an
     * end with no entry open closes nothing. A push or prepend with a second argument other
     * than an empty string, `@push('styles', '<link ...>')`, takes its content inline and
     * has no end (startPush() only opens a block for empty content); a second argument that
     * is not a literal counts as inline too. pushOnce and prependOnce take an id there and
     * pushIf a condition first, so those always open one.
     *
     * Every tag is read whole from the opaque layer, so a `<template` written inside
     * another tag's quoted attribute value or an echo opens nothing, and the raw text of a
     * script or style is skipped to its closing tag. Nested templates are balanced with a
     * stack. Every opener is scanned, so a block inside another is recorded too, and both
     * passes stay linear in the file size.
     *
     * Each span carries where its content does render when that can be read: the literal
     * stack name of a stack entry, and the id of a teleport whose target is a literal `#id`
     * (see elsewhereRanges()). A stack entry whose stack name is not a literal may render
     * anywhere, so it gets no span and is never blanked.
     *
     * @return list<array{int, int, string|null, string|null}>
     */
    private function elsewhereSpans(string $directives, string $opaque): array
    {
        $spans = [];
        // The start and literal stack name of each open entry, kept side by side
        $open = [];
        $openStacks = [];
        $offset = 0;

        while (preg_match('/(?<![\w@])@(?:end(?:push(?:once|if)?|prepend(?:once)?)\b|(push(?:once|if)?|prepend(?:once)?)\s*(?=\())/i', $directives, $directive, PREG_OFFSET_CAPTURE, $offset) === 1) {
            [$text, $start] = $directive[0];
            $offset = $start + strlen($text);

            // Every end directive pops the one stack all entries share; one with no entry open closes nothing
            if (str_starts_with(strtolower($text), '@end')) {
                // An entry whose stack name is not a literal may render anywhere, so it is kept
                $opener = array_pop($open);
                $stack = array_pop($openStacks);
                if ($opener !== null && $stack !== null) {
                    $spans[] = [$opener, $offset, $stack, null];
                }

                continue;
            }

            $kind = strtolower($directive[1][0] ?? '');
            $arguments = $this->directiveArguments($directives, $offset);

            // push and prepend take non-empty content inline as a second argument, with no end
            if (in_array($kind, ['push', 'prepend'], true) && $arguments !== null && count($arguments) > 1
                && ! in_array(trim($arguments[1]), ["''", '""'], true)) {
                continue;
            }

            // pushIf names its stack after the condition
            $stack = $arguments === null ? null : $this->literalString($kind === 'pushif' ? end($arguments) : $arguments[0]);
            $open[] = $start;
            $openStacks[] = $stack;
        }

        $openTemplates = [];
        $templateTargets = [];
        $offset = 0;
        // Every tag is read whole, so a `<template` inside another tag's quoted value is skipped with it
        while (preg_match('/<\/?([a-zA-Z][\w:.\-]*+)((?:[^>"\']++|"[^"]*+"|\'[^\']*+\')*+)>/', $opaque, $tag, PREG_OFFSET_CAPTURE, $offset) === 1) {
            $tagStart = $tag[0][1];
            $offset = $tagStart + strlen($tag[0][0]);

            $name = strtolower($tag[1][0]);

            // A script or style holds raw text up to its closing tag, never markup
            if (in_array($name, ['script', 'style'], true) && ! str_starts_with($tag[0][0], '</')) {
                if (preg_match('/<\/'.$name.'\s*>/i', $opaque, $close, PREG_OFFSET_CAPTURE, $offset) !== 1) {
                    break;
                }

                $offset = $close[0][1];

                continue;
            }

            if ($name !== 'template') {
                continue;
            }

            if (! str_starts_with($tag[0][0], '</')) {
                // Only the attribute names count, not a quoted value that mentions one
                $names = (string) preg_replace('/"[^"]*+"|\'[^\']*+\'/', '', $tag[2][0]);
                $teleports = preg_match('/(?<![\w:.-])x-teleport(?![\w-])/i', $names) === 1;
                $openTemplates[] = $teleports ? $tagStart : null;
                $templateTargets[] = $teleports ? $this->teleportTarget($tag[2][0]) : null;

                continue;
            }

            // Each open template's start, or null for one that does not teleport, and its target id
            $templateStart = array_pop($openTemplates);
            $target = array_pop($templateTargets);
            if ($templateStart !== null) {
                $spans[] = [$templateStart, $offset, null, $target];
            }
        }

        usort($spans, static fn (array $a, array $b): int => $a[0] <=> $b[0]);

        return $spans;
    }

    /**
     * The top-level arguments of the parenthesized list at the offset, split on commas
     * outside quoted strings and nested brackets, or null when no list opens there or it
     * does not close within MAX_DIRECTIVE_ARGUMENTS bytes, which bounds the scan so a
     * directive left open cannot make the pass quadratic.
     *
     * @return non-empty-list<string>|null
     */
    private function directiveArguments(string $text, int $offset): ?array
    {
        if (preg_match('/\G\s*\(/', $text, $open, 0, $offset) !== 1) {
            return null;
        }

        $limit = min(strlen($text), $offset + self::MAX_DIRECTIVE_ARGUMENTS);
        $arguments = [];
        $argumentStart = $offset + strlen($open[0]);
        $depth = 0;

        for ($i = $argumentStart; $i < $limit; $i++) {
            $char = $text[$i];

            if ($char === '"' || $char === "'") {
                // Skip the quoted string, honouring backslash escapes
                for ($i++; $i < $limit && $text[$i] !== $char; $i++) {
                    if ($text[$i] === '\\') {
                        $i++;
                    }
                }
            } elseif ($char === '(' || $char === '[' || $char === '{') {
                $depth++;
            } elseif (($char === ')' || $char === ']' || $char === '}') && $depth > 0) {
                $depth--;
            } elseif ($char === ')') {
                $arguments[] = substr($text, $argumentStart, $i - $argumentStart);

                return $arguments;
            } elseif ($char === ',' && $depth === 0) {
                $arguments[] = substr($text, $argumentStart, $i - $argumentStart);
                $argumentStart = $i + 1;
            }
        }

        return null;
    }

    /**
     * The value of an argument that is a single quoted string literal without quotes inside
     * it, or null for any other expression.
     */
    private function literalString(string $argument): ?string
    {
        return preg_match('/\A\s*(["\'])([^"\']*)\1\s*\z/', $argument, $match) === 1 ? $match[2] : null;
    }

    /**
     * The id an x-teleport attribute targets when its value is a literal `#id`, or null for
     * any other target, such as body.
     */
    private function teleportTarget(string $attributes): ?string
    {
        preg_match_all('/"[^"]*+"|\'[^\']*+\'|(?<![\w:.-])x-teleport(?:\.[\w.-]+)?\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s"\'>]+))/i', $attributes, $matches, PREG_SET_ORDER | PREG_UNMATCHED_AS_NULL);

        foreach ($matches as $match) {
            $value = $match[1] ?? $match[2] ?? $match[3] ?? null;
            if ($value !== null) {
                return preg_match('/\A#([\w\-]+)\z/', trim($value), $id) === 1 ? $id[1] : null;
            }
        }

        return null;
    }

    /**
     * The first view with a file among an includeFirst list, or null when the list is not
     * made of quoted names alone, none of them has a file, or a namespaced or otherwise
     * unlocatable name comes before the first that has one, since that view may exist.
     */
    private function firstExistingView(string $list): ?string
    {
        if (trim((string) preg_replace('/(["\'])[^"\']*\1|,/', '', $list)) !== '') {
            return null;
        }

        preg_match_all('/(["\'])([^"\']*)\1/', $list, $names);
        foreach ($names[2] as $name) {
            // A namespaced or otherwise unlocatable name may exist, so the lookup stops there
            if (! $this->isPlainViewName($name)) {
                return null;
            }

            if ($this->viewPath($name) !== null) {
                return $name;
            }
        }

        return null;
    }

    /**
     * Whether a view name is a plain dotted or slashed one that resolves under
     * resources/views, not a namespaced (`pkg::view`) or other name.
     */
    private function isPlainViewName(string $view): bool
    {
        return preg_match('/\A[\w\-]+(?:[.\/][\w\-]+)*\z/', $view) === 1;
    }

    /**
     * The views a text renders by a literal name, in order and without repeats: those the
     * include, includeIf and component directives name, the first existing view an
     * includeFirst lists, and the view of each anonymous component tag. A namespaced
     * (`pkg::view`) or computed name is left out, as its file cannot be located here, and so
     * is a view without a file. The text is expected with comments, verbatim blocks,
     * escapes and echoes blanked.
     *
     * @return list<string>
     */
    private function renderedViews(string $plain): array
    {
        $views = [];

        preg_match_all(self::INCLUDE_PATTERN, $plain, $includes);
        foreach ($includes[2] as $name) {
            if ($this->viewPath($name) !== null) {
                $views[] = $name;
            }
        }

        preg_match_all(self::INCLUDE_FIRST_PATTERN, $plain, $firsts);
        foreach ($firsts[1] as $list) {
            $view = $this->firstExistingView($list);
            if ($view !== null) {
                $views[] = $view;
            }
        }

        preg_match_all(self::COMPONENT_TAG_PATTERN, $plain, $tags);
        foreach ($tags[1] as $name) {
            $view = $this->componentView($name);
            if ($view !== null) {
                $views[] = $view;
            }
        }

        return array_values(array_unique($views));
    }

    /**
     * Whether rendering the named view emits a CSRF token: its own text holds one, or a view
     * it renders does, following includes and components breadth-first without recursion,
     * reading each view once, so a cycle ends and the walk is linear in the views reached.
     *
     * The view is read from resources/views on disk, whether or not the analyzed paths or
     * excluded_paths cover it, since that is the file Laravel renders.
     */
    private function viewEmitsCsrfToken(string $view): bool
    {
        if (isset($this->viewTokens[$view])) {
            return $this->viewTokens[$view];
        }

        $level = [$view];
        $seen = [$view => true];

        while ($level !== []) {
            $next = [];

            foreach ($level as $name) {
                $contents = $this->viewContents($name);
                if ($contents === null) {
                    continue;
                }

                if ($contents[0]) {
                    return $this->viewTokens[$view] = true;
                }

                foreach ($contents[1] as $rendered) {
                    if (! isset($seen[$rendered])) {
                        $seen[$rendered] = true;
                        $next[] = $rendered;
                    }
                }
            }

            $level = $next;
        }

        return $this->viewTokens[$view] = false;
    }

    /**
     * Whether the named view's own text holds a CSRF token (see spanHoldsCsrfToken()), and
     * the views it renders; null when its file cannot be read. A plain .php view is not
     * Blade: a csrf directive there is printed as text and its includes and tags are not
     * followed, so only a csrf_field() call in PHP code or a token input counts, outside PHP
     * and HTML comments.
     *
     * @return array{bool, list<string>}|null
     */
    private function viewContents(string $view): ?array
    {
        if (array_key_exists($view, $this->viewContents)) {
            return $this->viewContents[$view];
        }

        $path = $this->viewPath($view);
        $content = $path !== null ? FileParser::readFile($path) : null;
        if ($path === null || $content === null) {
            return $this->viewContents[$view] = null;
        }

        // A plain PHP view is not compiled, so only PHP output or a literal input emits a token
        if (! str_ends_with($path, '.blade.php')) {
            // The helper only runs inside PHP code; a file without an open tag is inline HTML
            // throughout, so it holds no PHP comments either
            $hasPhp = str_contains($content, '<?php') || str_contains($content, '<?=');
            $code = $hasPhp ? FileParser::stripCommentsAndInlineHtml($content) : '';
            $html = $this->blankDelimited($hasPhp ? FileParser::stripAllComments($content) : $content, ['<!--' => ['-->', '--!>']]);

            return $this->viewContents[$view] = [
                preg_match('/csrf_field\(\)/', $code) !== 0 || preg_match(self::CSRF_INPUT_PATTERN, $html) !== 0,
                [],
            ];
        }

        $layers = $this->bladeLayers($content);
        $length = strlen($content);
        $ranges = $this->elsewhereRanges($layers, 0, $length);

        return $this->viewContents[$view] = [
            $this->spanHoldsCsrfToken($layers, 0, $length, $ranges),
            $this->renderedViews($this->spanText($layers['plain'], 0, $length, $ranges)),
        ];
    }

    /**
     * A template read several ways, every one keeping each newline and byte offset:
     * - masked: Blade and HTML comments blanked
     * - opaque: masked with Blade echoes blanked too, for reading tags
     * - escaped: masked with only escaped `{{ }}` echoes blanked, for finding a closing
     *   tag, since a browser does see a `</form>` a raw echo or a Blade-escaped `@{{ }}`
     *   prints
     * - literal: masked with what Blade prints as text blanked: escaped directives such as
     *   `@@include` first, so an escaped `@@verbatim` opens no block, as Blade's
     *   `(?<!@)@verbatim` does not, then verbatim blocks and escaped echoes such as
     *   `@{{ $slot }}`
     * - plain: literal with php blocks, which Blade keeps as raw PHP, and echoes blanked
     *   too, for finding directives and component tags. The literal layer keeps php blocks,
     *   so a `csrf_field()` a php block echoes still counts as a token
     * - elsewhere: the spans of blocks rendered away from where they are written (see
     *   elsewhereSpans()), which spanText() blanks before a token or view is looked for
     *
     * @return BladeLayers
     */
    private function bladeLayers(string $content): array
    {
        $echoes = ['{{' => ['}}'], '{!!' => ['!!}']];
        $masked = $this->blankDelimited($content, ['{{--' => ['--}}'], '<!--' => ['-->', '--!>']]);
        $literal = $this->blankPrintedText($masked);
        $opaque = $this->blankDelimited($masked, $echoes);

        // Blanking only removes text, so a layer whose markers the template lacks is never read:
        // the closing-tag layer serves forms only, and the stack and teleport passes need
        // their directives or attribute
        $hasStacks = preg_match('/@(?:push|prepend)/i', $content) === 1;
        $hasTeleports = stripos($content, 'x-teleport') !== false;

        // Blade compiles a directive inside an HTML comment too, so stack entries are paired
        // on text that keeps HTML comments
        $directives = $hasStacks ? $this->blankBladeCode($this->blankPrintedText($this->blankDelimited($content, ['{{--' => ['--}}']]))) : '';

        return [
            'masked' => $masked,
            'opaque' => $opaque,
            'escaped' => stripos($content, '<form') !== false ? $this->blankEscapedEchoes($masked) : '',
            'literal' => $literal,
            'plain' => $this->blankBladeCode($literal),
            'directives' => $directives,
            'elsewhere' => $hasStacks || $hasTeleports ? $this->elsewhereSpans($directives, $hasTeleports ? $opaque : '') : [],
        ];
    }

    /**
     * The text with what Blade prints as text blanked: escaped directives such as
     * `@@include` first, so an escaped `@@verbatim` opens no block, then verbatim blocks
     * and escaped echoes such as `@{{ $slot }}`.
     */
    private function blankPrintedText(string $text): string
    {
        $text = (string) preg_replace_callback('/@@\w+/', static fn (array $escape): string => str_repeat(' ', strlen($escape[0])), $text);
        $text = $this->blankDelimited($text, ['@verbatim' => ['@endverbatim']]);

        return $this->blankDelimited($text, ['@{{' => ['}}'], '@{!!' => ['!!}']]);
    }

    /**
     * The text with php blocks, which Blade keeps as raw PHP, and echoes blanked.
     */
    private function blankBladeCode(string $text): string
    {
        return $this->blankDelimited($this->blankDelimited($text, ['@php' => ['@endphp']]), ['{{' => ['}}'], '{!!' => ['!!}']]);
    }

    /**
     * The text with every escaped `{{ }}` echo blanked except one Blade escapes as
     * `@{{ }}`, which it prints as text. The escaped opener is masked while blanking, with
     * the same length so offsets do not move.
     */
    private function blankEscapedEchoes(string $text): string
    {
        $kept = str_replace('@{{', "@\0\0", $text);

        return str_replace("@\0\0", '@{{', $this->blankDelimited($kept, ['{{' => ['}}']]));
    }

    /**
     * Every form whose opening tag names POST, PUT, PATCH or DELETE, as its 0-indexed
     * line, the upper-cased method, the byte span of its body and the offset of its tag.
     *
     * One forward pass over the whole template, so a tag whose attributes span several
     * lines is read like a one-line tag. Blade and HTML comments are blanked first,
     * keeping every newline, so a commented-out form, token or closing tag does not
     * count and line numbers stay exact.
     *
     * The tag itself is read with Blade echoes blanked too. Blade replaces an echo before
     * a browser ever parses the tag, so a quote or an arrow inside `{{ __("It's") }}` or
     * `{{ $attributes->merge([...]) }}` is not the tag's own. The closing tag is looked for
     * with escaped echoes blanked, so a `</form>` that `{{ '</form>' }}` prints as text does
     * not end the body, while one a raw `{!! !!}` echo prints does, as in the browser.
     *
     * A tag ends at the first `>` outside a quoted attribute value, so an arrow or a
     * comparison inside `action="..."` or `:class="..."` does not cut it short. Both the
     * tag end and the body are only looked for before the next `<form`: an unbalanced
     * quote then falls back to the first bare `>` rather than swallowing the following
     * form, a tag with no `>` before the next one is skipped, a missing `</form>` does
     * not lend a later form's token to this one, and no stretch of the file is read
     * twice, which keeps the pass linear in the file size.
     *
     * @param  BladeLayers  $layers
     * @return list<array{int, string, int, int, int}>
     */
    private function mutatingForms(array $layers): array
    {
        $opaque = $layers['opaque'];
        $length = strlen($opaque);

        $forms = [];
        $lineNumber = 0;
        $countedTo = 0;
        $next = $this->nextFormTagStart($opaque, 0);

        while ($next !== null) {
            $tagStart = $next;
            $next = $this->nextFormTagStart($opaque, $tagStart + 1);
            $windowEnd = $next ?? $length;
            $window = substr($opaque, $tagStart, $windowEnd - $tagStart);

            if (preg_match('/\A<form(?:[^>"\']++|"[^"]*+"|\'[^\']*+\')*+>/i', $window, $close) === 1) {
                $tag = $close[0];
                $method = $this->mutatingFormMethod($tag, true);
            } else {
                $bare = strpos($window, '>');
                if ($bare === false) {
                    continue;
                }

                // The quotes do not pair up, so they cannot be skipped as values either.
                $tag = substr($window, 0, $bare + 1);
                $method = $this->mutatingFormMethod($tag, false);
            }

            if ($method === null) {
                continue;
            }

            $bodyStart = $tagStart + strlen($tag);
            $bodyEnd = $windowEnd;
            if (preg_match('/<\/form\s*>/i', substr($layers['escaped'], $bodyStart, $windowEnd - $bodyStart), $closing, PREG_OFFSET_CAPTURE) === 1) {
                $bodyEnd = $bodyStart + $closing[0][1];
            }

            $lineNumber += substr_count($opaque, "\n", $countedTo, $tagStart - $countedTo);
            $countedTo = $tagStart;
            $forms[] = [$lineNumber, $method, $bodyStart, $bodyEnd, $tagStart];
        }

        return $forms;
    }

    /**
     * Byte offset of the next `<form` that opens a form element, not a longer tag name
     * such as `<formation` or `<form-wizard`.
     */
    private function nextFormTagStart(string $text, int $offset): ?int
    {
        return preg_match('/<form(?=[\s>\/])/i', $text, $open, PREG_OFFSET_CAPTURE, $offset) === 1
            ? $open[0][1]
            : null;
    }

    /**
     * The text with every span from one of the given openers to its nearest closer
     * replaced by spaces, keeping every newline so byte offsets and line numbers are
     * unchanged. An opener with no closer after it is left as text.
     *
     * HTML also ends a comment at `--!>`, and treats `<!-->` and `<!--->` as complete
     * empty comments, so those never blank the text up to a later `-->`.
     *
     * The next position of each closer is remembered and only searched for again once
     * the scan has passed it, and a closer found missing is never searched for again,
     * so the pass stays linear in the file size.
     *
     * @param  array<string, list<string>>  $closers  Each opener and the closers that end it.
     */
    private function blankDelimited(string $text, array $closers): string
    {
        $openers = '/'.implode('|', array_map(static fn (string $opener): string => preg_quote($opener, '/'), array_keys($closers))).'/';
        $nextAt = [];
        $pieces = [];
        $copiedTo = 0;
        $offset = 0;

        while (preg_match($openers, $text, $open, PREG_OFFSET_CAPTURE, $offset) === 1) {
            [$opener, $start] = $open[0];
            $offset = $start + strlen($opener);
            $end = null;

            if ($opener === '<!--') {
                $probe = substr($text, $offset, 2);
                $end = str_starts_with($probe, '>') ? $offset + 1 : ($probe === '->' ? $offset + 2 : null);
            }

            foreach ($end === null ? $closers[$opener] : [] as $closer) {
                // Remembered as the offset just past the closer, which \K reports directly.
                if (! array_key_exists($closer, $nextAt) || ($nextAt[$closer] !== false && $offset > $nextAt[$closer] - strlen($closer))) {
                    $nextAt[$closer] = preg_match('/'.preg_quote($closer, '/').'\K/', $text, $found, PREG_OFFSET_CAPTURE, $offset) === 1
                        ? $found[0][1]
                        : false;
                }

                $closerEnd = $nextAt[$closer];
                if ($closerEnd !== false && ($end === null || $closerEnd < $end)) {
                    $end = $closerEnd;
                }
            }

            if ($end === null) {
                continue;
            }

            $pieces[] = substr($text, $copiedTo, $start - $copiedTo);
            $pieces[] = $this->blankText(substr($text, $start, $end - $start));
            $copiedTo = $end;
            $offset = $end;
        }

        $pieces[] = substr($text, $copiedTo);

        return implode('', $pieces);
    }

    /**
     * The text with every byte but a newline replaced by a space, so offsets and line
     * numbers stay the same. One byte-for-byte translation, rather than a regex per span.
     */
    private function blankText(string $text): string
    {
        static $bytes = null;
        $bytes ??= implode('', array_map(chr(...), array_diff(range(0, 255), [10])));

        return strtr($text, $bytes, str_repeat(' ', 255));
    }

    /**
     * The upper-cased value of a form tag's `method` attribute when it is POST, PUT,
     * PATCH or DELETE, quoted or not. Only the first `method` attribute counts, as in
     * a browser.
     *
     * The name has to stand alone, so `data-method`, `formmethod` and a bound
     * `:method` or `x-bind:method` are not read as the form's own. When the tag's quotes
     * pair up, quoted values are consumed whole before `method` is looked for, so a
     * `method=` written inside another attribute's value is not read either.
     */
    private function mutatingFormMethod(string $tag, bool $quotesPair): ?string
    {
        $attribute = '(?<![\w:.@-])method\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s"\'>]+))';
        $pattern = $quotesPair ? '/"[^"]*"|\'[^\']*\'|'.$attribute.'/i' : '/'.$attribute.'/i';

        preg_match_all($pattern, $tag, $matches, PREG_SET_ORDER | PREG_UNMATCHED_AS_NULL);

        foreach ($matches as $match) {
            $value = $match[1] ?? $match[2] ?? $match[3] ?? null;
            if ($value === null) {
                continue;
            }

            $value = strtoupper($value);

            return in_array($value, ['POST', 'PUT', 'PATCH', 'DELETE'], true) ? $value : null;
        }

        return null;
    }

    /**
     * Check for AJAX requests without CSRF token in Blade files.
     *
     * Scans until natural boundary (closing parenthesis + semicolon) instead of hardcoded line limit.
     * Uses parenthesis depth tracking to find the end of AJAX call.
     *
     * A jQuery call is credited when $.ajaxSetup() sends a CSRF header ($jqueryCsrf).
     * A body of new FormData(form), inline or through a variable assigned one in the same
     * file, carries the form's _token field.
     *
     * @param  array<int, Issue>  &$issues
     */
    private function checkAjaxRequestsForCsrf(string $file, array &$issues, bool $jqueryCsrf): void
    {
        $content = FileParser::readFile($file);
        if ($content === null) {
            return;
        }

        $lines = FileParser::getLines($file);
        $formData = $this->formDataVariables($content);
        $sendsFormData = ['fetch' => $this->formDataOptionPattern($formData, 'body'), 'jQuery' => $this->formDataOptionPattern($formData, 'data')];

        foreach ($lines as $lineNumber => $line) {
            if (! is_string($line)) {
                continue;
            }

            // Check for jQuery AJAX with POST/PUT/PATCH/DELETE
            if (preg_match('/\$\.ajax\s*\(|fetch\s*\(/i', $line, $ajaxMatch)) {
                $hasPostMethod = false;
                $ajaxType = str_contains($ajaxMatch[0], 'fetch') ? 'fetch' : 'jQuery';
                $hasCsrfToken = $ajaxType === 'jQuery' && $jqueryCsrf;
                $formDataOption = $sendsFormData[$ajaxType];
                $parenDepth = 0;
                $foundOpeningParen = false;

                // Scan until we find the closing statement (closing paren + semicolon, or just semicolon)
                for ($i = $lineNumber; $i < count($lines); $i++) {
                    if (! isset($lines[$i]) || ! is_string($lines[$i])) {
                        continue;
                    }

                    $currentLine = $lines[$i];

                    // Track parenthesis depth to find end of AJAX call
                    $parenDepth += substr_count($currentLine, '(') - substr_count($currentLine, ')');
                    if (substr_count($currentLine, '(') > 0) {
                        $foundOpeningParen = true;
                    }

                    // Check for method: POST/PUT/PATCH/DELETE
                    if (preg_match('/method\s*:\s*["\']?\s*(?:POST|PUT|PATCH|DELETE)\s*["\']?/i', $currentLine)) {
                        $hasPostMethod = true;
                    }

                    // Check for CSRF token
                    if (preg_match('/X-CSRF-TOKEN|X-XSRF-TOKEN|_token|csrf|@csrf/i', $currentLine)
                        || preg_match(self::FORM_DATA_OF_FORM, $currentLine)
                        || ($formDataOption !== null && preg_match($formDataOption, $currentLine))) {
                        $hasCsrfToken = true;
                    }

                    // Stop if we've closed all parentheses and hit a semicolon, or exceeded reasonable search range
                    if ($foundOpeningParen && $parenDepth <= 0 && str_contains($currentLine, ';')) {
                        break;
                    }

                    // Safety limit: don't scan more than 30 lines for a single AJAX call
                    if ($i - $lineNumber > 30) {
                        break;
                    }
                }

                if ($hasPostMethod && ! $hasCsrfToken) {
                    $issues[] = $this->createIssueWithSnippet(
                        message: 'AJAX request without CSRF token',
                        filePath: $file,
                        lineNumber: $lineNumber + 1,
                        severity: Severity::High,
                        recommendation: 'Add the X-CSRF-TOKEN request header using the token value stored in the csrf-token meta tag.',
                        metadata: [
                            'file' => basename($file),
                            'ajax_type' => $ajaxType,
                            'line' => $lineNumber + 1,
                        ]
                    );
                }
            }
        }
    }

    /**
     * Check JavaScript files for AJAX without CSRF token.
     *
     * Only flags POST/PUT/PATCH/DELETE requests:
     * - fetch(url, {method: 'POST'}) - checks for method property
     * - $.ajax({method: 'POST'}) - checks for method property
     *
     * GET requests (fetch(url) without method, or method: 'GET') are not flagged.
     *
     * axios is not checked: it copies Laravel's XSRF-TOKEN cookie into the
     * X-XSRF-TOKEN header on same-origin requests, which the CSRF middleware accepts.
     *
     * A jQuery call is credited when $.ajaxSetup() sends a CSRF header ($jqueryCsrf).
     * A body of new FormData(form), inline or through a variable assigned one in the same
     * file, carries the form's _token field.
     *
     * @param  array<int, Issue>  &$issues
     */
    private function checkJavaScriptAjaxForCsrf(string $file, array &$issues, bool $jqueryCsrf): void
    {
        $content = FileParser::readFile($file);
        if ($content === null) {
            return;
        }

        $lines = FileParser::getLines($file);
        $formData = $this->formDataVariables($content);
        $sendsFormData = ['fetch' => $this->formDataOptionPattern($formData, 'body'), 'jQuery' => $this->formDataOptionPattern($formData, 'data')];

        foreach ($lines as $lineNumber => $line) {
            if (! is_string($line)) {
                continue;
            }

            // Check for fetch API or jQuery AJAX with POST methods
            if (preg_match('/fetch\s*\(|\.ajax\s*\(/i', $line, $jsMatch)) {
                $searchRange = min($lineNumber + 10, count($lines));
                $hasPostMethod = false;
                $ajaxLibrary = str_contains($jsMatch[0], 'fetch') ? 'fetch' : 'jQuery';
                $hasCsrfToken = $ajaxLibrary === 'jQuery' && $jqueryCsrf;
                $formDataOption = $sendsFormData[$ajaxLibrary];

                // Check if method is POST/PUT/PATCH/DELETE
                for ($i = $lineNumber; $i < $searchRange; $i++) {
                    // Check for method: 'POST' or method:'POST' (with or without quotes)
                    if (preg_match('/method\s*:\s*["\']?\s*(POST|PUT|PATCH|DELETE)\s*["\']?/i', $lines[$i])) {
                        $hasPostMethod = true;
                    }

                    if (preg_match('/X-CSRF-TOKEN|X-XSRF-TOKEN|csrf[-_]?token|_token/i', $lines[$i])
                        || preg_match(self::FORM_DATA_OF_FORM, $lines[$i])
                        || ($formDataOption !== null && preg_match($formDataOption, $lines[$i]))) {
                        $hasCsrfToken = true;
                    }

                    // Stop searching if we hit a semicolon or closing brace at statement level
                    if (preg_match('/^\s*[;}]\s*$/', $lines[$i])) {
                        break;
                    }
                }

                // Only flag if it's a POST/PUT/PATCH/DELETE request without CSRF token
                if ($hasPostMethod && ! $hasCsrfToken) {
                    $issues[] = $this->createIssueWithSnippet(
                        message: 'JavaScript AJAX request may be missing CSRF token',
                        filePath: $file,
                        lineNumber: $lineNumber + 1,
                        severity: Severity::Medium,
                        recommendation: 'Add CSRF token to headers or ensure Laravel\'s default CSRF setup is configured',
                        metadata: [
                            'file' => basename($file),
                            'ajax_library' => $ajaxLibrary,
                            'line' => $lineNumber + 1,
                            'severity_reason' => 'Medium severity because JS files may use global CSRF configuration',
                        ]
                    );
                }
            }
        }
    }

    /**
     * The variables a file assigns a FormData built from a form element, declared or bare.
     *
     * @return list<string>
     */
    private function formDataVariables(string $content): array
    {
        preg_match_all('/(?<![\w$.])([A-Za-z_$][\w$]*)\s*=\s*new\s+FormData\s*\(\s*[^\s)]/', $content, $matches);

        return array_values(array_unique($matches[1]));
    }

    /**
     * A pattern for a request option ('body' for fetch, 'data' for jQuery) that sends one of
     * those variables, including the shorthand { body } when the variable has the option's
     * name; null when the file assigns none.
     *
     * @param  list<string>  $variables
     */
    private function formDataOptionPattern(array $variables, string $option): ?string
    {
        if ($variables === []) {
            return null;
        }

        $names = implode('|', array_map(fn (string $name): string => preg_quote($name, '/'), $variables));
        $pattern = '\b'.$option.'\s*:\s*(?:'.$names.')(?![\w$])';

        if (in_array($option, $variables, true)) {
            $pattern .= '|(?:^|[{,])\s*'.$option.'\s*(?:[,}]|$)';
        }

        return '/'.$pattern.'/';
    }

    /**
     * The conventional frontend entry files outside the scanned paths, read only for the
     * $.ajaxSetup() credit.
     *
     * The default paths cover resources/views but not resources/js, where Laravel's
     * bootstrap.js sets up jQuery. Only these two files are read, never the whole folder,
     * and excluded_paths still applies.
     *
     * @param  list<string>  $jsFiles
     * @return list<string>
     */
    private function frontendEntryFiles(array $jsFiles): array
    {
        $scanned = array_map(fn (string $file): string => realpath($file) ?: $file, $jsFiles);
        $files = [];

        foreach (['bootstrap.js', 'app.js'] as $name) {
            $path = $this->buildPath('resources', 'js', $name);
            if (is_file($path) && ! in_array(realpath($path) ?: $path, $scanned, true) && ! $this->isExcluded($path)) {
                $files[] = $path;
            }
        }

        return $files;
    }

    /**
     * Whether any scanned Blade or JavaScript file calls $.ajaxSetup() with a CSRF header.
     *
     * $.ajaxSetup() is page-global and usually sits in a layout or resources/js/bootstrap.js
     * rather than in the view that makes the call, so one such call credits every jQuery
     * $.ajax() request. It does not reach fetch().
     *
     * @param  list<string>  $files
     */
    private function ajaxSetupSendsCsrfHeader(array $files): bool
    {
        foreach ($files as $file) {
            $content = FileParser::readFile($file);
            if ($content === null || ! preg_match_all('/(?:\$|\bjQuery)\.ajaxSetup\s*\(/', $content, $matches, PREG_OFFSET_CAPTURE)) {
                continue;
            }

            $length = strlen($content);
            foreach ($matches[0] as [$call, $offset]) {
                // The call's own argument list, up to its closing parenthesis
                $start = $offset + strlen($call);
                $depth = 1;
                for ($i = $start; $i < $length && $depth > 0; $i++) {
                    if ($content[$i] === '(') {
                        $depth++;
                    } elseif ($content[$i] === ')') {
                        $depth--;
                    }
                }

                if (preg_match('/X-(?:CSRF|XSRF)-TOKEN/i', substr($content, $start, $i - $start)) === 1) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * The application's CSRF middleware subclass in app/Http/Middleware, or null when it has none.
     */
    private function csrfMiddlewareFile(): ?string
    {
        foreach (self::CSRF_MIDDLEWARE as $name) {
            $path = $this->buildPath('app', 'Http', 'Middleware', $name.'.php');

            if (file_exists($path)) {
                return $path;
            }
        }

        return null;
    }

    /**
     * Check the application's CSRF middleware subclass for overly broad exceptions.
     *
     * The $except property is read through the AST, so every entry counts however the array
     * is laid out across lines.
     *
     * @param  array<int, Issue>  &$issues
     */
    private function checkCsrfMiddlewareExceptions(array &$issues): void
    {
        $middlewarePath = $this->csrfMiddlewareFile();

        if ($middlewarePath === null) {
            return;
        }

        foreach ($this->parser->findNodes($this->parser->parseFile($middlewarePath), Stmt\Property::class) as $property) {
            if (! $property instanceof Stmt\Property) {
                continue;
            }

            foreach ($property->props as $item) {
                if ($item->name->toString() !== 'except' || ! $item->default instanceof Expr\Array_) {
                    continue;
                }

                $line = $item->getStartLine();
                $exceptions = [];

                foreach ($item->default->items as $entry) {
                    if ($entry instanceof ArrayItem && $entry->value instanceof String_) {
                        $exceptions[] = $entry->value->value;
                    }
                }

                $wildcards = array_values(array_filter($exceptions, fn (string $exception): bool => $this->excludesEveryRoute($exception)));

                if ($wildcards !== []) {
                    $issues[] = $this->createIssueWithSnippet(
                        message: 'All routes excluded from CSRF protection with wildcard',
                        filePath: $middlewarePath,
                        lineNumber: $line,
                        severity: Severity::Critical,
                        recommendation: 'Remove wildcard CSRF exceptions and specify exact routes that need exclusion',
                        metadata: [
                            'exception' => $wildcards[0],
                            'file' => basename($middlewarePath),
                            'line' => $line,
                        ]
                    );
                }

                foreach (array_unique(array_diff($exceptions, $wildcards)) as $exception) {
                    if (str_contains($exception, '*') && $this->isBroadCsrfException($exception)) {
                        $issues[] = $this->createIssueWithSnippet(
                            message: sprintf('Broad CSRF exception pattern: %s', $exception),
                            filePath: $middlewarePath,
                            lineNumber: $line,
                            severity: Severity::High,
                            recommendation: 'Use more specific route patterns for CSRF exceptions (e.g., "service/webhooks/*" instead of "webhooks/*")',
                            metadata: [
                                'exception' => $exception,
                                'file' => basename($middlewarePath),
                                'line' => $line,
                            ]
                        );
                    }
                }
            }
        }
    }

    /**
     * Determine if a CSRF exception pattern excludes every route.
     *
     * The middleware trims slashes from a pattern other than '/' and matches it with Str::is()
     * against both the path and the full URL, turning each '*' into '.*'. Every full URL holds
     * '://', so a pattern made only of '*' and '/' with at least one '*' and at most two slashes
     * matches every request, the root URL included; a third slash spares at least the root.
     */
    private function excludesEveryRoute(string $exception): bool
    {
        $pattern = $exception === '/' ? $exception : trim($exception, '/');

        return str_contains($pattern, '*')
            && trim($pattern, '*/') === ''
            && substr_count($pattern, '/') <= 2;
    }

    /**
     * Determine if a CSRF exception pattern is overly broad.
     *
     * Patterns are considered broad if they:
     * - Have only one path segment before wildcard (e.g., 'admin/*', 'webhook/*')
     * - Exception: 'api/*' patterns are allowed as APIs typically use token auth
     *
     * Patterns are considered specific if they:
     * - Have 2+ path segments (e.g., 'service/webhooks/*', '/clock/switch/*')
     * - Are for known webhook/integration services (e.g., 'stripe/*', 'mailgun/*')
     */
    private function isBroadCsrfException(string $exception): bool
    {
        // Allow API routes - they typically use token authentication
        if (str_starts_with(trim($exception, '/'), 'api/')) {
            return false;
        }

        // Allow known webhook/integration services (single segment is OK for these)
        $allowedServices = [
            'stripe', 'mailgun', 'mailslurp', 'twilio', 'slack',
            'github', 'gitlab', 'bitbucket', 'webhooks',
            'paddle', 'paypal', 'braintree', 'plaid',
        ];

        $cleanException = trim($exception, '/');
        foreach ($allowedServices as $service) {
            if (str_starts_with($cleanException, $service.'/')) {
                return false;
            }
        }

        // Count path segments (excluding wildcard)
        $pathWithoutWildcard = str_replace('*', '', $exception);
        $segments = array_filter(explode('/', $pathWithoutWildcard), fn ($seg) => $seg !== '');

        // If 2+ segments before wildcard, it's specific enough (e.g., '/clock/switch/*')
        if (count($segments) >= 2) {
            return false;
        }

        // Single segment patterns are broad (e.g., 'admin/*', 'dashboard/*')
        return true;
    }

    /**
     * Check if CSRF middleware is registered in Kernel.php. The Kernel is read through the AST,
     * and the file text is searched for a CSRF class name only when that reading is inconclusive.
     *
     * @param  array<int, Issue>  &$issues
     */
    private function checkCsrfMiddlewareRegistration(array &$issues): void
    {
        $kernelFile = $this->buildPath('app', 'Http', 'Kernel.php');

        if (! file_exists($kernelFile)) {
            // Check bootstrap/app.php for Laravel 11+
            $bootstrapApp = $this->buildPath('bootstrap', 'app.php');
            if (file_exists($bootstrapApp)) {
                $this->checkBootstrapApp($bootstrapApp, $issues);
            }

            return;
        }

        $content = FileParser::readFile($kernelFile);
        if ($content === null) {
            return;
        }

        // Only a comment that is itself a middleware entry counts, not prose that names the class
        $commentedEntry = '/^\s*\/\/\s*[\'"]?\\\\?(?:\w+\\\\)*('.implode('|', self::CSRF_MIDDLEWARE).')(?:::class|[\'"])/';
        $commentedOut = [];

        $runsCsrf = $this->kernelRunsCsrfOnWebRoutes($kernelFile);

        // A commented-out entry is a leftover, not a gap, while an active entry runs CSRF on web routes
        $lines = $runsCsrf === true ? [] : FileParser::getLines($kernelFile);

        foreach ($lines as $lineNumber => $line) {
            if (! is_string($line) || preg_match($commentedEntry, $line, $matches) !== 1) {
                continue;
            }

            $middlewareName = $matches[1];

            $commentedOut[] = $this->createIssueWithSnippet(
                message: sprintf('%s middleware is commented out', $middlewareName),
                filePath: $kernelFile,
                lineNumber: $lineNumber + 1,
                severity: Severity::Critical,
                recommendation: sprintf('Uncomment the %s middleware to enable CSRF protection', $middlewareName),
                metadata: [
                    'file' => 'Kernel.php',
                    'middleware' => $middlewareName,
                    'status' => 'commented',
                    'line' => $lineNumber + 1,
                ]
            );
        }

        // A Kernel that cannot be read conclusively counts as registering CSRF if its code names it
        $registered = $runsCsrf ?? ($this->csrfMiddlewareIn(FileParser::stripAllComments($content)) !== null || $this->kernelNamesCsrfSubclass($kernelFile));

        // A commented-out entry is the more specific finding for a Kernel that registers none
        if ($commentedOut === [] && ! $registered) {
            $issues[] = $this->createIssueWithSnippet(
                message: 'CSRF middleware is not registered in HTTP Kernel',
                filePath: $kernelFile,
                lineNumber: null,
                severity: Severity::Critical,
                recommendation: 'Register the CSRF validation middleware in the web middleware group in app/Http/Kernel.php to protect all web routes.',
                metadata: [
                    'file' => 'Kernel.php',
                    'middleware' => 'CSRF',
                    'status' => 'missing',
                ]
            );
        }

        array_push($issues, ...$commentedOut);
    }

    /**
     * Whether the Kernel's code names, as a string or X::class, an application class whose parents
     * read from app/ reach the framework's CSRF middleware under any name (see csrfChain()), so
     * that an inconclusive Kernel credits such a class, such as an alias target, as it credits a
     * CSRF name in its text.
     */
    private function kernelNamesCsrfSubclass(string $kernelFile): bool
    {
        foreach ($this->parser->findNodes($this->resolveNamesForMatching($this->parser->parseFile($kernelFile)), Expr::class) as $expr) {
            $name = $expr instanceof Expr ? $this->middlewareName($expr) : null;

            if ($name !== null && $this->csrfChain(explode(':', $name, 2)[0]) === 'framework') {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether the Kernel's global $middleware or its web group runs CSRF middleware on an active
     * entry, following a web group entry that names an alias or another group as Laravel does.
     * $middlewarePriority only orders middleware, so it never counts.
     *
     * Null when the property defaults cannot settle it: the file has no single Kernel class, a
     * list on that path cannot be read, a parent, trait or method may change the middleware, or
     * an alias or another group may run CSRF on whichever routes apply it.
     *
     * Also models what the route checks match exclusions against, when the same reading settles
     * it and bootstrap/app.php does not replace the Kernel (see bootstrapConfiguresApplication()):
     * $globalCsrf when the global $middleware runs CSRF, and otherwise the web group's CSRF
     * middleware in $webGroupCsrf (see kernelWebGroupCsrf()).
     */
    private function kernelRunsCsrfOnWebRoutes(string $kernelFile): ?bool
    {
        $ast = $this->resolveNamesForMatching($this->parser->parseFile($kernelFile));

        // Only the Kernel class counts, not an anonymous or helper class elsewhere in the file
        $kernels = array_values(array_filter(
            $this->parser->findNodes($ast, Stmt\Class_::class),
            fn (Node $class): bool => $class instanceof Stmt\Class_ && $class->name?->toString() === 'Kernel',
        ));

        $class = $kernels[0] ?? null;
        if (count($kernels) !== 1 || ! $class instanceof Stmt\Class_) {
            return null;
        }

        // An undeclared property keeps its parent's value: empty in Laravel's Kernel, unknown in a custom base
        $parent = $class->extends?->getAttribute('resolvedName') ?? $class->extends;
        $isCustomParent = $parent instanceof Name && $parent->toString() !== 'Illuminate\\Foundation\\Http\\Kernel';
        $inherited = $isCustomParent ? null : new Expr\Array_;

        $defaults = [];
        foreach ($class->getProperties() as $property) {
            foreach ($property->props as $prop) {
                $defaults[$prop->name->toString()] = $prop->default ?? new Expr\Array_;
            }
        }

        [$groups, $groupsComplete] = $this->keyedEntries($defaults['middlewareGroups'] ?? $inherited);
        [$aliases, $aliasesComplete] = $this->keyedEntries($defaults['middlewareAliases'] ?? $inherited);
        [$routeMiddleware, $routeMiddlewareComplete] = $this->keyedEntries($defaults['routeMiddleware'] ?? $inherited);

        // Laravel 10 registers both alias properties, $middlewareAliases winning a shared key
        $aliases = array_map($this->middlewareList(...), array_merge($routeMiddleware, $aliases));
        $groups = array_map($this->middlewareList(...), $groups);
        $complete = $groupsComplete && $aliasesComplete && $routeMiddlewareComplete;

        $global = $defaults['middleware'] ?? $inherited;
        $globalEntries = $global !== null ? $this->middlewareListEntries($this->middlewareList($global), [], [], true) : null;
        $globalRuns = $globalEntries !== null ? $this->kernelEntriesRunCsrf($globalEntries) : null;

        $webEntries = array_key_exists('web', $groups) || $groupsComplete
            ? $this->middlewareListEntries(array_key_exists('web', $groups) ? $groups['web'] : [], $groups, $aliases, $complete, ['web' => true])
            : null;
        $webRuns = $webEntries !== null ? $this->kernelEntriesRunCsrf($webEntries) : null;

        // A custom parent or a method may change the middleware, and Application::configure() binds the framework's Kernel
        $mayChange = $this->kernelMayChangeMiddleware($class);
        if (! $isCustomParent && ! $mayChange && ! $this->bootstrapConfiguresApplication()) {
            $globalRunsCsrf = $this->kernelGlobalRunsCsrf($globalEntries);
            $this->globalCsrf = $globalRunsCsrf === true;
            // A literal 'web' key in a map that may hold more keys may be overridden by one of them
            $this->webGroupMayHold = $this->webGroupCsrf = $globalRunsCsrf === false && $groupsComplete ? $this->kernelWebGroupCsrf($webEntries) : null;
        }

        if ($globalRuns === true || $webRuns === true) {
            return true;
        }

        if ($globalRuns === null || $webRuns === null || $mayChange) {
            return null;
        }

        // Routes, providers and controllers may apply such an alias or group, which the Kernel does not show
        return $this->kernelDefinesCsrfOutsideWebGroup($groups, $aliases, $complete) ? null : false;
    }

    /**
     * The string-keyed entries of an array property's default value, and whether they are all of
     * them. Anything other than a literal array, or an entry without a string key, may hold any
     * key, so a key the entries lack is then unknown rather than absent.
     *
     * @return array{array<string, Expr>, bool}
     */
    private function keyedEntries(?Expr $default): array
    {
        if (! $default instanceof Expr\Array_) {
            return [[], false];
        }

        $entries = [];
        $complete = true;

        foreach ($default->items as $item) {
            if ($item instanceof ArrayItem && $item->key instanceof String_) {
                $entries[$item->key->value] = $item->value;
            } else {
                $complete = false;
            }
        }

        return [$entries, $complete];
    }

    /**
     * Whether a Kernel middleware list runs CSRF middleware (see middlewareListEntries()). Null
     * when none does but an entry, or the list itself, cannot be settled.
     *
     * @param  list<string|null>|null  $list
     * @param  array<string, list<string|null>|null>  $groups
     * @param  array<string, list<string|null>|null>  $aliases
     * @param  bool  $complete  Whether $groups and $aliases hold every key the Kernel registers
     * @param  array<string, true>  $seen
     */
    private function kernelListRunsCsrf(?array $list, array $groups, array $aliases, bool $complete, array $seen = []): ?bool
    {
        $entries = $this->middlewareListEntries($list, $groups, $aliases, $complete, $seen);

        return $entries !== null ? $this->kernelEntriesRunCsrf($entries) : null;
    }

    /**
     * The middleware a group's list, as middlewareList() reads it from a Kernel or
     * bootstrap/app.php, finally holds, resolved as Laravel resolves an entry: a group name
     * comes first, then an alias, and only then a class name; a group is never followed back
     * into itself. Each entry is the class name with any :parameters, as an alias passes them on
     * to its target, except empty or '0' ones (see groupEntry()), or null when it cannot be
     * read, with whether the maps it was resolved against are complete, so that a name they lack
     * is a class rather than possibly a group or alias they do not show. An alias names a class,
     * so its target is read without the groups and aliases. Null when the list itself cannot be
     * read.
     *
     * @param  list<string|null>|null  $names
     * @param  array<string, list<string|null>|null>  $groups
     * @param  array<string, list<string|null>|null>  $aliases
     * @param  bool  $complete  Whether $groups and $aliases hold every key the application registers
     * @param  array<string, true>  $seen
     * @return ($names is null ? null : list<array{string|null, bool}>)
     */
    private function middlewareListEntries(?array $names, array $groups, array $aliases, bool $complete, array $seen = []): ?array
    {
        if ($names === null) {
            return null;
        }

        $entries = [];

        while ($names !== []) {
            $name = array_shift($names);
            if ($name === null) {
                $entries[] = [null, $complete];

                continue;
            }

            $parts = explode(':', $name, 2);
            $alias = $parts[0];
            $parameters = in_array($parts[1] ?? null, [null, '', '0'], true) ? null : $parts[1];

            if (array_key_exists($name, $groups)) {
                // A group read once adds nothing when it is listed again
                $names = isset($seen[$name]) ? $names : [...($groups[$name] ?? [null]), ...$names];
                $seen[$name] = true;
            } elseif (array_key_exists($alias, $aliases)) {
                foreach ($this->middlewareListEntries($aliases[$alias], [], [], true) ?? [[null, true]] as [$target]) {
                    $entries[] = [$target !== null && $parameters !== null ? "{$target}:{$parameters}" : $target, true];
                }
            } else {
                $entries[] = [$this->groupEntry($name), $complete];
            }
        }

        return $entries;
    }

    /**
     * A middleware group entry as Laravel resolves it:
     * MiddlewareNameResolver::parseMiddlewareGroup() drops empty or '0' parameters, so 'Class:'
     * and 'Class:0' run as the class itself.
     */
    private function groupEntry(string $name): string
    {
        $parts = explode(':', $name, 2);

        return in_array($parts[1] ?? null, [null, '', '0'], true) ? $parts[0] : $name;
    }

    /**
     * Whether resolved Kernel entries run CSRF middleware: true when one does, null when none
     * does but one cannot be settled.
     *
     * @param  list<array{string|null, bool}>  $entries
     */
    private function kernelEntriesRunCsrf(array $entries): ?bool
    {
        $runsCsrf = false;

        foreach ($entries as [$name, $complete]) {
            $entryRunsCsrf = $name !== null ? $this->kernelClassRunsCsrf(explode(':', $name, 2)[0], $complete) : null;

            if ($entryRunsCsrf === true) {
                return true;
            }

            if ($entryRunsCsrf === null) {
                $runsCsrf = null;
            }
        }

        return $runsCsrf;
    }

    /**
     * The CSRF middleware the Kernel's web group holds, from its resolved entries, or null when
     * the group cannot be settled: the list or an entry cannot be read, an entry other than a
     * CSRF class may be a group or alias the incomplete maps do not show, an application class
     * may be CSRF middleware (see kernelEntryIsCsrf()), or the group holds none, which leaves
     * the version fallback to judge an exclusion as before. An entry with :parameters is kept
     * with them, as only an exclusion of the same string removes it (see csrfAncestors()).
     *
     * @param  list<array{string|null, bool}>|null  $entries
     * @return list<string>|null
     */
    private function kernelWebGroupCsrf(?array $entries): ?array
    {
        if ($entries === null) {
            return null;
        }

        $csrf = [];

        foreach ($entries as [$name, $complete]) {
            if ($name === null) {
                return null;
            }

            $class = explode(':', $name, 2)[0];
            if (! $complete && $this->kernelClassRunsCsrf($class, false) !== true) {
                return null;
            }

            $isCsrf = $this->kernelEntryIsCsrf($class);
            if ($isCsrf === null) {
                return null;
            }

            if ($isCsrf) {
                $csrf[] = $name;
            }
        }

        return $csrf !== [] ? $csrf : null;
    }

    /**
     * Whether the Kernel's global $middleware runs CSRF middleware: true when an entry is the
     * framework's CSRF middleware or its parents read from app/ reach it, null when none is but
     * the list or an entry is unknown. Unlike a web group entry (see kernelEntryIsCsrf()), a
     * CSRF name alone proves nothing here, as $globalCsrf credits every route with the check,
     * so an entry counted only by its name, such as a vendor SkipVerifyCsrfToken helper, is
     * unknown.
     *
     * @param  list<array{string|null, bool}>|null  $entries
     */
    private function kernelGlobalRunsCsrf(?array $entries): ?bool
    {
        $runsCsrf = $entries === null ? null : false;

        foreach ($entries ?? [] as [$name]) {
            $class = $name !== null ? explode(':', $name, 2)[0] : null;
            $entryRunsCsrf = match ($class !== null ? $this->csrfChain($class) : 'unknown') {
                'framework' => true,
                'other' => false,
                'ends' => $class !== null && $this->csrfMiddlewareIn($class) !== null ? null : false,
                'unknown', 'deep' => null,
            };

            if ($entryRunsCsrf === true) {
                return true;
            }

            if ($entryRunsCsrf === null) {
                $runsCsrf = null;
            }
        }

        return $runsCsrf;
    }

    /**
     * Whether a Kernel web group entry's class is CSRF middleware (see csrfChain()): it is when
     * it reaches the framework's CSRF middleware, and is not when it reaches another Illuminate
     * class. A chain that ends elsewhere counts it by its name, as in bootstrap/app.php, such as
     * a CustomVerifyCsrfToken that checks the token itself; so does one that cannot be followed
     * when the name holds a CSRF name, which csrfAncestors() assumes extends VerifyCsrfToken,
     * and otherwise it is unknown (null). A chain deeper than the parents followed is unknown
     * too, as csrfAncestors() stops at the same depth.
     */
    private function kernelEntryIsCsrf(string $class): ?bool
    {
        $named = $this->csrfMiddlewareIn($class) !== null;

        return match ($this->csrfChain($class)) {
            'framework' => true,
            'other' => false,
            'ends' => $named,
            'unknown' => $named ? true : null,
            'deep' => null,
        };
    }

    /**
     * Where a middleware class's parents lead, following an application class through the files
     * under app/ for a few levels: 'framework' at the framework's CSRF middleware, 'other' at
     * another Illuminate class, 'ends' at an application class read without a parent or a
     * vendor class whose name holds no CSRF name, 'unknown' at an application class whose file
     * cannot be read or a vendor class whose name holds a CSRF name, which may extend it, and
     * 'deep' when the levels run out still under App.
     *
     * @return 'framework'|'other'|'ends'|'unknown'|'deep'
     */
    private function csrfChain(string $class): string
    {
        $class = ltrim($class, '\\');

        for ($depth = 0; str_starts_with($class, 'App\\'); $depth++) {
            if ($depth === 5) {
                return 'deep';
            }

            $parent = $this->applicationParent($class);
            if ($parent === null) {
                return 'unknown';
            }
            if ($parent === false) {
                return 'ends';
            }
            $class = ltrim($parent, '\\');
        }

        // PHP class names are case-insensitive, so a lowercase \illuminate\...\verifycsrftoken names the same class
        $framework = 'illuminate\\foundation\\http\\middleware\\';
        $lower = strtolower($class);
        if (str_starts_with($lower, $framework)
            && in_array(substr($lower, strlen($framework)), array_map(strtolower(...), self::CSRF_MIDDLEWARE), true)) {
            return 'framework';
        }

        if (str_starts_with($lower, 'illuminate\\')) {
            return 'other';
        }

        return $this->csrfMiddlewareIn($class) !== null ? 'unknown' : 'ends';
    }

    /**
     * Whether bootstrap/app.php starts the application with Application::configure(), whose
     * builder binds the framework's HTTP Kernel, so that app/Http/Kernel.php is a leftover the
     * application does not use. A Laravel 10 bootstrap/app.php binds the application's Kernel
     * itself and has no such call. The class is matched by its last segment, as
     * BootstrapRouteParser matches the builder.
     */
    private function bootstrapConfiguresApplication(): bool
    {
        $file = $this->buildPath('bootstrap', 'app.php');
        if (! file_exists($file)) {
            return false;
        }

        foreach ($this->parser->findNodes($this->resolveNamesForMatching($this->parser->parseFile($file)), Expr\StaticCall::class) as $call) {
            if ($call instanceof Expr\StaticCall
                && $call->class instanceof Name
                && $call->name instanceof Identifier
                && $call->name->toLowerString() === 'configure') {
                $resolved = $call->class->getAttribute('resolvedName');
                $name = ($resolved instanceof Name ? $resolved : $call->class)->getLast();

                if (strcasecmp($name, 'Application') === 0) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Whether a Kernel entry that is not a known group or alias names a CSRF middleware class,
     * matched case-sensitively by its exact basename, as the registration check's text match is,
     * or an application class whose parents read from app/ reach the framework's CSRF middleware
     * under any name (see csrfChain()). Null when it may be a group or alias the maps do not
     * show, or a class whose name only contains a CSRF middleware name, such as
     * CustomVerifyCsrfToken, which may extend it.
     */
    private function kernelClassRunsCsrf(string $name, bool $complete): ?bool
    {
        $basename = substr((string) strrchr('\\'.$name, '\\'), 1);

        if (in_array($basename, self::CSRF_MIDDLEWARE, true) || $this->csrfChain($name) === 'framework') {
            return true;
        }

        if (! $complete || $this->csrfMiddlewareIn($basename) !== null) {
            return null;
        }

        return false;
    }

    /**
     * Whether the Kernel may change its middleware beyond the property defaults: it uses a trait,
     * a method touches a middleware property at all, since a reference or a by-reference argument
     * can write it, or a method calls, on any receiver, a Kernel or router method that sets or
     * adds middleware.
     */
    private function kernelMayChangeMiddleware(Stmt\Class_ $class): bool
    {
        $mutators = [
            'appendmiddlewaretogroup', 'prependmiddlewaretogroup', 'pushmiddleware', 'prependmiddleware',
            'pushmiddlewaretogroup', 'middlewaregroup', 'aliasmiddleware',
            'setmiddlewaregroups', 'setglobalmiddleware', 'setmiddlewarealiases',
        ];
        $properties = ['middleware', 'middlewareGroups', 'middlewareAliases', 'routeMiddleware'];

        foreach ($class->stmts as $stmt) {
            if ($stmt instanceof Stmt\TraitUse) {
                return true;
            }
        }

        foreach ($this->parser->findNodes($class->getMethods(), Expr::class) as $expr) {
            if (($expr instanceof Expr\PropertyFetch || $expr instanceof Expr\NullsafePropertyFetch)
                && $expr->var instanceof Expr\Variable
                && $expr->var->name === 'this'
                && $expr->name instanceof Identifier
                && in_array($expr->name->toString(), $properties, true)) {
                return true;
            }

            // The router may be reached as $this->router, $this->app['router'] or a local variable
            if (($expr instanceof Expr\MethodCall || $expr instanceof Expr\NullsafeMethodCall || $expr instanceof Expr\StaticCall)
                && $expr->name instanceof Identifier
                && in_array($expr->name->toLowerString(), $mutators, true)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether an alias, or a group other than web, runs or may run CSRF middleware.
     *
     * @param  array<string, list<string|null>|null>  $groups
     * @param  array<string, list<string|null>|null>  $aliases
     */
    private function kernelDefinesCsrfOutsideWebGroup(array $groups, array $aliases, bool $complete): bool
    {
        foreach ($groups as $name => $list) {
            if ($name !== 'web' && $this->kernelListRunsCsrf($list, $groups, $aliases, $complete, [$name => true]) !== false) {
                return true;
            }
        }

        foreach ($aliases as $target) {
            if ($this->kernelListRunsCsrf($target, [], [], true) !== false) {
                return true;
            }
        }

        return false;
    }

    /**
     * Return the CSRF middleware name the text mentions, or null when it mentions none.
     */
    private function csrfMiddlewareIn(string $text): ?string
    {
        foreach (self::CSRF_MIDDLEWARE as $name) {
            if (str_contains($text, $name)) {
                return $name;
            }
        }

        return null;
    }

    /**
     * Check bootstrap/app.php for Laravel 11+ applications.
     *
     * Laravel 11+ includes CSRF middleware in the web group by default. The withMiddleware()
     * configurator can take it out of the group or exclude URIs from it, and each call is read
     * through the AST, so an argument's position, order or line break does not matter.
     *
     * @param  array<int, Issue>  &$issues
     */
    private function checkBootstrapApp(string $file, array &$issues): void
    {
        $ast = $this->resolveNamesForMatching($this->parser->parseFile($file));
        $calls = $this->configuratorCalls($this->parser, $ast);

        // withMiddleware() given anything but a closure configures the group out of sight
        $opaque = false;
        foreach ($this->parser->findNodes($ast, Expr\MethodCall::class) as $call) {
            if ($call instanceof Expr\MethodCall && $call->name instanceof Identifier
                && $call->name->toLowerString() === 'withmiddleware'
                && ($argument = $this->callArgument($call, 0, 'callback')) !== null
                && ! $argument instanceof Expr\Closure && ! $argument instanceof Expr\ArrowFunction) {
                $opaque = true;
            }
        }

        $this->readMiddlewareMaps($ast, $opaque);
        $this->checkBootstrapCsrfExceptions($calls, $file, $issues);
        // Each withMiddleware() call sets the web group anew, so the last one decides it
        $configuring = $this->callsTo(['withmiddleware'], $ast);
        $last = end($configuring);
        $callback = $last !== false ? $this->callArgument($last, 0, 'callback') : null;
        $sure = $callback instanceof Expr\Closure || $callback instanceof Expr\ArrowFunction ? $this->sureCalls($callback->getStmts()) : [];
        $this->checkWebGroupInBootstrap($last !== false && count($configuring) > 1 ? $this->configuratorCalls($this->parser, $last->args) : $calls, $sure, $file, $issues, $opaque);
    }

    /**
     * Read the middleware aliases and the groups other than web that bootstrap/app.php and the
     * providers register into $bootstrapMaps: what is surely registered, and all that may be. A
     * call that surely runs (see sureCalls()) sets what it names, and any other only adds to
     * what the name may be. Laravel keeps the aliases of the last alias() call alone, so a name
     * a later call lacks is no alias, which counts as the name itself. Of several
     * withMiddleware() calls the last to register a name wins. What is registered under a name
     * that cannot be read may change any name, so it leaves what it may change unsure, but it is
     * never among what a name may be. A group comes before an alias, so no alias is sure beside
     * a group whose name cannot be read.
     *
     * @param  array<Node>  $ast
     * @param  bool  $opaque  Whether withMiddleware() is given something other than a closure
     */
    private function readMiddlewareMaps(array $ast, bool $opaque): void
    {
        $aliases = [];
        $sureGroups = $possibleGroups = self::NO_MAPS['groups'];
        // UNNAMED when a group whose name cannot be read is given anything
        $anyGroup = [];
        $uncertain = [];
        foreach ($this->callsTo(['withmiddleware'], $ast) as $configuring) {
            $callback = $this->callArgument($configuring, 0, 'callback');
            if (! $callback instanceof Expr\Closure && ! $callback instanceof Expr\ArrowFunction) {
                continue;
            }

            $body = $callback->getStmts();
            $configurator = ($callback->params[0] ?? null)?->var;
            // Anything but a named call on the configurator may hand it to code that registers, replaces or empties any name
            $named = [];
            foreach ($this->parser->findNodes($body, Node::class) as $node) {
                $read = match (true) {
                    $node instanceof Expr\MethodCall && $node->name instanceof Identifier, $node instanceof Node\ClosureUse => $node->var,
                    $node instanceof Stmt\Return_ => $node->expr,
                    default => null,
                };
                $named += $read !== null ? [spl_object_id($read) => true] : [];
                $opaque = $opaque || ($node instanceof Expr\Variable && $configurator instanceof Expr\Variable
                    && $node->name === $configurator->name && ! isset($named[spl_object_id($node)]));
            }

            $sure = $this->sureCalls($body);
            $registered = [];
            $replaced = [];
            $renamed = false;
            $calls = [];
            $created = ['api' => true];
            $given = false;
            foreach ($this->callsTo(['alias', 'api', ...self::GROUP_METHODS], $body) as $call) {
                if (! $call instanceof Expr\MethodCall || ! $this->chainStartsAtVariable($call)) {
                    continue;
                }
                $surely = isset($sure[spl_object_id($call)]);
                $method = $call->name instanceof Identifier ? $call->name->toLowerString() : '';

                if ($method !== 'alias') {
                    $name = $method === 'api' ? 'api' : $this->middlewareName($this->callArgument($call, 0, 'group'));
                    if ($method === 'group' && $this->isRenumbered($name)) {
                        continue;
                    }
                    // A call on a group whose name cannot be read may be on any group
                    $calls[] = [$call, $surely && $name !== null, $name];
                    // A replacement or insert in a group nothing defines does not create it
                    if (in_array($method, ['replaceingroup', 'insertbeforeingroup', 'insertafteringroup'], true)) {
                        continue;
                    }
                    if ($name !== null) {
                        $created[$name] = $surely || ($created[$name] ?? false);
                    } else {
                        $given = true;
                    }

                    continue;
                }

                [$entries, $wild] = $this->aliasEntries($this->assignedArray($this->callArgument($call, 0, 'aliases'), $body));
                $renamed = $wild || (! $surely && $renamed);
                // What an alias() call before it in its own chain registers never stays
                for ($inner = $call->var; $inner instanceof Expr\MethodCall; $inner = $inner->var) {
                    $registered = $replaced[spl_object_id($inner)] ?? $registered;
                }
                $replaced[spl_object_id($call)] = $registered;
                foreach ($surely ? [] : array_keys($registered + $entries) as $name) {
                    $entries[$name] = array_values(array_unique([...($registered[$name] ?? [(string) $name]), ...($entries[$name] ?? [(string) $name])]));
                }
                $registered = $entries;
            }
            foreach ($aliases as $name => $targets) {
                // An alias an earlier withMiddleware() registered stays where this one may not set it
                $registered[$name] = in_array((string) $name, $registered[$name] ?? [(string) $name], true)
                    ? [...($registered[$name] ?? []), ...$targets, ...($renamed ? [self::UNNAMED] : [])]
                    : $registered[$name];
            }
            $aliases = $registered;

            if ($given) {
                $sureGroups = array_map(fn (): array => [null], $sureGroups);
                $anyGroup = [self::UNNAMED];
            }
            foreach (array_diff_key($created, ['web' => true]) as $name => $surely) {
                $on = array_values(array_filter($calls, fn (array $call): bool => $call[2] === null || $call[2] === (string) $name));
                $sureGroups[$name] = $this->groupEntries((string) $name, $on, false);
                $possibleGroups[$name] = $this->groupEntries((string) $name, array_values(array_filter($on, fn (array $call): bool => $call[2] !== null)), true);
                $uncertain[$name] = ! $surely;
            }
        }

        [$aliases, $edits] = $this->withProviderAliases($aliases);
        $edits = $opaque ? [...$edits, [null, 'middlewaregroup', [null], false]] : $edits;
        foreach ($edits as [$name, $method]) {
            if ($name === null && $method !== 'removemiddlewarefromgroup' && $method !== 'flushmiddlewaregroups') {
                $anyGroup = [self::UNNAMED];
            }
        }

        $settled = [];
        foreach ($aliases as $name => $targets) {
            $targets = array_values(array_unique([...$targets, ...$anyGroup]));
            $csrf = array_values(array_filter($targets, fn (?string $target): bool => $target !== null && $this->namesCsrfMiddleware($target)));
            $settled[$name] = match (true) {
                // Any one of several CSRF classes, which excluding one of them may remove (see excludedBy())
                $csrf === $targets => [implode('|', $csrf)],
                $csrf === [] => $targets,
                default => [null],
            };
        }

        $flushed = in_array('flushmiddlewaregroups', array_column($edits, 1), true);
        foreach (array_keys($flushed ? $possibleGroups : array_filter($uncertain)) as $name) {
            // Where the group is not created, or dropped, the name is still that of an alias
            $possibleGroups[$name] = [...$possibleGroups[$name], ...($aliases[$name] ?? [])];
        }
        foreach ($edits as [$name, $method, $list, $surely]) {
            $defines = $method === 'middlewaregroup';
            $removes = $method === 'removemiddlewarefromgroup' || $method === 'flushmiddlewaregroups';
            if ($name === null) {
                $sureGroups = $defines || $removes ? array_map(fn (): array => [null], $sureGroups) : $sureGroups;

                continue;
            }
            // The order the providers run in is not known, so one edit of several is not sure to come last
            $surely = $surely && count(array_filter($edits, fn (array $edit): bool => $edit[0] === $name)) === 1;
            // Only a definition or a push creates a group, and web's own entries are not read here
            if ($name === 'web' ? ! $defines : ! isset($possibleGroups[$name]) && ! $defines && $method !== 'pushmiddlewaretogroup') {
                continue;
            }
            $entries = $possibleGroups[$name] ?? $aliases[$name] ?? [$name];
            $sureGroups[$name] = $defines || $removes ? [null] : $sureGroups[$name] ?? [null];
            $possibleGroups[$name] = $this->withCall($surely, true, $entries, match (true) {
                $defines => $list,
                $removes => array_values(array_diff($entries, $list)),
                default => [...$entries, ...$list],
            });
        }

        $this->bootstrapMaps = [
            ['aliases' => $settled, 'groups' => $sureGroups],
            ['aliases' => $aliases, 'groups' => $possibleGroups],
        ];
    }

    /**
     * What a name resolves to, given what it surely and what it possibly resolves to: the first
     * when it runs CSRF middleware, where 'web' counts as such, the second when it runs none,
     * and otherwise null, not settled.
     *
     * @param  list<string|null>  $sure
     * @param  list<string|null>  $possible
     * @return list<string|null>
     */
    private function settled(array $sure, array $possible): array
    {
        return match (true) {
            in_array('web', $sure, true) || $this->listHoldsCsrf($sure) => $sure,
            ! in_array(null, $possible, true) && ! in_array('web', $possible, true) && ! $this->listHoldsCsrf($possible) => $possible,
            default => [null],
        };
    }

    /**
     * The calls a function's body surely makes, by spl_object_id(): those of a chain that is a
     * top-level statement, also one assigned or returned, until a statement that may return. A
     * call nested anywhere else, such as in a branch, loop, try, callback or helper method, may
     * run or not.
     *
     * @param  array<Node>  $statements
     * @return array<int, true>
     */
    private function sureCalls(array $statements): array
    {
        $sure = [];
        foreach ($statements as $statement) {
            $chain = $statement instanceof Stmt\Expression || $statement instanceof Stmt\Return_ ? $statement->expr : null;
            $chain = $chain instanceof Expr\Assign ? $chain->expr : $chain;
            while ($chain instanceof Expr\MethodCall || $chain instanceof Expr\StaticCall) {
                $sure[spl_object_id($chain)] = true;
                $chain = $chain instanceof Expr\MethodCall ? $chain->var : null;
            }

            $inner = $this->parser->findNodes($this->parser->findNodes([$statement], Node\FunctionLike::class), Stmt\Return_::class);
            foreach ($this->parser->findNodes([$statement], Stmt\Return_::class) as $return) {
                if (! in_array($return, $inner, true)) {
                    return $sure;
                }
            }
        }

        return $sure;
    }

    /**
     * The calls to $methods, lowercased, in some nodes, in the order they run: a chain's calls
     * run as written, while the AST nests the last one outermost.
     *
     * @param  list<string>  $methods
     * @param  array<Node>  $nodes
     * @return list<MiddlewareCall>
     */
    private function callsTo(array $methods, array $nodes): array
    {
        $calls = [];
        foreach ($this->parser->findNodes($nodes, Expr\CallLike::class) as $call) {
            if (($call instanceof Expr\MethodCall || $call instanceof Expr\StaticCall)
                && $call->name instanceof Identifier && in_array($call->name->toLowerString(), $methods, true)) {
                $calls[spl_object_id($call)] = $call;
            }
        }
        usort($calls, fn (Expr\MethodCall|Expr\StaticCall $a, Expr\MethodCall|Expr\StaticCall $b): int => $a->name->getStartFilePos() <=> $b->name->getStartFilePos());

        return $calls;
    }

    /**
     * Add what the providers under app/Providers/, the route files and the rest of
     * bootstrap/app.php register on the router or the Kernel, which they do after the
     * configurator ran, to the classes each alias may name, among them UNNAMED for what
     * a name that cannot be read is given. Gives those and each change to a group: its
     * name, the method, lowercased, the entries it gives, and whether it surely runs. A call
     * that sets or drops every name at once counts as one that defines, or removes from, a
     * group of any name. Every register() runs before any boot(), in an order between providers
     * that is not known, and a callback or another method that may run (see sourceScopes()) may
     * run after both. As in externalLoads(), a provider is taken to be registered.
     *
     * @param  array<string, list<string|null>>  $aliases
     * @return array{array<string, list<string|null>>, list<array{string|null, string, list<string|null>, bool}>}
     */
    private function withProviderAliases(array $aliases): array
    {
        $methods = ['aliasmiddleware', 'middlewaregroup', 'removemiddlewarefromgroup', 'pushmiddlewaretogroup', 'prependmiddlewaretogroup', 'appendmiddlewaretogroup', ...self::NAME_SETTERS];
        $routeParser = new BootstrapRouteParser($this->getBasePath(), $this->parser);
        $phases = ['register' => [], 'boot' => [], 'later' => []];

        foreach ([...$routeParser->phpFilesUnder('app/Providers'), ...$routeParser->phpFilesUnder('routes'), $this->buildPath('bootstrap', 'app.php')] as $file) {
            $source = strtolower(FileParser::readFile($file) ?? '');
            if (array_filter($methods, fn (string $method): bool => str_contains($source, $method)) === []) {
                continue;
            }

            $ast = $this->resolveNamesForMatching($this->parser->parseFile($file));
            $scopes = $this->sourceScopes($file);
            $placed = [];
            foreach ($this->parser->findNodes($ast, Stmt\ClassMethod::class) as $method) {
                $phase = $method instanceof Stmt\ClassMethod ? $method->name->toLowerString() : '';
                if (! $method instanceof Stmt\ClassMethod || ! in_array($phase, ['register', 'boot'], true)) {
                    continue;
                }
                $body = $method->stmts ?? [];
                $sure = $this->sureCalls($body);
                $inCallbacks = $this->callsTo($methods, $this->parser->findNodes($body, Node\FunctionLike::class));
                foreach ($this->callsTo($methods, $body) as $call) {
                    if (! in_array($call, $inCallbacks, true)) {
                        $placed[spl_object_id($call)] = true;
                        $phases[$phase][$file][] = [$call, isset($sure[spl_object_id($call)])];
                    }
                }
            }
            foreach ($this->callsTo($methods, $ast) as $call) {
                if (! isset($placed[spl_object_id($call)]) && $this->scopeOf($call, $call, $scopes)[0]) {
                    $phases['later'][$file][] = [$call, false];
                }
            }
        }

        $edits = [];
        foreach ($phases as $files) {
            $outcomes = [];
            $wild = [];
            foreach ($files as $calls) {
                $registered = [];
                foreach ($calls as [$call, $surely]) {
                    $name = $this->middlewareName($this->callArgument($call, 0, 'name') ?? $this->callArgument($call, 0, 'group'));
                    $target = $this->aliasTarget($this->callArgument($call, 1, 'class'));
                    $method = $call->name instanceof Identifier ? $call->name->toLowerString() : '';

                    if (in_array($method, self::NAME_SETTERS, true)) {
                        // Dropping every group adds nothing to any
                        $edits[] = [null, $method === 'flushmiddlewaregroups' ? $method : 'middlewaregroup', [null], false];
                    } elseif ($method !== 'aliasmiddleware') {
                        $edits[] = [$name, $method, $this->middlewareList($this->callArgument($call, 1, 'middleware')) ?? [null], $surely];
                    } elseif ($name === null) {
                        $wild[] = self::UNNAMED;
                    } else {
                        $registered[$name] = $surely ? [$target] : [...($registered[$name] ?? $aliases[$name] ?? [$name]), $target];
                    }
                }
                foreach ($registered as $name => $targets) {
                    $outcomes[$name] = [...($outcomes[$name] ?? []), ...$targets];
                }
            }
            $aliases = array_map(fn (array $targets): array => [...$targets, ...$wild], $outcomes + $aliases);
        }

        return [$aliases, $edits];
    }

    /**
     * The literal array a variable holds when a function's body assigns it one and mentions it
     * nowhere else but where it is read, or the expression itself.
     *
     * @param  array<Node>  $body
     */
    private function assignedArray(?Expr $value, array $body): ?Expr
    {
        if (! $value instanceof Expr\Variable) {
            return $value;
        }

        $mentions = array_filter($this->parser->findNodes($body, Expr\Variable::class), fn (Node $node): bool => $node instanceof Expr\Variable && $node->name === $value->name);
        foreach ($this->parser->findNodes($body, Expr\Assign::class) as $assign) {
            if (count($mentions) === 2 && $assign instanceof Expr\Assign && in_array($assign->var, $mentions, true) && $assign->expr instanceof Expr\Array_) {
                return $assign->expr;
            }
        }

        return $value;
    }

    /**
     * The aliases an alias() argument registers, each with the classes it may name, and whether
     * it registers any under a name that cannot be read, as an unpacked item or an argument that
     * is not an array does. Such an item may override one before it, not one after it.
     *
     * @return array{array<string, list<string|null>>, bool}
     */
    private function aliasEntries(?Expr $argument): array
    {
        if (! $argument instanceof Expr\Array_) {
            return [[], true];
        }

        $aliases = [];
        $unnamed = false;

        foreach ($argument->items as $item) {
            if (! $item instanceof ArrayItem || ($item->key === null && ! $item->unpack)) {
                continue;
            }

            $name = $item->unpack ? null : $this->middlewareName($item->key);
            $target = $item->unpack ? null : $this->aliasTarget($item->value);

            if ($name !== null && ! $this->isRenumbered($name)) {
                $aliases[$name] = [$target];
            } elseif ($name === null) {
                $unnamed = true;
                $aliases = array_map(fn (array $targets): array => [...$targets, self::UNNAMED], $aliases);
            }
        }

        return [$aliases, $unnamed];
    }

    /**
     * Whether a name is a whole number, which Middleware::getMiddlewareAliases() and
     * getMiddlewareGroups() renumber as they merge what alias() and group() register, so nothing
     * is registered under it.
     */
    private function isRenumbered(?string $name): bool
    {
        return $name !== null && (string) (int) $name === $name;
    }

    /**
     * The class an alias names, or null when it cannot be read. Laravel follows an alias to a
     * class only, so one that names the web or api group names a class of that name.
     */
    private function aliasTarget(?Expr $value): ?string
    {
        $target = $this->middlewareName($value);

        return in_array($target, ['web', 'api'], true) ? '\\'.$target : $target;
    }

    /**
     * The entries a group other than web surely ends up with, as written, or all it may end up
     * with, from the calls that change it (see groupChanges()).
     *
     * @param  list<array{Expr\MethodCall, bool, string|null}>  $calls
     * @return list<string|null>
     */
    private function groupEntries(string $name, array $calls, bool $possible): array
    {
        $changes = $this->groupChanges($calls, $possible);
        $kept = array_diff($this->replacedEntries($changes['entries'] ?? self::NO_MAPS['groups'][$name] ?? [], $changes['replacements']), array_keys($changes['removals']));

        return [...($possible || ! ($changes['unreadable'] || $changes['removalsUnknown']) ? $kept : []), ...$changes['additions']];
    }

    /**
     * What the configurator calls on one group do to it, in the order they run. Mirrors the
     * Middleware class: the last group() list wins, each replacement of an entry replaces the
     * one before, and insertBeforeInGroup() and insertAfterInGroup() are a replacement of the
     * entry they name by itself, or by what already replaces it, and the inserted middleware. So
     * an insert beside an entry the group does not hold adds nothing. A call that may not run
     * leaves only what the group holds with and without it, or with $possible all of both.
     *
     * 'entries' and 'line' are those of the last group() call, null and 0 without one. A list
     * that cannot be read is one null entry. 'unreadable' tells whether a removal list, or the
     * entry a replacement names, cannot be read, and 'removalsUnknown' whether an
     * entry of a removal list cannot.
     *
     * @param  list<array{Expr\MethodCall, bool, string|null}>  $calls  Each with whether it surely runs
     * @return GroupChanges
     */
    private function groupChanges(array $calls, bool $possible = false): array
    {
        $changes = ['entries' => null, 'line' => 0, 'replacements' => [], 'replacementLines' => [], 'removals' => [], 'additions' => [], 'unreadable' => false, 'removalsUnknown' => false];

        foreach ($calls as [$call, $surely]) {
            $method = $call->name instanceof Identifier ? $call->name->toLowerString() : '';
            $line = $call->name->getStartLine();
            $modifies = $method === 'web' || $method === 'api';
            $list = fn (int $position, string $name): ?array => $this->middlewareList($this->callArgument($call, $position, $name));
            $removing = [];
            $adding = [];
            $replacing = [];

            if ($modifies) {
                $adding = [...($list(0, 'append') ?? [null]), ...($list(1, 'prepend') ?? [null])];
                $removing = $list(2, 'remove');

                $replace = $this->callArgument($call, 3, 'replace');
                $changes['unreadable'] = $changes['unreadable'] || ($replace !== null && ! $replace instanceof Expr\Array_);
                foreach ($replace instanceof Expr\Array_ ? $replace->items : [] as $item) {
                    $replacing[] = $item instanceof ArrayItem && ! $item->unpack
                        ? [$item->key !== null ? $this->middlewareName($item->key) : null, $this->middlewareList($item->value) ?? [null]]
                        : [null, [null]];
                }
            } elseif ($method === 'group') {
                $changes['entries'] = $this->withCall($surely, $possible, $changes['entries'] ?? [], $list(1, 'middleware') ?? [null]);
                $changes['line'] = $line;
            } elseif ($method === 'appendtogroup' || $method === 'prependtogroup') {
                $adding = $list(1, 'middleware') ?? [null];
            } elseif ($method === 'removefromgroup') {
                $removing = $list(1, 'middleware');
            } else {
                $search = $this->middlewareName($this->callArgument($call, 1, 'search'));
                $middleware = $list(2, $method === 'replaceingroup' ? 'replace' : 'middleware') ?? [null];
                $current = $search !== null ? $changes['replacements'][$search] ?? [$search] : [];
                $replacing[] = [$search, match ($method) {
                    'insertbeforeingroup' => [...$middleware, ...$current],
                    'insertafteringroup' => [...$current, ...$middleware],
                    default => $middleware,
                }];
            }

            foreach ($replacing as [$search, $middleware]) {
                if ($search !== null) {
                    $changes['replacements'][$search] = $this->withCall($surely, $possible, $changes['replacements'][$search] ?? [$search], $middleware);
                    $changes['replacementLines'][$search] = $line;
                } else {
                    // It may reach the group or not, so it only counts among what the group may hold
                    $changes['unreadable'] = $changes['unreadable'] || ! str_starts_with($method, 'insert');
                    $adding = [...$adding, ...($possible ? $middleware : [])];
                }
            }

            $changes['additions'] = $this->withCall($surely, $possible, $changes['additions'], [...$changes['additions'], ...$adding]);
            $changes['unreadable'] = $changes['unreadable'] || $removing === null;
            foreach ($surely || ! $possible ? $removing ?? [] : [] as $name) {
                if ($name === null) {
                    $changes['removalsUnknown'] = true;
                } else {
                    $changes['removals'][$name] ??= $line;
                }
            }
        }

        return $changes;
    }

    /**
     * What a list holds after a call that changes it (see groupChanges()).
     *
     * @param  list<string|null>  $before
     * @param  list<string|null>  $after
     * @return list<string|null>
     */
    private function withCall(bool $surely, bool $possible, array $before, array $after): array
    {
        return match (true) {
            $surely => $after,
            $possible => array_values(array_unique([...$before, ...$after])),
            default => array_values(array_intersect($before, $after)),
        };
    }

    /**
     * A group's entries with each replaced one swapped for its replacements, in one pass.
     *
     * @param  list<string|null>  $entries
     * @param  array<string, list<string|null>>  $replacements
     * @return list<string|null>
     */
    private function replacedEntries(array $entries, array $replacements): array
    {
        $replaced = [];
        foreach ($entries as $entry) {
            array_push($replaced, ...($entry !== null ? $replacements[$entry] ?? [$entry] : [null]));
        }

        return $replaced;
    }

    /**
     * The middleware entries of a bootstrap/app.php web group resolve to, through the groups and
     * aliases registered (see middlewareListEntries()): class names with any :parameters, or
     * null for one that is not settled, as some outcome may make it CSRF middleware and another
     * not (see settled()). The entries as written when a provider defines the web group itself.
     *
     * @param  list<string|null>  $names
     * @return list<string|null>
     */
    private function webGroupEntries(array $names): array
    {
        $resolved = [];
        foreach ($names as $name) {
            array_push($resolved, ...$this->settled(...$this->webGroupOutcomes([$name])));
        }

        return $resolved;
    }

    /**
     * What web group entries resolve to in each outcome of $bootstrapMaps.
     *
     * @param  list<string|null>  $names
     * @return array{list<string|null>, list<string|null>}
     */
    private function webGroupOutcomes(array $names): array
    {
        $outcome = fn (array $maps): array => isset($maps['groups']['web']) ? $names : $this->resolvedNames($names, ['aliases' => $maps['aliases'], 'groups' => $maps['groups'] + ['web' => []]]);

        return [$outcome($this->bootstrapMaps[0]), $outcome($this->bootstrapMaps[1])];
    }

    /**
     * What a group's entries resolve to in one outcome (see middlewareListEntries()), with null
     * for one that cannot be read. A name not registered in sight stands for itself.
     *
     * @param  list<string|null>  $names
     * @param  MiddlewareMaps  $maps
     * @return list<string|null>
     */
    private function resolvedNames(array $names, array $maps): array
    {
        return array_map(fn (array $entry): ?string => $entry[0], $this->middlewareListEntries($names, $maps['groups'], $maps['aliases'], true));
    }

    /**
     * The CSRF middleware name a web group entry is reported by: that of the first CSRF
     * middleware it resolves to (see webGroupEntries() and csrfMiddlewareNamed()), or null when
     * it resolves to none.
     */
    private function webGroupEntryCsrfName(string $entry): ?string
    {
        foreach ($this->webGroupEntries([$entry]) as $name) {
            $named = $name !== null ? $this->csrfMiddlewareNamed($name) : null;
            if ($named !== null) {
                return $named;
            }
        }

        return null;
    }

    /**
     * Check validateCsrfTokens() / preventRequestForgery() calls for wildcard and overly broad
     * exceptions.
     *
     * @param  list<Expr\MethodCall>  $calls
     * @param  array<int, Issue>  &$issues
     */
    private function checkBootstrapCsrfExceptions(array $calls, string $file, array &$issues): void
    {
        foreach ($calls as $call) {
            if (! $call->name instanceof Identifier
                || ! in_array($call->name->toLowerString(), self::CSRF_EXCEPT_METHODS, true)) {
                continue;
            }

            $except = $this->callArgument($call, 0, 'except');
            if (! $except instanceof Expr\Array_) {
                continue;
            }

            $method = $call->name->toString();
            $line = $call->name->getStartLine();
            $exceptions = [];

            foreach ($except->items as $item) {
                if ($item instanceof ArrayItem && $item->value instanceof String_) {
                    $exceptions[] = $item->value->value;
                }
            }

            $wildcards = array_values(array_filter($exceptions, fn (string $exception): bool => $this->excludesEveryRoute($exception)));

            if ($wildcards !== []) {
                $issues[] = $this->createIssueWithSnippet(
                    message: 'All routes excluded from CSRF protection in bootstrap/app.php',
                    filePath: $file,
                    lineNumber: $line,
                    severity: Severity::Critical,
                    recommendation: 'Remove wildcard CSRF exception. In Laravel 11+, CSRF protection is on for the web group by default - only exclude specific URIs that need it.',
                    metadata: [
                        'file' => 'bootstrap/app.php',
                        'laravel_version' => $this->bootstrapLaravelVersion($method),
                        'exception' => $wildcards[0],
                        'line' => $line,
                    ]
                );
            }

            foreach (array_unique(array_diff($exceptions, $wildcards)) as $exception) {
                if (str_contains($exception, '*') && $this->isBroadCsrfException($exception)) {
                    $issues[] = $this->createIssueWithSnippet(
                        message: sprintf('Broad CSRF exception pattern in bootstrap/app.php: %s', $exception),
                        filePath: $file,
                        lineNumber: $line,
                        severity: Severity::High,
                        recommendation: 'Use more specific route patterns for CSRF exceptions (e.g., "service/webhooks/*" instead of "webhooks/*")',
                        metadata: [
                            'exception' => $exception,
                            'file' => 'bootstrap/app.php',
                            'laravel_version' => $this->bootstrapLaravelVersion($method),
                            'risk_level' => 'high',
                            'line' => $line,
                        ]
                    );
                }
            }
        }
    }

    /**
     * Check bootstrap/app.php for a web group configured so it loses CSRF middleware.
     *
     * Mirrors Middleware::getMiddlewareGroups(): group('web', [...]) replaces the default group,
     * then replacements apply, then removals, then prepends and appends. Replacements and
     * removals match the exact class string in the group, so naming a class the group does not
     * hold, such as ValidateCsrfToken on Laravel 13 where the default group lists
     * PreventRequestForgery, changes nothing. An insert beside an entry is a replacement that
     * keeps it (see groupChanges()). CSRF middleware added back by a prepend or append
     * keeps the group protected. Aliases and nested groups resolve only when the finished group
     * runs, so an entry is matched as written and then judged by what it resolves to (see
     * webGroupEntries()): removing the class leaves an alias of it in place, and removing the
     * alias takes its check away.
     *
     * @param  list<Expr\MethodCall>  $calls
     * @param  array<int, true>  $sure  The calls that surely run (see sureCalls())
     * @param  array<int, Issue>  &$issues
     * @param  bool  $opaque  Whether withMiddleware() is given something other than a closure
     */
    private function checkWebGroupInBootstrap(array $calls, array $sure, string $file, array &$issues, bool $opaque): void
    {
        $webCalls = [];
        $mayCalls = [];
        foreach ($this->callsTo(['web', ...self::GROUP_METHODS], $calls) as $call) {
            $method = $call->name instanceof Identifier ? $call->name->toLowerString() : '';

            if ($call instanceof Expr\MethodCall && $this->chainStartsAtVariable($call) && ($method === 'web' || $this->isWebGroupName($this->callArgument($call, 0, 'group')))) {
                $webCalls[] = [$call, true, 'web'];
                $mayCalls[] = [$call, isset($sure[spl_object_id($call)]), 'web'];
            }
        }

        $changes = $this->groupChanges($webCalls);
        ['replacements' => $replacements, 'removals' => $removals, 'additions' => $additions, 'removalsUnknown' => $removalsUnknown] = $changes;
        // A removal or replacement that cannot be read leaves the group unknown, and so does a
        // withMiddleware() not given a closure, whose calls are not read at all; an append
        // or prepend that cannot be read only adds entries, so the ones the group keeps stay known
        $unreadable = $opaque || $changes['unreadable'];

        $found = [];
        $entries = $changes['entries'] ?? $this->defaultWebGroup();
        // An entry that cannot be read may be CSRF middleware, so a CSRF name may match it
        $unknown = in_array(null, $entries, true);
        // Replacements apply in one pass over the group, before removals, which take exact names
        $replaced = $this->replacedEntries($entries, $replacements);
        $kept = array_values(array_diff($replaced, array_keys($removals)));

        // An entry the group ends up with that is not settled, such as a possible alias, may be CSRF middleware too
        if ($changes['entries'] !== null && ! $unknown && ! in_array(null, $this->webGroupEntries($kept), true)
            && ! $this->listHoldsCsrf($this->webGroupEntries($entries))) {
            $found[] = $this->createIssueWithSnippet(
                message: 'web middleware group redefined without CSRF middleware',
                filePath: $file,
                lineNumber: $changes['line'],
                severity: Severity::High,
                recommendation: 'Include PreventRequestForgery (ValidateCsrfToken before Laravel 13) in the web group passed to group(). Without it, every web route accepts forged requests.',
                metadata: [
                    'file' => 'bootstrap/app.php',
                    'laravel_version' => '11+',
                    'status' => 'missing_from_web',
                    'line' => $changes['line'],
                    'severity_reason' => 'High rather than Critical because a CSRF subclass whose parents cannot be read, such as a vendor class, is not recognised',
                ]
            );
        }

        foreach ($replacements as $search => $replacement) {
            $search = (string) $search;
            $name = $this->webGroupEntryCsrfName($search);
            $resolved = $this->webGroupEntries($replacement);

            // Swapping in an application subclass such as App\Http\Middleware\VerifyCsrfToken keeps
            // protection, and so does a list that holds the class itself
            if ($name === null
                || (! in_array($search, $entries, true) && ! ($unknown && $this->namesCsrfMiddleware($search)))
                || $this->listHoldsCsrf($resolved)) {
                continue;
            }

            $found[] = $this->webGroupReplacementIssue($name, in_array(null, $resolved, true) ? null : implode(', ', $replacement), $file, $changes['replacementLines'][$search]);
        }

        // The group the routes run with: prepends and appends join after the removals
        $final = [...$kept, ...$additions];
        $resolved = $this->webGroupEntries($final);
        $csrfIn = fn (array $names): array => array_values(array_map($this->groupEntry(...), array_filter($names, fn (?string $name): bool => $name !== null && $this->namesCsrfMiddleware($name))));
        // What the group may hold when a call that may not run does not
        $may = $this->groupChanges($mayCalls, true);
        // Middleware put beside an entry that cannot be read may be in the group too
        $beside = $this->webGroupEntries(array_values(array_diff($may['additions'], $additions)));
        $this->webGroupCsrf = $unreadable || in_array(null, [...$final, ...$beside], true) || $this->listHoldsCsrf($beside)
            ? null
            : $this->modelledWebGroupCsrf($csrfIn, $final);
        // An entry that a replacement or removal takes out stays only where that call may not run
        $possible = $this->webGroupOutcomes([...array_diff($this->replacedEntries($may['entries'] ?? $entries, $may['replacements']), array_keys($may['removals'])), ...$final])[1];
        $this->webGroupMayHold = $this->webGroupCsrf === null || in_array(null, $possible, true) ? null : $csrfIn($possible);
        $this->webGroupCsrfKept = $this->webGroupCsrf === null && ! $unreadable && ! $removalsUnknown && ! $unknown ? $csrfIn($resolved) : null;

        foreach ($removals as $name => $line) {
            $name = (string) $name;
            $removed = $this->webGroupEntryCsrfName($name);

            if ($removed !== null && (in_array($name, $replaced, true) || (in_array(null, $replaced, true) && $this->namesCsrfMiddleware($name)))) {
                $found[] = $this->webGroupRemovalIssue($removed, $file, $line);
            }
        }

        // Prepends and appends run last, so CSRF middleware added there protects the group, and
        // so does an entry no removal or replacement takes out, when every one of them is read
        if ($this->listHoldsCsrf($this->webGroupEntries($additions))
            || (! $unreadable && ! $removalsUnknown && $this->listHoldsCsrf($resolved))) {
            return;
        }

        array_push($issues, ...$found);
    }

    /**
     * The CSRF middleware a readable web group holds, all of which an exclusion has to remove:
     * what it surely holds, or, when that is none, all it may hold, unless part of that cannot
     * be read, as removing what is known then proves nothing. Beside an entry that is not
     * settled, whose check may stay, only a class written in the group itself is surely held.
     *
     * @param  callable(list<string|null>): list<string>  $csrfIn
     * @param  list<string|null>  $final  The finished group as written
     * @return list<string>
     */
    private function modelledWebGroupCsrf(callable $csrfIn, array $final): array
    {
        [$sure, $possible] = $this->webGroupOutcomes($final);

        return $csrfIn(in_array(null, $sure, true) ? $final : $sure) ?: (in_array(null, $possible, true) ? [] : $csrfIn($possible));
    }

    /**
     * The entries of the default web group, as Middleware::getMiddlewareGroups() lists them, but
     * for the 'auth.session' authenticateSessions() adds.
     *
     * @return list<string>
     */
    private function defaultWebGroup(): array
    {
        return [
            'Illuminate\\Cookie\\Middleware\\EncryptCookies',
            'Illuminate\\Cookie\\Middleware\\AddQueuedCookiesToResponse',
            'Illuminate\\Session\\Middleware\\StartSession',
            'Illuminate\\View\\Middleware\\ShareErrorsFromSession',
            $this->defaultWebCsrfMiddleware(),
            'Illuminate\\Routing\\Middleware\\SubstituteBindings',
        ];
    }

    /**
     * The CSRF middleware the default web group holds: PreventRequestForgery from Laravel 13,
     * ValidateCsrfToken before it.
     */
    private function defaultWebCsrfMiddleware(): string
    {
        return $this->isLaravel13OrNewer()
            ? 'Illuminate\\Foundation\\Http\\Middleware\\PreventRequestForgery'
            : 'Illuminate\\Foundation\\Http\\Middleware\\ValidateCsrfToken';
    }

    /**
     * Whether a group argument names the web group.
     */
    private function isWebGroupName(?Expr $expr): bool
    {
        return $expr instanceof String_ && $expr->value === 'web';
    }

    /**
     * The middleware names an array|string argument lists, with null for an entry that cannot
     * be read. Empty when the argument is absent, and null when the list itself cannot be read.
     *
     * @return list<string|null>|null
     */
    private function middlewareList(?Expr $expr): ?array
    {
        if ($expr === null) {
            return [];
        }

        if (! $expr instanceof Expr\Array_) {
            $name = $this->middlewareName($expr);

            return $name !== null ? [$name] : null;
        }

        $names = [];
        foreach ($expr->items as $item) {
            $names[] = $item instanceof ArrayItem && ! $item->unpack ? $this->middlewareName($item->value) : null;
        }

        return $names;
    }

    /**
     * The string a middleware value puts in the group: a string as written, the fully qualified
     * name of X::class, or that name followed by the string of X::class.':params'. Null for
     * anything else.
     */
    private function middlewareName(?Expr $expr): ?string
    {
        if ($expr instanceof String_) {
            return $expr->value;
        }

        if ($expr instanceof Expr\BinaryOp\Concat && $expr->right instanceof String_ && $expr->left instanceof Expr\ClassConstFetch) {
            $class = $this->middlewareName($expr->left);

            return $class !== null ? $class.$expr->right->value : null;
        }

        if ($expr instanceof Expr\ClassConstFetch
            && $expr->class instanceof Name
            && $expr->name instanceof Identifier
            && $expr->name->toLowerString() === 'class') {
            $resolved = $expr->class->getAttribute('resolvedName');

            return ($resolved instanceof Name ? $resolved : $expr->class)->toString();
        }

        return null;
    }

    /**
     * Whether a middleware name, with any :parameters, is CSRF middleware: it mentions a CSRF
     * middleware name, or it is an application class whose parents read from app/ reach the
     * framework's CSRF middleware under any name (see csrfChain()).
     */
    private function namesCsrfMiddleware(string $name): bool
    {
        return $this->csrfNames[$name] ??= $this->csrfMiddlewareIn($name) !== null || $this->csrfChain(explode('|', explode(':', $name, 2)[0])[0]) === 'framework';
    }

    /**
     * The CSRF middleware name a middleware name is reported by: the CSRF name it mentions, or
     * the short name of an application class whose parents reach the framework's CSRF
     * middleware (see namesCsrfMiddleware()). Null when it is not CSRF middleware.
     */
    private function csrfMiddlewareNamed(string $name): ?string
    {
        $named = $this->csrfMiddlewareIn($name);
        if ($named !== null || ! $this->namesCsrfMiddleware($name)) {
            return $named;
        }

        return substr((string) strrchr('\\'.explode(':', $name, 2)[0], '\\'), 1);
    }

    /**
     * Whether a list of bootstrap/app.php middleware names holds CSRF middleware (see
     * namesCsrfMiddleware()).
     *
     * @param  list<string|null>  $names
     */
    private function listHoldsCsrf(array $names): bool
    {
        foreach ($names as $name) {
            if ($name !== null && $this->namesCsrfMiddleware($name)) {
                return true;
            }
        }

        return false;
    }

    /**
     * The issue for CSRF middleware replaced in the web group, by web(replace:) or replaceInGroup().
     * A replacement that cannot be read may be a CSRF subclass, so it is reported at Medium.
     */
    private function webGroupReplacementIssue(string $replaced, ?string $replacement, string $file, int $line): Issue
    {
        return $this->createIssueWithSnippet(
            message: sprintf('%s replaced in web middleware group', $replaced),
            filePath: $file,
            lineNumber: $line,
            severity: $replacement === null ? Severity::Medium : Severity::High,
            recommendation: sprintf('Replace %s only with a subclass of it. Any other replacement disables CSRF protection for all web routes.', $replaced),
            metadata: [
                'file' => 'bootstrap/app.php',
                'laravel_version' => $this->bootstrapLaravelVersion($replaced),
                'middleware' => $replaced,
                'replacement' => $replacement,
                'status' => 'replaced_in_web',
                'line' => $line,
                'severity_reason' => $replacement === null
                    ? 'Medium because the replacement cannot be read and may be a CSRF subclass'
                    : 'High rather than Critical because a CSRF subclass whose parents cannot be read, such as a vendor class, is not recognised',
            ]
        );
    }

    /**
     * The issue for CSRF middleware removed from the web group, by web(remove:) or removeFromGroup().
     */
    private function webGroupRemovalIssue(string $removed, string $file, int $line): Issue
    {
        return $this->createIssueWithSnippet(
            message: sprintf('%s removed from web middleware group', $removed),
            filePath: $file,
            lineNumber: $line,
            severity: Severity::Critical,
            recommendation: sprintf('Do not remove %s from the web middleware group. This disables CSRF protection for all web routes.', $removed),
            metadata: [
                'file' => 'bootstrap/app.php',
                'laravel_version' => $this->bootstrapLaravelVersion($removed),
                'middleware' => $removed,
                'status' => 'removed_from_web',
                'line' => $line,
            ]
        );
    }

    /**
     * The first Laravel version a bootstrap/app.php finding applies to: PreventRequestForgery and
     * preventRequestForgery() exist from Laravel 13, the rest of the configuration API from 11.
     */
    private function bootstrapLaravelVersion(string $text): string
    {
        return stripos($text, 'PreventRequestForgery') !== false ? '13+' : '11+';
    }

    /**
     * Check custom route files for state-changing routes a load of their file leaves without
     * CSRF protection.
     *
     * IMPORTANT: routes/web.php automatically has 'web' middleware applied globally
     * via RouteServiceProvider (Laravel 10) or bootstrap/app.php (Laravel 11+).
     *
     * Laravel registers a route file's routes once per load, merging the middleware and excluded
     * middleware of every group around the load into each of them, so each load of a file is
     * judged separately and a route is reported when any load leaves it unprotected (see
     * unprotectedBy()). A load carries the CSRF state of the groups around it, merged down require
     * chains of any depth. routes/web.php and a file registered under 'web' externally are loaded
     * under 'web'. routes/api.php and a file registered under 'api' externally are api files, and
     * so is a file such a file loads where neither 'web' nor a CSRF class reaches the load. A load
     * in bootstrap/app.php or a provider, group or not, carries the state of the groups around it.
     * A route file loads a file by requiring it or through a group() path argument, which then
     * counts as a require at that place, and the loaded file gets each load of the route file
     * merged with the groups around the require.
     *
     * Only a load proven to run with its middleware read adds a registration to a file a proven
     * load reaches: not one from a route file nothing is known to load, from a provider method
     * Laravel never calls, or through a group whose middleware or exclusions cannot be read (see
     * externalLoads()). Of the loads through a require_once or include_once only one registers,
     * so they count only when every one of them leaves a route unprotected. A load that a later
     * load of the same routes replaces is dropped.
     *
     * A route file nothing is known to load, and no other route file loads, may never run: it is
     * judged as loaded plainly, and so are the files it loads and any file in a require cycle no
     * known load reaches. Such a file's requires count only where no proven load reaches: a
     * require from it can extend coverage but never take it away, and one there that excludes
     * the CSRF middleware passes nothing on. Every file is read through the AST: see
     * walkRouteNode() for what reaches a route.
     *
     * 'auth' and other middleware do not count: they do not include CSRF protection.
     *
     * @param  array<string>  $routeFiles
     * @param  array<int, Issue>  $issues
     * @param  array<string>  $webProtectedFiles  Files covered by 'web' middleware via external registration
     * @param  array<string>  $apiRegisteredFiles  Files registered under 'api' middleware via external registration
     */
    private function checkRoutesForCsrfMiddleware(
        array $routeFiles,
        array &$issues,
        BootstrapRouteParser $routeParser,
        array $webProtectedFiles = [],
        array $apiRegisteredFiles = [],
    ): void {
        $web = ['state' => [...self::NO_CSRF, 'group' => true], 'known' => true, 'proven' => true, 'once' => false, 'apiFile' => false];
        // routes/api.php and files registered under 'api' use token authentication, not CSRF cookies
        $api = ['state' => self::NO_CSRF, 'known' => true, 'proven' => true, 'once' => false, 'apiFile' => true];

        /** @var list<array{string, RouteLoad}> $known */
        $known = [];
        foreach ($webProtectedFiles as $file) {
            $known[] = [$file, $web];
        }
        foreach ($apiRegisteredFiles as $file) {
            $known[] = [$file, $api];
        }

        $walks = [];
        foreach ($routeFiles as $file) {
            $real = realpath($file);
            $normalizedPath = str_replace('\\', '/', $real !== false ? $real : $file);

            if (str_ends_with($normalizedPath, '/routes/api.php')) {
                $known[] = [$normalizedPath, $api];
            }

            // routes/web.php gets 'web' applied globally
            if (str_ends_with($normalizedPath, '/routes/web.php')) {
                $known[] = [$normalizedPath, $web];
            }

            $walks[$normalizedPath] = ['file' => $file, 'walk' => $this->walkRouteFile($file, $routeParser)];
        }

        $known = [...$known, ...$this->externalLoads($routeParser)];

        // The files each route file loads, by a require or a group() path argument, as the walk reads them
        $includes = array_map(fn (array $entry): array => $entry['walk']['includes'], $walks);

        /** @var array<string, array<string, RouteLoad>> $fileLoads */
        $fileLoads = [];
        $queue = [];
        foreach ($known as [$file, $load]) {
            if ($this->addLoad($fileLoads, $file, $load)) {
                $queue[] = [$file, $load];
            }
        }
        $this->propagateLoads($includes, $fileLoads, $queue);

        // A route file no known load reaches is read as loaded plainly for what it loads: first
        // those no other route file loads, then whatever is left, such as a require cycle. The
        // plain load is not one of its own loads, so a file that gets a load another way is
        // judged by that load alone
        $plain = ['state' => self::NO_CSRF, 'known' => false, 'proven' => false, 'once' => false, 'apiFile' => false];
        $targets = [];
        foreach ($includes as $path => $list) {
            foreach ($list as $include) {
                if ($include['file'] !== $path) {
                    $targets[$include['file']] = true;
                }
            }
        }
        $unloaded = array_keys(array_diff_key($walks, $fileLoads, $targets));
        $this->propagateLoads($includes, $fileLoads, array_map(fn (string $path): array => [$path, $plain], $unloaded));
        $unloaded = array_keys(array_diff_key($walks, $fileLoads));
        $this->propagateLoads($includes, $fileLoads, array_map(fn (string $path): array => [$path, $plain], $unloaded));

        // What unprotectedBy() said, by load key (see addLoad()) and serialized route state
        /** @var array<string, array<string, 'missing'|'stripped'|'excluded'|null>> $verdicts */
        $verdicts = [];
        foreach ($walks as $path => $entry) {
            // A file no load reaches is judged as loaded plainly. A load not proven to run with the
            // middleware read adds nothing to a file a proven load reaches
            $loads = $fileLoads[$path] ?? ['plain' => $plain];
            // A require_once or include_once is not proven to register anything either, as PHP
            // skips it for a file already loaded, so a proven plain require leaves it nothing
            $certain = array_filter($loads, fn (array $load): bool => $load['proven'] && ! $load['once']);
            if ($certain !== []) {
                $loads = $certain;
                $once = [];
            } else {
                $proven = array_filter($loads, fn (array $load): bool => $load['proven']);
                $loads = $proven !== [] ? $proven : $loads;
                // Of the loads through a require_once or include_once only one registers, which
                // one is not known, so they leave a route unprotected only when every one does
                $once = array_filter($loads, fn (array $load): bool => $load['once']);
                $loads = array_diff_key($loads, $once);
            }

            $unprotected = [];
            foreach ($entry['walk']['routes'] as $route) {
                // Each state is one registration of the route in its file, and each load of the
                // file registers it again; any that leaves it unprotected is reported, the weakest first
                $reasons = [];
                foreach ($route['states'] as $state) {
                    // Routes of one group share a state, so each load judges it once
                    $stateKey = serialize($state);
                    foreach ($loads as $loadKey => $load) {
                        $reasons[] = $this->judgedOnce($verdicts, (string) $loadKey, $load, $stateKey, $state);
                    }
                    if ($once !== []) {
                        $onceReasons = [];
                        foreach ($once as $loadKey => $load) {
                            $onceReasons[] = $this->judgedOnce($verdicts, (string) $loadKey, $load, $stateKey, $state);
                        }
                        if (! in_array(null, $onceReasons, true)) {
                            // The mildest, as the one that registers may be any of them
                            $reasons[] = in_array('excluded', $onceReasons, true) ? 'excluded' : (in_array('stripped', $onceReasons, true) ? 'stripped' : 'missing');
                        }
                    }
                }
                foreach (['missing', 'stripped', 'excluded'] as $reason) {
                    if (in_array($reason, $reasons, true)) {
                        $unprotected[] = ['line' => $route['line'], 'method' => $route['method'], 'reason' => $reason];

                        break;
                    }
                }
            }
            $this->reportUnprotectedRoutes($entry['file'], $unprotected, $issues);
        }
    }

    /**
     * unprotectedBy() for a load and a route state, kept in $verdicts by their keys, as the
     * routes of one group share a state.
     *
     * @param  array<string, array<string, 'missing'|'stripped'|'excluded'|null>>  $verdicts
     * @param  RouteLoad  $load
     * @param  CsrfState  $state
     * @return 'missing'|'stripped'|'excluded'|null
     */
    private function judgedOnce(array &$verdicts, string $loadKey, array $load, string $stateKey, array $state): ?string
    {
        if (! isset($verdicts[$loadKey]) || ! array_key_exists($stateKey, $verdicts[$loadKey])) {
            $verdicts[$loadKey][$stateKey] = $this->unprotectedBy($load, $state);
        }

        return $verdicts[$loadKey][$stateKey];
    }

    /**
     * Each load bootstrap/app.php or a provider makes, with the CSRF state of the groups around
     * it there. A load is proven when it runs and its middleware is read: a load in a provider
     * method Laravel never calls, or in a withRouting(using: ...) callback beside then:, is not
     * (see sourceScopes()), nor is one with a middleware or exclusion that cannot be read. Of
     * two loads of the same file in the same function with the same prefix and domain only the
     * later in the order they run registers, as RouteCollection keys a route by its method,
     * domain and URI and the later one replaces the earlier.
     *
     * @return list<array{string, RouteLoad}>
     */
    private function externalLoads(BootstrapRouteParser $routeParser): array
    {
        $scopes = [];
        $ordered = [];
        foreach ($routeParser->getExternalRouteFileLoads() as $load) {
            $calls = $load['calls'];
            $state = $calls === [] ? self::NO_CSRF : $this->groupsCsrfState($calls, $routeParser);
            $scopes[$load['source']] ??= $this->sourceScopes($load['source']);
            // The outermost group runs its callback where it is called, so its place orders the load
            [$live, $scope, $order] = $this->scopeOf($calls[0] ?? $load['node'], $load['node'], $scopes[$load['source']]);
            $place = $this->registrationPlace($calls, $routeParser);

            $ordered[] = [
                'key' => $place === null ? null : serialize([$load['source'], $scope, $load['file'], $place]),
                'order' => [$load['source'], ...$order],
                'load' => [$load['file'], ['state' => $state, 'known' => true, 'proven' => $live && ! $state['unread'], 'once' => false, 'apiFile' => false]],
            ];
        }
        usort($ordered, fn (array $a, array $b): int => $a['order'] <=> $b['order']);

        $loads = [];
        foreach ($ordered as $entry) {
            if ($entry['key'] === null) {
                $loads[] = $entry['load'];
            } else {
                unset($loads[$entry['key']]);
                $loads[$entry['key']] = $entry['load'];
            }
        }

        return array_values($loads);
    }

    /**
     * What decides whether and in what order a bootstrap or provider file's loads run, by file
     * position. Dead: each method Laravel never runs, and a withRouting(using: ...) callback
     * beside then:, which ApplicationBuilder then discards. A method runs when it is boot() or
     * register(), map() in a class that extends the framework's RouteServiceProvider and never
     * calls $this->routes(), as loadRoutes() calls map() only then, or a method one of those
     * names in its own class, by a call or as a string, such as a callable, at any depth.
     * Functions: each function or closure, the order of its loads; a $this->routes() callback
     * runs after the method that sets it, so it counts as that method's, deferred.
     *
     * @return array{dead: list<array{int, int}>, functions: list<array{start: int, end: int, id: string, deferred: bool}>}
     */
    private function sourceScopes(string $source): array
    {
        $ast = $this->resolveNamesForMatching($this->parser->parseFile($source));

        $dead = [];
        foreach ($this->parser->findNodes($ast, Stmt\ClassLike::class) as $class) {
            if (! $class instanceof Stmt\ClassLike) {
                continue;
            }
            $live = ['boot' => true, 'register' => true];
            if ($class instanceof Stmt\Class_ && $this->extendsRouteServiceProvider($class) && ! in_array('routes', $this->namesCalledIn($class->getMethods()), true)) {
                $live['map'] = true;
            }
            do {
                $changed = false;
                foreach ($class->getMethods() as $method) {
                    if (! isset($live[$method->name->toLowerString()])) {
                        continue;
                    }
                    foreach ($this->namesCalledIn([$method]) as $name) {
                        if (! isset($live[$name])) {
                            $live[$name] = true;
                            $changed = true;
                        }
                    }
                }
            } while ($changed);

            foreach ($class->getMethods() as $method) {
                if (! isset($live[$method->name->toLowerString()])) {
                    $dead[] = [$method->getStartFilePos(), $method->getEndFilePos()];
                }
            }
        }

        $deferred = [];
        foreach ($this->parser->findNodes($ast, Expr\MethodCall::class) as $call) {
            if (! $call instanceof Expr\MethodCall || ! $call->name instanceof Identifier) {
                continue;
            }
            $name = $call->name->toLowerString();
            if ($name === 'withrouting') {
                // ApplicationBuilder::withRouting() takes $using first and $then ninth, and
                // replaces $using when $then is callable, which null is not
                $arguments = [];
                foreach ($call->args as $index => $arg) {
                    if ($arg instanceof Node\Arg) {
                        $arguments[$arg->name?->toLowerString() ?? [0 => 'using', 8 => 'then'][$index] ?? ''] = $arg->value;
                    }
                }
                $then = $arguments['then'] ?? null;
                if (isset($arguments['using']) && $then !== null
                    && ! ($then instanceof Expr\ConstFetch && $then->name->toLowerString() === 'null')) {
                    $dead[] = [$arguments['using']->getStartFilePos(), $arguments['using']->getEndFilePos()];
                }
            }
            $first = $call->args[0] ?? null;
            if ($name === 'routes' && $call->var instanceof Expr\Variable && $call->var->name === 'this'
                && $first instanceof Node\Arg && ($first->value instanceof Expr\Closure || $first->value instanceof Expr\ArrowFunction)) {
                $deferred[spl_object_id($first->value)] = true;
            }
        }

        $functions = [];
        foreach ($this->parser->findNodes($ast, Node\FunctionLike::class) as $node) {
            $functions[] = [
                'start' => $node->getStartFilePos(),
                'end' => $node->getEndFilePos(),
                'id' => $node->getStartFilePos().':'.$node->getEndFilePos(),
                'deferred' => isset($deferred[spl_object_id($node)]),
            ];
        }
        // A deferred callback belongs to the function around it
        foreach ($functions as $index => $function) {
            if ($function['deferred']) {
                $around = $this->innermostFunction($functions, $function['start'] - 1, $function['end'] + 1);
                $functions[$index]['id'] = $around['id'] ?? 'file';
            }
        }

        return ['dead' => $dead, 'functions' => $functions];
    }

    /**
     * The innermost function that spans the positions $start to $end.
     *
     * @param  list<array{start: int, end: int, id: string, deferred: bool}>  $functions
     * @return array{start: int, end: int, id: string, deferred: bool}|null
     */
    private function innermostFunction(array $functions, int $start, int $end): ?array
    {
        $innermost = null;
        foreach ($functions as $function) {
            if ($function['start'] <= $start && $end <= $function['end']
                && ($innermost === null || $function['end'] - $function['start'] < $innermost['end'] - $innermost['start'])) {
                $innermost = $function;
            }
        }

        return $innermost;
    }

    /**
     * Whether a class extends the framework's RouteServiceProvider, directly or through
     * application classes read from their files (see applicationParent()).
     */
    private function extendsRouteServiceProvider(Stmt\Class_ $class): bool
    {
        if ($class->extends === null) {
            return false;
        }
        $resolved = $class->extends->getAttribute('resolvedName');
        $parent = ltrim(($resolved instanceof Name ? $resolved : $class->extends)->toString(), '\\');

        for ($depth = 0; $depth < 5; $depth++) {
            if ($parent === 'Illuminate\\Foundation\\Support\\Providers\\RouteServiceProvider') {
                return true;
            }
            $next = $this->applicationParent($parent);
            if (! is_string($next)) {
                return false;
            }
            $parent = ltrim($next, '\\');
        }

        return false;
    }

    /**
     * The method names methods may call: those of their method and static calls, and their
     * strings, which a callable may name. Lowercased, as PHP matches method names.
     *
     * @param  array<Stmt\ClassMethod>  $methods
     * @return list<string>
     */
    private function namesCalledIn(array $methods): array
    {
        $names = [];
        foreach ($this->parser->findNodes($methods, Node::class) as $node) {
            if (($node instanceof Expr\MethodCall || $node instanceof Expr\NullsafeMethodCall || $node instanceof Expr\StaticCall)
                && $node->name instanceof Identifier) {
                $names[] = $node->name->toLowerString();
            } elseif ($node instanceof String_) {
                $names[] = strtolower($node->value);
            }
        }

        return $names;
    }

    /**
     * Whether a load runs, false inside anything dead (see sourceScopes()), the innermost
     * function around $anchor, its outermost group call or the load itself, whose loads run in
     * order, and the load's place in that order: a deferred callback's loads after the rest.
     *
     * @param  array{dead: list<array{int, int}>, functions: list<array{start: int, end: int, id: string, deferred: bool}>}  $scopes
     * @return array{bool, string, array{int, int}}
     */
    private function scopeOf(Node $anchor, Node $node, array $scopes): array
    {
        $position = $node->getStartFilePos();

        $live = true;
        foreach ($scopes['dead'] as [$start, $end]) {
            if ($start <= $position && $position <= $end) {
                $live = false;
            }
        }

        $function = $this->innermostFunction($scopes['functions'], $anchor->getStartFilePos(), $anchor->getEndFilePos());

        return [$live, $function['id'] ?? 'file', [($function['deferred'] ?? false) ? 1 : 0, $position]];
    }

    /**
     * The prefixes and domains these nested group calls give the routes they load, outermost
     * first, or null when one cannot be read.
     *
     * @param  list<Expr\MethodCall|Expr\StaticCall>  $calls
     */
    private function registrationPlace(array $calls, BootstrapRouteParser $routeParser): ?string
    {
        $place = [];
        foreach ($calls as $group) {
            // Within one chain a later prefix() or domain() replaces the one before it, as
            // RouteRegistrar::attribute() sets the attribute; nested groups add to it
            $chain = [];
            foreach ($routeParser->groupChain($group) as $link) {
                $name = $link->name instanceof Identifier ? $link->name->toLowerString() : null;
                if ($name === 'attribute' || $name === null) {
                    return null;
                }

                $values = [];
                if ($name === 'prefix' || $name === 'domain') {
                    $first = $link->args[0] ?? null;
                    $values = [$name => $first instanceof Node\Arg ? [BootstrapRouteParser::heldValue($first->value)] : [null]];
                } elseif ($name === 'group' && count($link->args) > 1) {
                    $first = $link->args[0];
                    if (! $first instanceof Node\Arg || ! BootstrapRouteParser::heldValue($first->value) instanceof Expr\Array_) {
                        return null;
                    }
                    foreach (['prefix', 'domain'] as $key) {
                        $values[$key] = $routeParser->groupAttributeEntries([$first], $key);
                    }
                }

                foreach ($values as $key => $entries) {
                    foreach ($entries as $entry) {
                        if (! $entry instanceof String_) {
                            return null;
                        }
                        // An empty prefix or domain gives the same URI as none
                        $value = trim($entry->value, '/');
                        if ($value === '') {
                            unset($chain[$key]);
                        } else {
                            $chain[$key] = $value;
                        }
                    }
                }
            }
            if ($chain !== []) {
                ksort($chain);
                $place[] = $chain;
            }
        }

        return serialize($place);
    }

    /**
     * Follow loads down require chains: each file a loaded route file loads gets that load merged
     * with the groups around the require (see loadThrough()). A file keeps at most
     * MAX_REGISTRATIONS distinct loads, so a require cycle or a file loaded many ways ends.
     *
     * @param  array<string, list<array{file: string, state: CsrfState, once: bool}>>  $includes  The files each route file loads
     * @param  array<string, array<string, RouteLoad>>  $fileLoads  Each file's loads, keyed as addLoad() keys them
     * @param  list<array{string, RouteLoad}>  $queue  Loads of files whose own loads are still to follow
     */
    private function propagateLoads(array $includes, array &$fileLoads, array $queue): void
    {
        while ($queue !== []) {
            [$path, $load] = array_pop($queue);
            foreach ($includes[$path] ?? [] as $include) {
                $child = $this->loadThrough($load, $include['state'], $include['once']);
                if ($child !== null && $this->addLoad($fileLoads, $include['file'], $child)) {
                    $queue[] = [$include['file'], $child];
                }
            }
        }
    }

    /**
     * Record a load of a file unless the file already has it, or has MAX_REGISTRATIONS loads. Its
     * middleware lists are kept sorted and without repeats, so two ways to the same load are one.
     *
     * @param  array<string, array<string, RouteLoad>>  $fileLoads
     * @param  RouteLoad  $load
     */
    private function addLoad(array &$fileLoads, string $file, array $load): bool
    {
        $state = $load['state'];
        $applied = array_values(array_unique($state['applied']));
        sort($applied);
        $names = array_values(array_unique(array_filter($state['excluded'], is_string(...))));
        sort($names);
        $load['state'] = [
            ...$state,
            'applied' => $applied,
            'excluded' => in_array(null, $state['excluded'], true) ? [...$names, null] : $names,
        ];

        $key = serialize($load);
        if (isset($fileLoads[$file][$key]) || count($fileLoads[$file] ?? []) >= self::MAX_REGISTRATIONS) {
            return false;
        }
        $fileLoads[$file][$key] = $load;

        return true;
    }

    /**
     * The load a route file's load gives a file it loads, with $state the groups around the
     * require: both merged, as Laravel merges a group's middleware into what it encloses. A
     * load stays an api file's while neither 'web' nor a CSRF class reaches it. From a file no
     * known load reaches, a require that excludes the CSRF middleware cannot take protection
     * away, so it passes nothing on: null.
     *
     * A load is proven while every load on its way runs and its middleware is read, and once
     * from the first require_once or include_once on its way.
     *
     * @param  RouteLoad  $load
     * @param  CsrfState  $state
     * @return RouteLoad|null
     */
    private function loadThrough(array $load, array $state, bool $once): ?array
    {
        if (! $load['known'] && $this->namesStripCsrf($state['excluded'])) {
            return null;
        }

        $merged = $this->mergeCsrfState($load['state'], $state);

        return [
            'state' => $merged,
            'known' => $load['known'],
            'proven' => $load['proven'] && ! $merged['unread'],
            'once' => $load['once'] || $once,
            'apiFile' => $load['apiFile'] && ! $this->appliesCsrf($merged),
        ];
    }

    /**
     * Whether a load leaves a route unprotected, with $route the route's own state in its file,
     * merged with the load's as Laravel merges a group's middleware into every route inside it:
     * null when it does not, and otherwise the reason reportUnprotectedRoutes() reports.
     *
     * A load 'web' or a CSRF class reaches is a web load, unless its own exclusions remove the
     * check without stripping the web group's, as excluding the exact class it applies does:
     * such a load is judged as a plain one. On a web load the route is reported when its merged
     * exclusions remove every check, as 'stripped' when the load itself excludes CSRF and as
     * 'excluded' when only the route does. In an api file, or where 'api' reaches the route
     * through the load, its own chain or a group around it, only a route that applies 'web' or a
     * CSRF class itself is judged, by the exclusions merged into it, as 'api' routes run
     * without CSRF cookies. Otherwise a route 'web' never reaches is 'missing', and one whose
     * check its exclusions remove is 'stripped'.
     *
     * @param  RouteLoad  $load
     * @param  CsrfState  $route
     * @return 'missing'|'stripped'|'excluded'|null
     */
    private function unprotectedBy(array $load, array $route): ?string
    {
        $state = $this->mergeCsrfState($load['state'], $route);
        $runs = $this->csrfRuns($state['group'], $state['applied'], $state['excluded']);

        ['group' => $loadGroup, 'applied' => $loadApplied, 'excluded' => $loadExcluded] = $load['state'];
        $strips = $this->namesStripCsrf($loadExcluded);
        if ($this->appliesCsrf($load['state']) && ($strips || $this->csrfRuns($loadGroup, $loadApplied, $loadExcluded))) {
            return match (true) {
                $runs => null,
                $strips => 'stripped',
                default => 'excluded',
            };
        }

        // Only what the route applies itself counts from here: the load applies nothing, or what
        // it applies its own exclusions remove
        $reached = $this->appliesCsrf($route);
        if ($load['apiFile'] || $this->apiReaches($state)) {
            return $reached && ! $runs ? 'stripped' : null;
        }

        return match (true) {
            ! $reached => 'missing',
            $runs => null,
            default => 'stripped',
        };
    }

    /**
     * Whether 'web' or a CSRF class is applied at all, so a load is a web load even when the
     * check is then excluded.
     *
     * @param  CsrfState  $state
     */
    private function appliesCsrf(array $state): bool
    {
        return $state['group'] || $state['applied'] !== [];
    }

    /**
     * Report each unprotected route once per line. The reason picks the message: 'missing' when
     * 'web' never reaches the route, 'stripped' when a load of its file, or the route's own chain
     * outside a covered file, excludes the CSRF middleware from it, and 'excluded' when a route in
     * a covered file, such as routes/web.php, excludes it itself.
     *
     * @param  list<array{line: int, method: string, reason: 'missing'|'stripped'|'excluded'}>  $routes
     * @param  array<int, Issue>  $issues
     */
    private function reportUnprotectedRoutes(string $file, array $routes, array &$issues): void
    {
        $reportedLines = [];

        foreach ($routes as $route) {
            $line = $route['line'];
            if (isset($reportedLines[$line])) {
                continue;
            }
            $reportedLines[$line] = true;

            $issues[] = $this->createIssueWithSnippet(
                message: match ($route['reason']) {
                    'missing' => sprintf('%s route in custom route file missing CSRF protection - no "web" middleware detected', $route['method']),
                    'stripped' => sprintf('%s route in custom route file missing CSRF protection - the CSRF middleware is excluded from it', $route['method']),
                    'excluded' => sprintf('%s route excludes the CSRF middleware through withoutMiddleware() or excluded_middleware', $route['method']),
                },
                filePath: $file,
                lineNumber: $line,
                severity: Severity::High,
                recommendation: $route['reason'] === 'missing'
                    ? 'Apply the web middleware group to this route or move it into a route group that includes the web middleware, which provides CSRF protection.'
                    : 'Stop excluding the web group or the CSRF middleware from this route through withoutMiddleware() or excluded_middleware. A route that cannot send a token, such as a webhook, belongs in the CSRF middleware exceptions instead, where the exemption is reviewed with the others.',
                metadata: [
                    'method' => $route['method'],
                    'file' => basename($file),
                    'line' => $line,
                    'severity_reason' => $route['reason'] === 'excluded'
                        ? 'High severity - excluding the CSRF middleware removes the protection the web group gives this route'
                        : 'High severity for custom route files - web.php is automatically protected',
                ]
            );
        }
    }

    /**
     * Walk a route file once and resolve what reaches each route: its state-changing routes,
     * each with the CSRF state of its chain and every group around it, and the files it loads
     * by a require or a group() path argument, each with the CSRF state of the groups around
     * the load, which the loaded file's routes merge with what loads this file, and whether it
     * is a require_once or include_once.
     *
     * @return array{routes: list<array{line: int, method: string, states: list<CsrfState>}>, includes: list<array{file: string, state: CsrfState, once: bool}>}
     */
    private function walkRouteFile(string $file, BootstrapRouteParser $routeParser): array
    {
        // A file that does not parse yields no nodes; the report's parse-failure notice covers it.
        // Names are resolved here, not left to whichever analyzer last resolved the cached AST,
        // so an aliased CSRF import reads as its class
        $ast = $this->resolveNamesForMatching($this->parser->parseFile($file));

        // The routes each router group() call loads, with a variable holding route paths read
        // as those paths
        $resolved = $routeParser->routerGroupRoutes($ast, $file);

        // A closure handed to a group through a variable is walked before the group call that
        // makes its first parameter the router, so the walk runs again knowing every such
        // callback until it finds no new one
        $callbacks = [];
        do {
            /** @var RouteWalk $walk */
            $walk = ['routes' => [], 'groups' => [], 'variables' => [], 'resolved' => $resolved, 'includes' => [], 'paths' => [], 'routers' => [], 'callbacks' => $callbacks, 'late' => false];
            foreach ($ast as $node) {
                $this->walkRouteNode($node, [], 0, $walk, $routeParser);
            }
            $callbacks += array_fill_keys(array_keys($walk['groups']), true);
        } while ($walk['late']);
        $groups = $walk['groups'];

        $routes = [];
        foreach ($walk['routes'] as $route) {
            $states = [];
            foreach ($route['states'] as $state) {
                $states = [...$states, ...$this->statesReaching($route['closures'], $groups, $state)];
            }
            $routes[] = ['line' => $route['line'], 'method' => $route['method'], 'states' => $states];
        }

        // A file loaded once per registration of the group around it gets one entry per registration
        $includes = [];
        foreach ($walk['includes'] as $include) {
            $path = $routeParser->includedFile($include['include'], dirname($file));
            if ($path === null) {
                continue;
            }
            // A require_once of a file already required registers nothing
            $once = in_array($include['include']->type, [Expr\Include_::TYPE_INCLUDE_ONCE, Expr\Include_::TYPE_REQUIRE_ONCE], true);
            foreach ($this->statesReaching($include['closures'], $groups, self::NO_CSRF) as $state) {
                $includes[] = ['file' => $path, 'state' => $state, 'once' => $once];
            }
        }
        foreach ($walk['paths'] as $load) {
            $path = $routeParser->groupRouteFile($load['path'], dirname($file));
            if ($path === null) {
                continue;
            }
            foreach ($this->statesReaching($load['closures'], $groups, $load['state']) as $state) {
                $includes[] = ['file' => $path, 'state' => $state, 'once' => false];
            }
        }

        return ['routes' => $routes, 'includes' => $includes];
    }

    /**
     * The CSRF states that reach a node, one per way Laravel registers it: its own chain's state
     * merged with that of each group around it, as Laravel merges a group's middleware and
     * excluded middleware into every route inside it. The innermost group callback around the
     * node decides: each group() call that runs it is one registration, reached in turn through
     * the closures around that call, which differ from the callback's own when it is passed
     * through a variable. csrfRuns() then judges each state.
     *
     * @param  list<int>  $closures  The closures enclosing the node, outermost first
     * @param  array<int, non-empty-list<array{state: CsrfState, closures: list<int>}>>  $groups
     * @param  CsrfState  $state  The node's own chain's state
     * @param  array<int, true>  $seen  Callbacks already on this path, which a callback that runs
     *                                  itself would otherwise revisit forever
     * @return non-empty-list<CsrfState>
     */
    private function statesReaching(array $closures, array $groups, array $state, array $seen = []): array
    {
        for ($index = count($closures) - 1; $index >= 0; $index--) {
            $closure = $closures[$index];
            if (! isset($groups[$closure]) || isset($seen[$closure])) {
                continue;
            }

            // The walk stops once it has the cap's worth of paths, so a file that nests reused
            // callbacks deeply stays cheap; the paths after it are not followed
            $states = [];
            foreach ($groups[$closure] as $registration) {
                $reached = $this->statesReaching($registration['closures'], $groups, $this->mergeCsrfState($state, $registration['state']), $seen + [$closure => true]);
                $states = [...$states, ...$reached];
                if (count($states) >= self::MAX_REGISTRATIONS) {
                    return array_slice($states, 0, self::MAX_REGISTRATIONS);
                }
            }

            return $states;
        }

        return [$state];
    }

    /**
     * Two levels' middleware together, as Laravel merges a group's into what it encloses.
     *
     * @param  CsrfState  $a
     * @param  CsrfState  $b
     * @return CsrfState
     */
    private function mergeCsrfState(array $a, array $b): array
    {
        return [
            'group' => $a['group'] || $b['group'],
            'applied' => [...$a['applied'], ...$b['applied']],
            'excluded' => [...$a['excluded'], ...$b['excluded']],
            'api' => $a['api'] || $b['api'],
            'unread' => $a['unread'] || $b['unread'],
        ];
    }

    /**
     * Whether the 'api' group reaches a registration: applied by its chain or a group around
     * it, and not excluded again, as excluding 'api' removes the group's members.
     *
     * @param  CsrfState  $state
     */
    private function apiReaches(array $state): bool
    {
        return $state['api'] && ! in_array('api', $state['excluded'], true);
    }

    /**
     * Whether a CSRF check still runs on a route: the Kernel's global one (see $globalCsrf), the
     * web group's, when 'web' reaches it and the exclusions do not remove every CSRF entry it
     * holds, or a CSRF class applied directly that no exclusion names, by itself or a class it
     * extends. Excluding 'web' excludes the group's members, as Router::resolveMiddleware()
     * resolves it, so it also removes a class applied directly that is or extends the group's
     * CSRF middleware.
     *
     * @param  list<string>  $applied
     * @param  list<string|null>  $excluded
     */
    private function csrfRuns(bool $group, array $applied, array $excluded): bool
    {
        if ($this->globalCsrf || ($group && ! $this->namesStripCsrf($excluded))) {
            return true;
        }

        $names = array_values(array_filter($excluded, is_string(...)));
        if (in_array('web', $names, true)) {
            // With the group not settled, any CSRF class is assumed to be in it, as namesStripCsrf()
            // assumes before Laravel 13; on 13 every CSRF class extends PreventRequestForgery anyway
            if ($this->webGroupMayHold === null) {
                return false;
            }
            $names = [...$names, ...$this->webGroupMayHold];
        }
        foreach ($applied as $class) {
            if (! $this->excludedBy($class, $names)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Walk one node of a route file, recording into $walk its route registrations, the groups
     * that open a closure, closures assigned to variables, require/include expressions, group()
     * path arguments and the variables that hold the router, each route, include and path with
     * the closures enclosing it.
     *
     * Each route and group carries the CSRF state of its chain (see chainCsrfState()): 'web' and
     * the CSRF classes its ->middleware(...) calls and 'middleware' attribute or action key
     * apply, and what its ->withoutMiddleware(...) calls and 'excluded_middleware' attribute or
     * action key exclude. A route merges the state of every group around it, and csrfRuns()
     * judges whether a check still runs. Method names are matched case-insensitively, as PHP calls them.
     *
     * Each function scope keeps the variables that hold the router (see openScope()), and an
     * assignment updates its own scope's set as the walk reaches it, in source order.
     *
     * @param  list<int>  $closures  spl_object_id()s of the closures enclosing $node, outermost first
     * @param  int  $scope  spl_object_id() of the function enclosing $node, or 0 for the file
     * @param  RouteWalk  $walk
     */
    private function walkRouteNode(Node $node, array $closures, int $scope, array &$walk, BootstrapRouteParser $routeParser): void
    {
        if ($node instanceof Expr\MethodCall || $node instanceof Expr\StaticCall || $node instanceof Expr\NullsafeMethodCall) {
            // A nullsafe call on a route or a registrar runs as a plain one
            $this->walkCallChain($node instanceof Expr\StaticCall ? $node : $routeParser->nullsafeStandIn($node), $closures, $scope, $walk, $routeParser);

            return;
        }

        if ($node instanceof Node\FunctionLike) {
            $scope = $this->openScope($node, $scope, $walk);
        }

        if ($node instanceof Expr\Closure || $node instanceof Expr\ArrowFunction) {
            $closures[] = spl_object_id($node);
        } elseif ($node instanceof Expr\Include_) {
            $walk['includes'][] = ['include' => $node, 'closures' => $closures];
        } elseif ($node instanceof Expr\Assign && $node->var instanceof Expr\Variable && is_string($node->var->name)) {
            if ($node->expr instanceof Expr\Closure || $node->expr instanceof Expr\ArrowFunction) {
                $walk['variables'][$node->var->name] = spl_object_id($node->expr);
            }

            if ($this->isRouterExpr($node->expr, $scope, $walk)) {
                $walk['routers'][$scope][$node->var->name] = true;
            } else {
                unset($walk['routers'][$scope][$node->var->name]);
            }
        }

        foreach ($node->getSubNodeNames() as $name) {
            $sub = $node->$name;
            foreach (is_array($sub) ? $sub : [$sub] as $child) {
                if ($child instanceof Node) {
                    $this->walkRouteNode($child, $closures, $scope, $walk, $routeParser);
                }
            }
        }
    }

    /**
     * Open the scope of a function the walk enters, recording the variables that hold the router
     * in it: parameters typed Router or Registrar, the first parameter of a group callback, which
     * Laravel calls with the router, and router variables a closure captures through use(). An
     * arrow function sees its parent scope's variables, as PHP binds them by value.
     *
     * @param  RouteWalk  $walk
     */
    private function openScope(Node\FunctionLike $function, int $parent, array &$walk): int
    {
        $id = spl_object_id($function);
        $parentRouters = $walk['routers'][$parent] ?? [];

        $routers = $function instanceof Expr\ArrowFunction ? $parentRouters : [];
        if ($function instanceof Expr\Closure) {
            foreach ($function->uses as $use) {
                if (is_string($use->var->name) && isset($parentRouters[$use->var->name])) {
                    $routers[$use->var->name] = true;
                }
            }
        }

        foreach ($function->getParams() as $index => $param) {
            if ($param->var instanceof Expr\Variable && is_string($param->var->name)
                && ($this->isRouterType($param->type) || ($index === 0 && (isset($walk['groups'][$id]) || isset($walk['callbacks'][$id]))))) {
                $routers[$param->var->name] = true;
            }
        }

        $walk['routers'][$id] = $routers;

        return $id;
    }

    /**
     * Whether a parameter type is the router: Illuminate\Routing\Router or the
     * Illuminate\Contracts\Routing\Registrar contract, nullable or not.
     */
    private function isRouterType(?Node $type): bool
    {
        if ($type instanceof Node\NullableType) {
            $type = $type->type;
        }

        if (! $type instanceof Name) {
            return false;
        }

        $resolved = $type->getAttribute('resolvedName');

        return in_array(($resolved instanceof Name ? $resolved : $type)->toString(), self::ROUTER_CLASSES, true);
    }

    /**
     * Whether an expression is the router: a variable named $router, which Laravel defines in
     * every route file it loads, or a variable that holds it in this scope; $this->router, the
     * RouteFileRegistrar a route file runs in; app() or resolve() given 'router', Router or
     * Registrar; and app()->make() given the same.
     *
     * @param  RouteWalk  $walk
     */
    private function isRouterExpr(Node $expr, int $scope, array $walk): bool
    {
        if ($expr instanceof Expr\Variable) {
            return is_string($expr->name) && ($expr->name === 'router' || isset($walk['routers'][$scope][$expr->name]));
        }

        if ($expr instanceof Expr\PropertyFetch) {
            return $expr->var instanceof Expr\Variable && $expr->var->name === 'this'
                && $expr->name instanceof Identifier && $expr->name->toLowerString() === 'router';
        }

        if ($expr instanceof Expr\FuncCall && $this->isFunctionNamed($expr, ['app', 'resolve'])) {
            return $this->namesRouter($expr);
        }

        return $expr instanceof Expr\MethodCall && $this->isContainerMake($expr);
    }

    /**
     * Whether a call is app()->make() given 'router', Router or Registrar.
     */
    private function isContainerMake(Expr\MethodCall $call): bool
    {
        return $call->name instanceof Identifier && $call->name->toLowerString() === 'make'
            && $call->var instanceof Expr\FuncCall && $this->isFunctionNamed($call->var, ['app']) && $call->var->args === []
            && $this->namesRouter($call);
    }

    /**
     * Whether a call names an unqualified or fully qualified function in $names, case-insensitively.
     *
     * @param  list<string>  $names
     */
    private function isFunctionNamed(Expr\FuncCall $call, array $names): bool
    {
        return $call->name instanceof Name && in_array($call->name->toLowerString(), $names, true);
    }

    /**
     * Whether a container call's first argument is the router's binding: 'router', Router::class
     * or Registrar::class.
     */
    private function namesRouter(Expr\FuncCall|Expr\MethodCall $call): bool
    {
        $first = $call->args[0] ?? null;
        if (! $first instanceof Node\Arg) {
            return false;
        }

        $name = $this->middlewareName($first->value);

        return $name !== null && in_array(ltrim($name, '\\'), ['router', ...self::ROUTER_CLASSES], true);
    }

    /**
     * Walk a method-call chain as one unit: read it as a route registration when its root is
     * the router (see isRouterChainRoot()), or when a group in it is made on a variable holding
     * a registrar, which the route parser then reads starting at the calls that built it (see
     * BootstrapRouteParser::groupChain()); the chain is read as the parser reads it. Then walk its root and each call's arguments, which may hold
     * further routes.
     *
     * @param  list<int>  $closures
     * @param  RouteWalk  $walk
     */
    private function walkCallChain(Expr\MethodCall|Expr\StaticCall $call, array $closures, int $scope, array &$walk, BootstrapRouteParser $routeParser): void
    {
        [$chain, $base] = $this->unwindChain($call);
        $registration = $routeParser->groupChain($call);

        // app()->make('router') unwinds with make() as the chain's first call
        $start = $registration[0] instanceof Expr\MethodCall && $this->isContainerMake($registration[0]) ? 1 : 0;
        // A chain the route parser continued through a registrar variable starts elsewhere
        $continued = $registration[0] !== $routeParser->attributeStandIn($chain[0]);
        if ($start === 1 || $continued || $this->isRouterChainRoot($base, $scope, $walk)) {
            $this->readRouteChain(array_slice($registration, $start), $closures, $walk, $routeParser);
        }

        $children = [$base];
        foreach ($chain as $link) {
            $children = [...$children, $link->name, ...$link->args];
        }

        foreach ($children as $child) {
            $this->walkRouteNode($child, $closures, $scope, $walk, $routeParser);
        }
    }

    /**
     * Whether a chain's root is the router: the Route facade, by any alias it is imported
     * under, or an expression isRouterExpr() accepts.
     *
     * @param  RouteWalk  $walk
     */
    private function isRouterChainRoot(Node $base, int $scope, array $walk): bool
    {
        if ($base instanceof Name) {
            $resolved = $base->getAttribute('resolvedName');

            return $base->getLast() === 'Route'
                || ($resolved instanceof Name && $resolved->toString() === 'Illuminate\Support\Facades\Route');
        }

        return $this->isRouterExpr($base, $scope, $walk);
    }

    /**
     * Read a route registration chain, root first: the middleware it applies and excludes,
     * then the group it opens or the state-changing route it registers.
     *
     * @param  list<Expr\MethodCall|Expr\StaticCall>  $chain
     * @param  list<int>  $closures
     * @param  RouteWalk  $walk
     */
    private function readRouteChain(array $chain, array $closures, array &$walk, BootstrapRouteParser $routeParser): void
    {
        // Calls after resource() and the other resource registrations configure their pending
        // registration, which reads them by its own rules (see resourceState()); calls up to
        // it read as on any route
        $resourceAt = null;
        foreach ($chain as $index => $link) {
            if ($link->name instanceof Identifier && isset(self::RESOURCE_REGISTRATIONS[$link->name->toLowerString()])) {
                $resourceAt = $index;

                break;
            }
        }

        $calls = $this->callsByName($resourceAt === null ? $chain : array_slice($chain, 0, $resourceAt + 1));
        $state = $resourceAt === null ? $this->chainCsrfState($chain, $routeParser) : self::NO_CSRF;

        if (isset($calls['group'])) {
            $args = $calls['group'][0]->args;

            // Each callback the group loads, including each item of a list, opens its closure; a
            // variable callback opens the closure assigned to it last before this call, as PHP reads
            // it. Any other entry is a route file path Router::loadRoutes() requires inside the
            // group, read from a variable holding it as the route parser reads it
            foreach ($walk['resolved'][spl_object_id($calls['group'][0])] ?? $routeParser->groupRoutes($args) as $callback) {
                $direct = $callback instanceof Expr\Closure || $callback instanceof Expr\ArrowFunction;
                $closureId = match (true) {
                    $direct => spl_object_id($callback),
                    $callback instanceof Expr\Variable && is_string($callback->name) => $walk['variables'][$callback->name] ?? null,
                    default => null,
                };
                if ($closureId === null) {
                    $walk['paths'][] = ['path' => $callback, 'state' => $state, 'closures' => $closures];

                    continue;
                }

                // The variable's closure was walked before its first parameter was known as the router
                $walk['late'] = $walk['late'] || (! $direct && ! isset($walk['callbacks'][$closureId]));
                // Each group() call that runs the callback registers its routes once more, under
                // that call's own chain and the closures around it, wherever the callback was written
                $walk['groups'][$closureId][] = ['state' => $state, 'closures' => $closures];
            }

            return;
        }

        $method = $this->stateChangingRouteMethod($calls);
        $states = [$state];
        if ($resourceAt !== null) {
            [$writes, $states] = $this->resourceState(
                $chain[$resourceAt],
                array_slice($chain, 0, $resourceAt),
                array_slice($chain, $resourceAt + 1),
                $routeParser,
            );
            $method = $writes ? $this->resourceRegistration($chain[$resourceAt])[0] : null;
        }

        $registration = $this->registeringCall($chain);
        if ($method !== null && $registration !== null) {
            // A statement on a variable holding the route, such as $route->middleware('web'), is
            // read through the calls that built it (see BootstrapRouteParser::groupChain()), so
            // it reaches the same registering call with every call made on the route so far,
            // as Route::middleware() and withoutMiddleware() change the route itself
            $walk['routes'][spl_object_id($registration)] = [
                // The statement that registers the route, not the one that built a registrar
                // held in a variable it is made on
                'line' => $registration->getStartLine(),
                'method' => $method,
                'states' => $states,
                'closures' => $closures,
            ];
        } elseif ($registration !== null) {
            // A later statement on the variable, such as $photos->only(['index']), left the
            // registration no write
            unset($walk['routes'][spl_object_id($registration)]);
        }
    }

    /**
     * The call in a route chain that registers the route or opens the group: the first route
     * verb, resource registration or group() call, so a chain made on a call the router hands
     * back, such as Route::getFacadeRoot() or a router macro, registers at its verb. A chain
     * with none registers at the first call that is neither a registrar attribute nor a
     * where*() constraint. Null when every call only sets attributes.
     *
     * @param  list<Expr\MethodCall|Expr\StaticCall>  $chain  The chain's calls, root first
     */
    private function registeringCall(array $chain): Expr\MethodCall|Expr\StaticCall|null
    {
        foreach ($chain as $link) {
            $name = $link->name instanceof Identifier ? $link->name->toLowerString() : null;
            if (in_array($name, self::ROUTE_REGISTRATIONS, true) || isset(self::RESOURCE_REGISTRATIONS[$name ?? ''])) {
                return $link;
            }
        }

        foreach ($chain as $link) {
            $name = $link->name instanceof Identifier ? $link->name->toLowerString() : null;
            if (! (in_array($name, self::REGISTRAR_ATTRIBUTES, true) || ($name !== null && str_starts_with($name, 'where')))) {
                return $link;
            }
        }

        return null;
    }

    /**
     * A method-call chain's calls, root first, and the node it is called on: the class of a
     * static root, such as Route, or the variable or expression of a method root.
     *
     * @return array{0: list<Expr\MethodCall|Expr\StaticCall>, 1: Node}
     */
    private function unwindChain(Expr\MethodCall|Expr\StaticCall $call): array
    {
        $chain = [];
        $base = $call;
        while ($base instanceof Expr\MethodCall) {
            array_unshift($chain, $base);
            $base = $base->var;
        }
        if ($base instanceof Expr\StaticCall) {
            array_unshift($chain, $base);
            $base = $base->class;
        }

        return [$chain, $base];
    }

    /**
     * The CSRF state of a chain: whether it applies 'web', the CSRF classes it applies, and
     * what it excludes, through ->middleware(...) and ->withoutMiddleware(...) and the
     * 'middleware' and 'excluded_middleware' keys of a group's attribute array or of the
     * action array the route is registered with, which Route reads as its own middleware.
     *
     * Calls before the route or group is registered set RouteRegistrar attributes, where each
     * middleware() call replaces the last; after it, a route's middleware() calls add up.
     * RouteRegistrar::compileAction() merges the action array over those attributes, so a key
     * the action names replaces the registrar's middleware or exclusions, even with an empty
     * list (see routeActionMiddleware()).
     *
     * @param  list<Expr\MethodCall|Expr\StaticCall>  $chain  The chain's calls, root first
     * @return CsrfState
     */
    private function chainCsrfState(array $chain, BootstrapRouteParser $routeParser): array
    {
        $applied = [];
        $registrarApplied = [];
        $excluded = [];
        $registrarExcluded = [];
        $action = self::NO_ACTION_MIDDLEWARE;
        $registered = false;
        $registration = $this->registeringCall($chain);
        foreach ($chain as $link) {
            $name = $link->name instanceof Identifier ? $link->name->toLowerString() : null;
            $registers = $link === $registration;
            $registered = $registered || $registers;

            if ($registers) {
                $action = $this->routeActionMiddleware($link, $routeParser);
            } elseif ($name === 'middleware') {
                $names = $this->entryNames(BootstrapRouteParser::heldEntries($routeParser->middlewareEntries($link)));
                if ($registered) {
                    $applied = [...$applied, ...$names];
                } else {
                    $registrarApplied = $names;
                }
            } elseif ($name === 'withoutmiddleware') {
                // Route::withoutMiddleware() and the registrar take one argument and wrap it
                $names = $this->entryNames(BootstrapRouteParser::heldEntries($this->wrappedFirstArgument($link)));
                if ($registered) {
                    $excluded = [...$excluded, ...$names];
                } else {
                    $registrarExcluded = [...$registrarExcluded, ...$names];
                }
            }
        }

        if ($action['dropsRegistrar']) {
            $registrarApplied = [];
            $registrarExcluded = [];
        }
        if ($action['middleware'] !== null) {
            // An entry that cannot be read keeps the registrar's middleware alongside the action's,
            // so an unread name is not taken to drop 'web'
            $registrarApplied = in_array(null, $action['middleware'], true)
                ? [...$registrarApplied, ...$action['middleware']]
                : $action['middleware'];
        }
        if ($action['excluded'] !== null) {
            // An unread exclusion removes nothing csrfRuns() can name, so replacing still holds
            $registrarExcluded = $action['excluded'];
        }

        $calls = $this->callsByName($chain);
        $args = isset($calls['group']) ? $calls['group'][0]->args : [];

        return $this->csrfState(
            [...$registrarApplied, ...$applied, ...$this->entryNames($routeParser->groupAttributeEntries($args, 'middleware'))],
            [...$registrarExcluded, ...$excluded, ...$this->entryNames($routeParser->groupAttributeEntries($args, 'excluded_middleware'))],
        );
    }

    /**
     * The middleware a route's action array names under 'middleware' and 'excluded_middleware',
     * each null when the action has no such key, as Laravel reads the action.
     *
     * An action Reflector::isCallable() accepts by its syntax, any item at index 0 and a string
     * at index 1, is reduced to its controller by RouteAction::parse(), so it names none. When it
     * also has string keys it is not a list, so RouteRegistrar::compileAction() merges it over
     * the registrar's attributes instead of converting it first, and RouteAction::parse() drops
     * those attributes too ('dropsRegistrar'). An action that is not an array literal, or has a
     * key or an unpacked item that cannot be read, names none.
     *
     * @return ActionMiddleware
     */
    private function routeActionMiddleware(Expr\MethodCall|Expr\StaticCall $call, BootstrapRouteParser $routeParser): array
    {
        $action = $this->routeActionArgument($call);
        $action = $action === null ? null : BootstrapRouteParser::heldValue($action);
        if (! $action instanceof Expr\Array_) {
            return self::NO_ACTION_MIDDLEWARE;
        }

        $indexed = [];
        $keys = [];
        foreach ($action->items as $item) {
            if (! $item instanceof ArrayItem || $item->unpack) {
                return self::NO_ACTION_MIDDLEWARE;
            }
            if ($item->key === null) {
                $indexed[] = $item->value;
            } elseif ($item->key instanceof String_) {
                $keys[$item->key->value] = true;
            } else {
                return self::NO_ACTION_MIDDLEWARE;
            }
        }

        if (isset($indexed[0], $indexed[1]) && $indexed[1] instanceof String_) {
            return [...self::NO_ACTION_MIDDLEWARE, 'dropsRegistrar' => $keys !== []];
        }

        $args = [new Node\Arg($action)];

        return [
            'middleware' => isset($keys['middleware']) ? $this->entryNames($routeParser->groupAttributeEntries($args, 'middleware')) : null,
            'excluded' => isset($keys['excluded_middleware']) ? $this->entryNames($routeParser->groupAttributeEntries($args, 'excluded_middleware')) : null,
            'dropsRegistrar' => false,
        ];
    }

    /**
     * The action a route verb call registers its route with, or null for any other call: the
     * argument named action:, otherwise the second positional argument of get(), post(), put(),
     * patch(), delete(), options() and any(), or the third of match().
     */
    private function routeActionArgument(Expr\MethodCall|Expr\StaticCall $call): ?Expr
    {
        $name = $call->name instanceof Identifier ? $call->name->toLowerString() : null;
        $position = match (true) {
            $name === 'match' => 2,
            in_array($name, ['get', 'post', 'put', 'patch', 'delete', 'options', 'any'], true) => 1,
            default => null,
        };

        return $position === null ? null : $this->callArgument($call, $position, 'action');
    }

    /**
     * The CSRF state of a middleware list and an excluded list: whether the list names 'web',
     * the CSRF classes it applies itself, what is excluded, and whether the list names 'api',
     * each name read as what it resolves to (see routeMiddleware()).
     *
     * @param  list<string|null>  $middleware
     * @param  list<string|null>  $excluded
     * @return CsrfState
     */
    private function csrfState(array $middleware, array $excluded): array
    {
        $middleware = $this->routeMiddleware($middleware);
        $excluded = $this->routeMiddleware($excluded, true);

        return [
            'group' => in_array('web', $middleware, true),
            'applied' => array_values(array_filter($middleware, fn (?string $name): bool => $name !== null && $this->namesCsrfMiddleware($name))),
            'excluded' => $excluded,
            'api' => in_array('api', $middleware, true),
            'unread' => in_array(null, $middleware, true) || in_array(null, $excluded, true),
        ];
    }

    /**
     * The names a route applies or excludes, with each group and alias bootstrap/app.php and the
     * providers register read as the middleware it resolves to, as
     * MiddlewareNameResolver::resolve() does for both lists: a group first, then an alias, whose
     * :parameters pass on to its class. 'web' stays a name, which csrfState() reads, also inside
     * another group. 'api' does so only where it is written itself: a group that holds it may run
     * beside a session, which makes its routes no stateless ones. A name that is not settled (see
     * settled()) stays as written, and an excluded one removes all its readable registrations
     * may hold.
     *
     * @param  list<string|null>  $names
     * @return list<string|null>
     */
    private function routeMiddleware(array $names, bool $excluding = false): array
    {
        $resolved = [];
        foreach ($names as $name) {
            array_push($resolved, ...($name !== null ? $this->routeNames[(int) $excluding][$name] ??= $this->routeName($name, $excluding) : [null]));
        }

        return $resolved;
    }

    /**
     * What one name a route applies or excludes resolves to (see routeMiddleware()).
     *
     * @return list<string>
     */
    private function routeName(string $name, bool $excluding): array
    {
        if (in_array($name, ['web', 'api'], true)) {
            return [$name];
        }

        $parts = explode(':', $name, 2);
        $parameters = isset($parts[1]) ? ":{$parts[1]}" : '';
        $outcomes = [];
        foreach ($this->bootstrapMaps as $maps) {
            unset($maps['aliases']['web'], $maps['groups']['web']);
            $outcomes[] = isset($maps['groups'][$name])
                ? $this->resolvedNames([$name], $maps)
                : array_map(fn (?string $class): ?string => $class !== null ? $class.$parameters : null, $maps['aliases'][$parts[0]] ?? [$parts[0]]);
        }
        [$sure, $possible] = $outcomes;
        $settled = $this->settled($sure, $possible);
        $names = array_values(array_filter($excluding ? [$name, ...$possible] : $settled, is_string(...)));

        return $settled === [null] && ! $excluding ? [$name] : $names;
    }

    /**
     * The CSRF state the groups a route file is loaded through, outermost first, hand it,
     * merged as chainCsrfState() reads the chain the route parser reads for each (see
     * BootstrapRouteParser::groupChain()).
     *
     * @param  non-empty-list<Expr\MethodCall|Expr\StaticCall>  $groups
     * @return CsrfState
     */
    private function groupsCsrfState(array $groups, BootstrapRouteParser $routeParser): array
    {
        $state = self::NO_CSRF;
        foreach ($groups as $group) {
            $chain = $routeParser->groupChain($group);
            // app()->make('router') unwinds with make() as the chain's first call
            $start = $chain[0] instanceof Expr\MethodCall && $this->isContainerMake($chain[0]) ? 1 : 0;
            $state = $this->mergeCsrfState($state, $this->chainCsrfState(array_slice($chain, $start), $routeParser));
        }

        return $state;
    }

    /**
     * The method a route chain registers when it accepts a request CSRF checks, or null:
     * post, put, patch, delete and any, and match() listing such a verb in its first argument
     * or the one named methods:. resource() is judged by resourceState().
     *
     * @param  array<string, non-empty-list<Expr\MethodCall|Expr\StaticCall>>  $calls  Chain calls by lowercase name
     */
    private function stateChangingRouteMethod(array $calls): ?string
    {
        foreach (['post', 'put', 'patch', 'delete', 'any'] as $verb) {
            if (isset($calls[$verb])) {
                return strtoupper($verb);
            }
        }

        if (isset($calls['match'])) {
            $first = $this->callArgument($calls['match'][0], 0, 'methods');
            $methods = $first !== null
                ? $this->entryNames($this->wrapped($first))
                : [];
            $methods = array_map(strtoupper(...), array_filter($methods, is_string(...)));

            return array_diff($methods, ['GET', 'HEAD', 'OPTIONS']) !== [] ? 'MATCH' : null;
        }

        return null;
    }

    /**
     * What a resource or singleton registration applies, as Laravel's pending registrations and
     * ResourceRegistrar read it: whether it keeps any write method, and one CSRF state per kept
     * write, each judged on its own.
     *
     * A resource writes through store, update and destroy, and a singleton through update, plus
     * store and destroy when creatable or destroy when destroyable. apiResource() and
     * apiSingleton() narrow 'only' to a list that keeps every write, so they read as resource()
     * and singleton(). The plural forms register each entry of a literal array with the same
     * options and return nothing to chain; any other first argument is skipped.
     *
     * The options array sets only, except, middleware, excluded_middleware, creatable and
     * destroyable. Calls before the registration, such as Route::middleware('web')->resource(),
     * build RouteRegistrar attributes that take the place of the same options: the last
     * middleware() call, read as a route's, and every withoutMiddleware() first argument. The
     * calls chained after it then change those options in order, as the
     * pending registration does: only(), except() and middleware() replace theirs, and
     * withoutMiddleware() adds to excluded_middleware. middlewareFor() gives the listed methods
     * the middleware set so far plus its own, and a later middleware() adds to those too;
     * withoutMiddlewareFor() replaces the listed methods' own exclusions, which add to
     * excluded_middleware. middleware() and withoutMiddleware() wrap their first argument and
     * ignore any others; only() and except() take a list or every argument, as a route's
     * middleware() does. A method list that cannot be read is skipped by middlewareFor(), so it
     * protects nothing, and applies to every method in withoutMiddlewareFor().
     *
     * @param  list<Expr\MethodCall|Expr\StaticCall>  $registrar  The calls before the registration
     * @param  list<Expr\MethodCall|Expr\StaticCall>  $pending  The calls chained after the registration
     * @return array{bool, non-empty-list<CsrfState>}
     */
    private function resourceState(Expr\MethodCall|Expr\StaticCall $resource, array $registrar, array $pending, BootstrapRouteParser $routeParser): array
    {
        [$label, $plural] = $this->resourceRegistration($resource);

        if ($plural) {
            $registered = $resource->args[0] ?? null;
            if (! $registered instanceof Node\Arg || ! $registered->value instanceof Expr\Array_ || $registered->value->items === []) {
                return [false, [self::NO_CSRF]];
            }
        }

        $optionsArg = $resource->args[$plural ? 1 : 2] ?? null;
        $options = $optionsArg instanceof Node\Arg && $optionsArg->value instanceof Expr\Array_ ? $optionsArg->value : null;

        $filters = ['only' => $this->resourceOption($options, 'only'), 'except' => $this->resourceOption($options, 'except')];
        $creatable = $this->resourceOption($options, 'creatable') !== null;
        $destroyable = $this->resourceOption($options, 'destroyable') !== null;
        $middleware = $this->entryNames($this->resourceOption($options, 'middleware') ?? []);
        $excluded = $this->entryNames($this->resourceOption($options, 'excluded_middleware') ?? []);

        $attributes = $this->callsByName($registrar);
        if (isset($attributes['middleware'])) {
            $middleware = $this->entryNames($routeParser->middlewareEntries($attributes['middleware'][count($attributes['middleware']) - 1]));
        }
        if (isset($attributes['withoutmiddleware'])) {
            $excluded = [];
            foreach ($attributes['withoutmiddleware'] as $link) {
                $excluded = [...$excluded, ...$this->entryNames($this->wrappedFirstArgument($link))];
            }
        }

        $middlewareFor = [];
        $excludedFor = [];

        foreach ($pending as $link) {
            $name = $link->name instanceof Identifier ? $link->name->toLowerString() : null;
            match ($name) {
                'only', 'except' => $filters[$name] = $routeParser->middlewareEntries($link),
                'creatable' => $creatable = true,
                'destroyable' => $destroyable = true,
                default => null,
            };

            if ($name === 'middleware') {
                $middleware = $this->entryNames($this->wrappedFirstArgument($link));
                foreach ($middlewareFor as $method => $names) {
                    $middlewareFor[$method] = [...$names, ...$middleware];
                }
            } elseif ($name === 'withoutmiddleware') {
                $excluded = [...$excluded, ...$this->entryNames($this->wrappedFirstArgument($link))];
            } elseif ($name === 'middlewarefor' || $name === 'withoutmiddlewarefor') {
                $methods = $this->entryNames($this->wrappedFirstArgument($link));
                $second = $link->args[1] ?? null;
                $names = $second instanceof Node\Arg ? $this->entryNames($this->wrapped($second->value)) : [];

                foreach ($methods as $method) {
                    if ($name === 'middlewarefor') {
                        if ($method !== null) {
                            $middlewareFor[$method] = [...$middleware, ...$names];
                        }
                    } else {
                        $excludedFor[$method ?? '*'] = $names;
                    }
                }
            }
        }

        $writes = match (true) {
            $label === 'RESOURCE' => ['store', 'update', 'destroy'],
            $creatable => ['update', 'store', 'destroy'],
            $destroyable => ['update', 'destroy'],
            default => ['update'],
        };
        foreach (['only' => true, 'except' => false] as $filter => $keeps) {
            if ($filters[$filter] === null) {
                continue;
            }

            $names = $this->entryNames($filters[$filter]);
            if (in_array(null, $names, true)) {
                return [false, [self::NO_CSRF]];
            }
            $writes = $keeps ? array_intersect($writes, $names) : array_diff($writes, $names);
        }

        // One finding stands for every write, each judged by its own state
        $states = [];
        foreach ($writes as $method) {
            $states[] = $this->csrfState($middlewareFor[$method] ?? $middleware, [...$excluded, ...($excludedFor[$method] ?? []), ...($excludedFor['*'] ?? [])]);
        }

        return $states === [] ? [false, [self::NO_CSRF]] : [true, $states];
    }

    /**
     * The method label a resource registration call reports under, and whether it is a plural
     * form that registers a list of resources.
     *
     * @return array{string, bool}
     */
    private function resourceRegistration(Expr\MethodCall|Expr\StaticCall $call): array
    {
        $name = $call->name instanceof Identifier ? $call->name->toLowerString() : '';

        return self::RESOURCE_REGISTRATIONS[$name] ?? ['RESOURCE', false];
    }

    /**
     * The entries a resource option lists: each item of an array value, or the value
     * itself. Null when the options array does not set the option.
     *
     * @return list<Expr>|null
     */
    private function resourceOption(?Expr\Array_ $options, string $key): ?array
    {
        foreach ($options->items ?? [] as $item) {
            if ($item instanceof ArrayItem && $item->key instanceof String_ && $item->key->value === $key) {
                return $this->wrapped($item->value);
            }
        }

        return null;
    }

    /**
     * The entries of a call's first argument as Arr::wrap() reads it: each item of an array,
     * or the value itself. Later arguments are ignored.
     *
     * @return list<Expr>
     */
    private function wrappedFirstArgument(Expr\MethodCall|Expr\StaticCall $call): array
    {
        $first = $call->args[0] ?? null;
        if (! $first instanceof Node\Arg) {
            return [];
        }

        return $this->wrapped($first->value);
    }

    /**
     * The calls of a chain grouped by lowercase method name, in chain order.
     *
     * @param  list<Expr\MethodCall|Expr\StaticCall>  $chain
     * @return array<string, non-empty-list<Expr\MethodCall|Expr\StaticCall>>
     */
    private function callsByName(array $chain): array
    {
        $calls = [];
        foreach ($chain as $link) {
            if ($link->name instanceof Identifier) {
                $calls[$link->name->toLowerString()][] = $link;
            }
        }

        return $calls;
    }

    /**
     * The name each middleware or route-method entry reads as, with null for one that cannot be read.
     *
     * @param  array<Expr>  $entries
     * @return list<string|null>
     */
    private function entryNames(array $entries): array
    {
        return array_values(array_map($this->middlewareName(...), $entries));
    }

    /**
     * A value as Arr::wrap() reads it: each item of an array, or the value itself.
     *
     * @return list<Expr>
     */
    private function wrapped(Expr $value): array
    {
        if (! $value instanceof Expr\Array_) {
            return [$value];
        }

        $values = [];
        foreach ($value->items as $item) {
            if ($item instanceof ArrayItem) {
                $values[] = $item->value;
            }
        }

        return $values;
    }

    /**
     * Whether excluding these middleware removes the web group's CSRF protection: they name
     * 'web', or the CSRF middleware the group holds or a class it extends. Never while the
     * Kernel's global middleware runs CSRF (see $globalCsrf). A CSRF class a route applies
     * itself is judged by csrfRuns().
     *
     * Laravel's Router::resolveMiddleware() drops a middleware when it is an excluded name or a
     * subclass of one. When app/Http/Kernel.php or bootstrap/app.php settles the web group, its
     * CSRF entries are known, and the exclusion has to name each entry or a class it extends (see
     * csrfAncestors()). Otherwise, for a group that cannot be settled, the class is assumed:
     * before Laravel 13 any CSRF name removes it, as the framework's VerifyCsrfToken is the base
     * class. Laravel 13 makes
     * PreventRequestForgery the base, with VerifyCsrfToken and ValidateCsrfToken as empty
     * subclasses, so there only PreventRequestForgery, an application's own CSRF class, or the
     * framework's VerifyCsrfToken when the application has a CSRF subclass in
     * app/Http/Middleware, which extends it, removes the check. A name with :parameters is not
     * a class to subclass, so it removes only an entry of the same string, which is not assumed.
     * An application class counts as a CSRF name when its parents reach the framework's CSRF
     * middleware (see namesCsrfMiddleware()).
     *
     * @param  list<string|null>  $names
     */
    private function namesStripCsrf(array $names): bool
    {
        if ($this->globalCsrf) {
            return false;
        }

        if (in_array('web', $names, true)) {
            return true;
        }

        if ($this->webGroupCsrf !== null) {
            // Every CSRF entry the group holds has to go: one left behind still checks the token
            $excluded = array_values(array_filter($names, is_string(...)));
            foreach ($this->webGroupCsrf as $entry) {
                if (! $this->excludedBy($entry, $excluded)) {
                    return false;
                }
            }

            return $this->webGroupCsrf !== [];
        }

        if ($this->webGroupCsrfKept !== null) {
            // An entry the group surely keeps and the exclusions leave still checks the token
            $excluded = array_values(array_filter($names, is_string(...)));
            foreach ($this->webGroupCsrfKept as $entry) {
                if (! $this->excludedBy($entry, $excluded)) {
                    return false;
                }
            }
        }

        foreach ($names as $name) {
            if ($name === null || str_contains($name, ':') || ! $this->namesCsrfMiddleware($name)) {
                continue;
            }

            // PHP class names are case-insensitive
            $class = ltrim($name, '\\');
            $lower = strtolower($class);

            if (! $this->isLaravel13OrNewer()
                || ! str_starts_with($lower, 'illuminate\\')
                || str_ends_with($lower, '\\preventrequestforgery')
                || (strcasecmp($class, self::FRAMEWORK_VERIFY_CSRF) === 0 && $this->csrfMiddlewareFile() !== null)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether excluding these middleware names drops $entry, as Router::resolveMiddleware()
     * decides: the entry equals an excluded name as written, so '\App\X' and App\X::class
     * differ, or it is a subclass of one, which ReflectionClass::isSubclassOf() settles in any
     * letter case and whether or not the name has a leading backslash. A class is not a subclass
     * of itself, so only the exact string removes the entry itself. An entry that may be any of
     * several classes, 'A|B' (see readMiddlewareMaps()), is dropped when one of them is.
     *
     * @param  list<string>  $excluded
     */
    private function excludedBy(string $entry, array $excluded): bool
    {
        $classes = explode(':', $entry, 2)[0];
        foreach (explode('|', $classes) as $class) {
            $class .= substr($entry, strlen($classes));
            // isSubclassOf() matches class names case-insensitively
            $parents = array_map(strtolower(...), array_slice($this->csrfAncestors($class), 1));
            if (in_array($class, $excluded, true)
                || array_intersect($parents, array_map(fn (string $name): string => strtolower(ltrim($name, '\\')), $excluded)) !== []) {
                return true;
            }
        }

        return false;
    }

    /**
     * CSRF middleware $entry and every class it extends, nearest first: the classes an exclusion
     * may name to remove it. An application class is read from its file under app/, following
     * the App namespace; one whose file cannot be read is assumed to extend the framework's
     * VerifyCsrfToken, as Laravel's stubs do, while one read without an extends clause extends
     * nothing an exclusion may name. Laravel 13 derives VerifyCsrfToken and
     * ValidateCsrfToken from PreventRequestForgery; earlier versions derive ValidateCsrfToken
     * from VerifyCsrfToken. An entry with :parameters is only itself: Router::resolveMiddleware()
     * drops it for an exclusion of the same string, as 'Class:params' is not a class to subclass.
     * A group entry's empty or '0' parameters are dropped before it gets here (see groupEntry()).
     *
     * @return list<string>
     */
    private function csrfAncestors(string $entry): array
    {
        $framework = 'Illuminate\\Foundation\\Http\\Middleware\\';
        $ancestors = [];
        $class = ltrim($entry, '\\');

        if (str_contains($class, ':')) {
            return [$class];
        }

        // A few levels of application subclasses, then the framework hierarchy, whose names PHP
        // matches case-insensitively, so a parent written in lowercase is the framework class
        for ($depth = 0; $depth < 5 && ! str_starts_with(strtolower($class), 'illuminate\\'); $depth++) {
            $ancestors[] = $class;
            $parent = $this->applicationParent($class);
            if ($parent === false) {
                return $ancestors;
            }
            $class = $parent !== null ? ltrim($parent, '\\') : self::FRAMEWORK_VERIFY_CSRF;
        }
        foreach (self::CSRF_MIDDLEWARE as $name) {
            if (strcasecmp($class, $framework.$name) === 0) {
                $class = $framework.$name;
            }
        }
        $ancestors[] = $class;

        $base = $this->isLaravel13OrNewer() ? $framework.'PreventRequestForgery' : self::FRAMEWORK_VERIFY_CSRF;
        if (str_starts_with($class, $framework) && $class !== $base && $this->csrfMiddlewareIn($class) !== null) {
            $ancestors[] = $base;
        }

        return $ancestors;
    }

    /**
     * The class an App-namespaced class extends, read from its file under app/, false when the
     * file declares the class without an extends clause, or null when the class is not under App
     * or its file is missing, does not parse or does not declare it.
     */
    private function applicationParent(string $class): string|false|null
    {
        if (! str_starts_with($class, 'App\\')) {
            return null;
        }

        $segments = explode('\\', substr($class, 4));
        $path = $this->buildPath('app', ...$segments).'.php';
        if (! file_exists($path)) {
            return null;
        }

        $short = $segments[count($segments) - 1];
        foreach ($this->parser->findNodes($this->resolveNamesForMatching($this->parser->parseFile($path)), Stmt\Class_::class) as $node) {
            if ($node instanceof Stmt\Class_ && $node->name?->toString() === $short) {
                if ($node->extends === null) {
                    return false;
                }

                $resolved = $node->extends->getAttribute('resolvedName');

                return ($resolved instanceof Name ? $resolved : $node->extends)->toString();
            }
        }

        return null;
    }

    /**
     * Get all Blade template files.
     *
     * @return list<string>
     */
    private function getBladeFiles(): array
    {
        $files = [];

        foreach ($this->getFilesToAnalyze() as $file) {
            // A .blade.php file reports its extension as php, so the inherited
            // shouldAnalyzeFile() accepts it and applies excluded_paths.
            if (str_ends_with($file->getFilename(), '.blade.php') && $this->shouldAnalyzeFile($file)) {
                $files[] = $file->getPathname();
            }
        }

        return $files;
    }

    /**
     * Get all JavaScript files.
     *
     * @return list<string>
     */
    private function getJavaScriptFiles(): array
    {
        $files = [];

        foreach ($this->getFilesToAnalyze() as $file) {
            if ($file->getExtension() === 'js' && ! $this->isExcluded($file->getPathname())) {
                $files[] = $file->getPathname();
            }
        }

        return $files;
    }

    /**
     * Whether excluded_paths covers a file the inherited shouldAnalyzeFile() cannot judge.
     *
     * shouldAnalyzeFile() answers false for anything that is not PHP, so a JavaScript
     * file has to be tested against the patterns here. This follows the same rule:
     * patterns are written relative to the base path ('resources/js/vendor/*'), and the
     * absolute pathname is also tried, for patterns written against it.
     *
     * Widening shouldAnalyzeFile() to accept JavaScript instead would leak .js files into
     * getPhpFiles(), and from there into the route file scan.
     */
    private function isExcluded(string $path): bool
    {
        $relativePath = ltrim($this->getRelativePath($path), '/');

        foreach ($this->excludePatterns as $pattern) {
            if ($this->matchesPattern($relativePath, $pattern) || $this->matchesPattern($path, $pattern)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Get route files.
     *
     * @return array<int, string>
     */
    private function getRouteFiles(): array
    {
        return array_filter(
            $this->getPhpFiles(),
            // The project-relative path, so a checkout under a routes directory does not
            // make every PHP file in it a route file
            fn (string $f) => str_contains($this->projectPath($f), '/routes/')
        );
    }
}
