<?php

declare(strict_types=1);

namespace ShieldCI\Analyzers\BestPractices;

use Illuminate\Contracts\Config\Repository as Config;
use PhpParser\Node;
use PhpParser\NodeTraverser;
use PhpParser\NodeVisitorAbstract;
use ShieldCI\AnalyzersCore\Abstracts\AbstractFileAnalyzer;
use ShieldCI\AnalyzersCore\Contracts\ParserInterface;
use ShieldCI\AnalyzersCore\Contracts\ResultInterface;
use ShieldCI\AnalyzersCore\Enums\Category;
use ShieldCI\AnalyzersCore\Enums\Severity;
use ShieldCI\AnalyzersCore\ValueObjects\AnalyzerMetadata;
use ShieldCI\Concerns\ClassifiesFiles;
use ShieldCI\Concerns\IdentifiesNonQueryClasses;
use ShieldCI\Concerns\NamesDeclarations;
use ShieldCI\Concerns\ReadsClassDeclarations;
use ShieldCI\Concerns\ReadsConfigArrays;
use ShieldCI\Concerns\TracksImportedNames;
use ShieldCI\Support\ClassHierarchyIndex;

/**
 * Detects multiple database write operations without transactions.
 *
 * Checks for:
 * - 2+ write operations (create, update, delete, save) in method
 * - No DB::transaction() wrapper
 * - Risk of partial data updates on failure
 */
class MissingDatabaseTransactionsAnalyzer extends AbstractFileAnalyzer
{
    use ClassifiesFiles;
    use ReadsConfigArrays;

    /**
     * Minimum number of writes that require full transactional atomicity.
     */
    public const DEFAULT_THRESHOLD = 2;

    private int $threshold;

    public function __construct(
        private ParserInterface $parser,
        private Config $config
    ) {}

    protected function metadata(): AnalyzerMetadata
    {
        return new AnalyzerMetadata(
            id: 'missing-database-transactions',
            name: 'Missing Database Transactions Analyzer',
            description: 'Detects multiple database write operations without transaction protection',
            category: Category::BestPractices,
            severity: Severity::High,
            tags: ['laravel', 'database', 'transactions', 'data-integrity', 'acid'],
            timeToFix: 25
        );
    }

    protected function runAnalysis(): ResultInterface
    {
        // Load configuration from config file (best-practices.missing-database-transactions)
        $analyzerConfig = $this->config->get('shieldci.analyzers.best-practices.missing-database-transactions', []);

        $this->threshold = $this->configInt($analyzerConfig, 'threshold', self::DEFAULT_THRESHOLD);

        $issues = [];

        $phpFiles = $this->getPhpFiles();

        // Phase 0: index every class-like declaration in the project, so that the pass
        // below can ask about declarations it is not itself looking at.
        //
        // Every file is indexed, and each declaration is marked with whether the pass below
        // would judge the file it came from. The index answers in two directions and they
        // want different things of that mark. What a declaration inherits is a property of
        // the language rather than of where its parent was written, so the walk outwards
        // reads every file; skipping any would withdraw a client from production code that
        // extends a parent declared in a skipped directory, such as an abstract gateway
        // under database/factories/. The walk inwards lets one file decide whether another
        // is reported, so there a declaration the pass refuses to judge must not speak:
        // otherwise a test double or a seeder settles a finding against the production
        // class it extends, and adding or renaming one moves findings no production edit
        // touched. So the mark narrows descendantsOf() and nothing else; ancestorsOf()
        // answers over every file.
        $classScanner = new PropertyTypeScanner;
        foreach ($phpFiles as $file) {
            $classScanner->indexing(judged: ! $this->isTestFile($file) && ! $this->isDevelopmentFile($file));

            try {
                $ast = $this->parser->parseFile($file);
                if (empty($ast)) {
                    continue;
                }
                $indexTraverser = new NodeTraverser;
                $indexTraverser->addVisitor($classScanner);
                $indexTraverser->traverse($ast);
            } catch (\Throwable) {
                continue;
            }
        }

        foreach ($phpFiles as $file) {
            // Skip test and development files
            if ($this->isTestFile($file) || $this->isDevelopmentFile($file)) {
                continue;
            }

            try {
                $ast = $this->parser->parseFile($file);
                if (empty($ast)) {
                    continue;
                }

                $scanner = new TransactionDelegatedMethodScanner;
                $preScanTraverser = new NodeTraverser;
                $preScanTraverser->addVisitor($scanner);
                $preScanTraverser->traverse($ast);

                $visitor = new TransactionVisitor(
                    $this->threshold,
                    $scanner->getDelegatedMethods(),
                    $classScanner,
                    $classScanner->hierarchy(),
                );
                $traverser = new NodeTraverser;
                $traverser->addVisitor($visitor);
                $traverser->traverse($ast);

                foreach ($visitor->getIssues() as $issue) {
                    $issues[] = $this->createIssueWithSnippet(
                        message: $issue['message'],
                        filePath: $file,
                        lineNumber: $issue['line'],
                        severity: $issue['severity'],
                        recommendation: $issue['recommendation'],
                    );
                }
            } catch (\Throwable $e) {
                // Skip files with parse errors
                continue;
            }
        }

        if (empty($issues)) {
            return $this->passed('All multiple write operations are properly wrapped in transactions');
        }

        return $this->resultBySeverity(
            sprintf('Found %d location(s) with multiple writes missing transaction protection', count($issues)),
            $issues
        );
    }
}

/**
 * Visitor to detect missing transactions.
 *
 * @phpstan-type IfElseFrame array{pos: int, elsePos: int, inElse: bool, ifWrites: int, elseWrites: int, ifLines: list<int>, elseLines: list<int>}
 * @phpstan-type ScopeCounters array{
 *   writeOperations: int,
 *   writeOperationsInTransaction: int,
 *   unprotectedWriteLines: list<int>,
 *   isolatedWrites: int,
 *   earlyExitIfDepth: int,
 *   earlyExitIfPositions: array<int, true>,
 *   guardClauseElsePositions: array<int, true>,
 *   ifElseBranchStack: list<IfElseFrame>,
 *   maxClosureWrites: int,
 *   maxClosureUnprotected: int,
 *   maxClosureLines: list<int>,
 *   maxClosureLine: int,
 *   nonDbVariables: array<string, true>
 * }
 * @phpstan-type MethodScopeFrame array{
 *   counters: ScopeCounters,
 *   currentMethodName: string|null,
 *   methodStartLine: int,
 *   transactionDepth: int,
 *   manualTransactionDepth: int,
 *   transactionClosurePositions: array<int, true>,
 *   closureScopeStack: list<ScopeCounters>
 * }
 */
class TransactionVisitor extends NodeVisitorAbstract
{
    use IdentifiesNonQueryClasses;
    use NamesDeclarations;
    use ReadsClassDeclarations;
    use TracksImportedNames;

    /**
     * The database facade, as a candidate list so that classMatches() judges it the way it
     * judges every other class here: an import, an alias and a fully qualified spelling all
     * name it, and `DB` written inside a namespace that does not import it does not.
     */
    private const DB_FACADE = ['Illuminate\\Support\\Facades\\DB'];

    /**
     * The facades whose write-looking methods never reach the database, as fully qualified
     * names. Read by the static-call path, the chain path and the receiver-marking path
     * alike, all three through classMatches(), so an application model named Session or
     * Queue cannot borrow the exemption on any of them. On the marking path that would be
     * the most expensive, because marking a variable suppresses every later write on it.
     *
     * @var array<int, string>
     */
    private const NON_DB_FACADE_FQNS = [
        'Illuminate\Support\Facades\Cache',
        'Illuminate\Support\Facades\Redis',
        'Illuminate\Support\Facades\RateLimiter',
        'Illuminate\Support\Facades\Session',
        'Illuminate\Support\Facades\Storage',
        'Illuminate\Support\Facades\Queue',
    ];

    /**
     * The same six services in their injected-contract spelling. A property declared as
     * one of these holds a cache, filesystem, queue, session or Redis client, so its
     * delete()/save()/update() never reaches the database.
     *
     * Deliberately an explicit list rather than "does not extend Eloquent\Model": an
     * injected repository or service wrapping several writes does not extend Model
     * either, and those are exactly what this rule is meant to catch.
     *
     * @var array<string>
     */
    private const NON_DB_CLIENT_TYPES = [
        'Psr\SimpleCache\CacheInterface',
        'Psr\Cache\CacheItemPoolInterface',
        'Illuminate\Contracts\Cache\Repository',
        'Illuminate\Contracts\Cache\Factory',
        'Illuminate\Contracts\Filesystem\Filesystem',
        'Illuminate\Contracts\Filesystem\Cloud',
        'Illuminate\Contracts\Filesystem\Factory',
        'Illuminate\Filesystem\Filesystem',
        // What Storage::disk() actually hands back, so a property typed at the concrete
        // return type is covered as well as one typed at the contract.
        'Illuminate\Filesystem\FilesystemAdapter',
        'Illuminate\Contracts\Queue\Queue',
        'Illuminate\Contracts\Queue\Factory',
        'Illuminate\Contracts\Queue\Job',
        'Illuminate\Contracts\Session\Session',
        'Illuminate\Session\Store',
        'Illuminate\Contracts\Redis\Factory',
        'Illuminate\Redis\Connections\Connection',
        'Illuminate\Cache\RateLimiter',
        'Predis\Client',
        'Redis',
    ];

    /** @var array<int, array{message: string, line: int, severity: Severity, recommendation: string, code: string|null}> */
    private array $issues = [];

    private ?string $currentMethodName = null;

    private ?string $currentClassName = null;

    private int $writeOperations = 0;

    private int $writeOperationsInTransaction = 0;

    private int $methodStartLine = 0;

    /** @var list<int> */
    private array $unprotectedWriteLines = [];

    private int $transactionDepth = 0;

    private int $manualTransactionDepth = 0;

    private int $isolatedWrites = 0;

    private int $earlyExitIfDepth = 0;

    /**
     * Heaviest sibling-closure contribution for the current scope. Independent
     * callback closures (e.g. Filament ->action(fn...)) are mutually-exclusive
     * dispatch paths that never co-execute, so — like if/else branches — only the
     * heaviest one counts toward the enclosing scope, not the sum of all of them.
     */
    private int $maxClosureWrites = 0;

    private int $maxClosureUnprotected = 0;

    /** @var list<int> Unprotected write lines of the heaviest sibling closure. */
    private array $maxClosureLines = [];

    /** Declaration line of the heaviest sibling closure, used to locate the issue. */
    private int $maxClosureLine = 0;

    /**
     * Stack of saved parent-scope counters while traversing a callback closure.
     * Each callback closure is its own write-counting unit; on entry we snapshot
     * and reset the counters, on exit we restore them and fold the closure in as a
     * sibling (max), never summing across siblings.
     *
     * @var list<ScopeCounters>
     */
    private array $closureScopeStack = [];

    /**
     * Track file positions of closures passed directly to DB::transaction().
     *
     * @var array<int, true>
     */
    private array $transactionClosurePositions = [];

    /**
     * Track file start positions of guard-clause if-blocks.
     *
     * @var array<int, true>
     */
    private array $earlyExitIfPositions = [];

    /**
     * Track file start positions of else-blocks that belong to a guard-clause if.
     * Writes inside these elses are in the main flow (the if-body terminated early).
     *
     * @var array<int, true>
     */
    private array $guardClauseElsePositions = [];

    /**
     * Stack for tracking plain if/else branches (no elseif, if-body does not terminate).
     * Because only one branch executes per request, we count only the heavier branch
     * (max write count) toward the threshold rather than summing both branches.
     *
     * Each frame:
     *   pos        — file start position of the If_ node
     *   elsePos    — file start position of the Else_ node
     *   inElse     — whether we are currently traversing the else-body
     *   ifWrites   — total write count in the if-body (protected + unprotected)
     *   elseWrites — total write count in the else-body
     *   ifLines    — unprotected write lines in the if-body
     *   elseLines  — unprotected write lines in the else-body
     *
     * @var list<IfElseFrame>
     */
    private array $ifElseBranchStack = [];

    /**
     * Variables holding a non-database facade, e.g. $disk = Storage::disk('s3').
     * Writes on such a receiver are filesystem/cache/queue calls, not database writes.
     *
     * @var array<string, true>
     */
    private array $nonDbVariables = [];

    /**
     * Declared type of each property of the current class, keyed by property name.
     * Covers plain declarations and constructor-promoted parameters alike.
     *
     * @var array<string, string>
     */
    private array $propertyTypes = [];

    /**
     * Saved property maps of enclosing class-like declarations, pushed on the way in and
     * popped on the way out so that a nested declaration cannot leave the outer map
     * behind. Without it an anonymous class inside a method hands back the very false
     * positive this suppression exists to remove.
     *
     * @var array<int, array<string, string>>
     */
    private array $propertyTypeStack = [];

    /**
     * Saved names of enclosing classes, popped in step with $propertyTypeStack so that
     * an anonymous class no longer leaves the enclosing method reported as "Unknown".
     *
     * @var array<int, string|null>
     */
    private array $classNameStack = [];

    /**
     * Saved method scopes, pushed on entering a method and popped on leaving it. A method
     * body can declare a class of its own, whose methods are entered like any other; without
     * this the inner method's tally would be handed to the enclosing method, which then
     * reports writes it never performs under a name it does not have.
     *
     * A frame is the shared counters plus the handful of fields only a method scope carries.
     * The counters are named once each in snapshotCounters(), restoreCounters() and
     * zeroCounters(), so a new counter cannot be added to a method scope and missed in a
     * closure scope, which is the half the two used to be able to disagree on.
     *
     * @var list<MethodScopeFrame>
     */
    private array $methodScopeStack = [];

    /**
     * @param  array<int, true>  $transactionDelegatedMethods  file positions of the delegated methods
     */
    public function __construct(
        private int $threshold,
        private array $transactionDelegatedMethods,
        private PropertyTypeScanner $classes,
        private ClassHierarchyIndex $hierarchy,
    ) {}

    public function enterNode(Node $node): ?Node
    {
        // Before anything reads a class name: the table then holds the imports the walk has
        // reached, which is the set PHP applies at this point in the file.
        $this->trackImports($node);

        // Track the current class-like declaration. A trait declares properties the same
        // way a class does and its methods are visited without any Stmt\Class_ ever being
        // entered, so it has to be handled here too or an injected cache client in a trait
        // inherits whatever map a previously visited class left behind.
        //
        // Pushed rather than assigned: an anonymous class declared inside a method is a
        // Stmt\Class_ like any other, and would otherwise take the enclosing class's
        // property map with it for the rest of the method.
        if ($node instanceof Node\Stmt\ClassLike) {
            $this->classNameStack[] = $this->currentClassName;
            $this->propertyTypeStack[] = $this->propertyTypes;
            // An anonymous class borrows its parent's name the way PHP spells it, resolved
            // against the imports, so the subject matches a stack trace.
            $this->currentClassName = $this->declarationName($node, $this->currentClassName, $this->resolvedClassFqn(...));
            // Own declarations first: array + array keeps the left-hand entry, so a
            // property the class redeclares wins over the one it would have inherited,
            // and what a declaration drawing from this one says is the last resort.
            // Own properties are read from the node, and the inherited half is seeded
            // from it too, because an anonymous class has no name for PropertyTypeScanner
            // to have filed it under.
            $this->propertyTypes = $this->declaredPropertyTypes($node)
                + $this->inheritedTypesFor($node)
                + $this->descendantClientTypes($node);
        }

        // Track current method
        if ($node instanceof Node\Stmt\ClassMethod) {
            $this->pushMethodScope($node);
        }

        // Remember variables holding a non-database facade ($disk = Storage::disk('s3')).
        // Any other assignment drops the marker, so $user = User::find($id) stays flaggable.
        if ($node instanceof Node\Expr\Assign
            && $node->var instanceof Node\Expr\Variable
            && is_string($node->var->name)
        ) {
            if ($this->isNonDbFacadeRooted($node->expr)) {
                $this->nonDbVariables[$node->var->name] = true;
            } else {
                unset($this->nonDbVariables[$node->var->name]);
            }
        }

        // Check for DB::transaction or DB::beginTransaction, in either the direct static
        // spelling or the connection-scoped one (DB::connection('tenant')->transaction()).
        if ($node instanceof Node\Expr\StaticCall || $node instanceof Node\Expr\MethodCall) {
            if ($this->isTransactionCall($node)) {
                // If it's beginTransaction, mark that we're in a manual transaction
                // (it's typically called before a try block)
                if ($node->name instanceof Node\Identifier) {
                    $methodName = $node->name->toString();
                    if ($methodName === 'beginTransaction') {
                        $this->manualTransactionDepth++;
                    } elseif ($methodName === 'transaction' && ! empty($node->args)) {
                        // Track the closure passed to DB::transaction()
                        $firstArgNode = $node->args[0];
                        $firstArg = $firstArgNode instanceof Node\Arg ? $firstArgNode->value : null;
                        if ($firstArg instanceof Node\Expr\Closure || $firstArg instanceof Node\Expr\ArrowFunction) {
                            $this->transactionClosurePositions[$firstArg->getStartFilePos()] = true;
                        }
                    }
                }
            }

            // Check for transaction end (commit/rollBack)
            if ($this->isTransactionEndCall($node)) {
                if ($this->manualTransactionDepth > 0) {
                    $this->manualTransactionDepth--;
                }
            }
        }

        // Track entering a closure. A closure passed directly to DB::transaction()
        // marks protection (transactionDepth). Any other callback closure is an
        // independent execution unit (e.g. a Filament ->action(fn...) handler that
        // fires on a separate request) and gets its own write-counting scope.
        if ($node instanceof Node\Expr\Closure || $node instanceof Node\Expr\ArrowFunction) {
            $pos = $node->getStartFilePos();
            if (isset($this->transactionClosurePositions[$pos])) {
                $this->transactionDepth++;
            } else {
                $this->pushClosureScope($node);
            }
        }

        // Track guard clause if-blocks (early-exit ifs — if-body always terminates)
        if ($node instanceof Node\Stmt\If_ && $this->isGuardClauseIf($node)) {
            $this->earlyExitIfPositions[$node->getStartFilePos()] = true;
            $this->earlyExitIfDepth++;
            // If there is an else, writes inside it are in the main flow (not isolated),
            // so we record it to temporarily reduce depth when we enter that else.
            if ($node->else !== null) {
                $this->guardClauseElsePositions[$node->else->getStartFilePos()] = true;
            }
        }

        // When entering an else that belongs to a guard-clause if: temporarily reduce depth
        // so that writes inside the else are counted as main-flow writes.
        if ($node instanceof Node\Stmt\Else_) {
            $pos = $node->getStartFilePos();
            if (isset($this->guardClauseElsePositions[$pos])) {
                $this->earlyExitIfDepth--;
            }
        }

        // Track plain if/else branches (if-body does not terminate, has no elseif).
        // Only push when outside a guard clause, transaction, and other tracked branch so
        // that the simpler existing mechanisms handle those cases without interference.
        if (
            $node instanceof Node\Stmt\If_
            && ! $this->isGuardClauseIf($node)
            && $node->else !== null
            && empty($node->elseifs)
            && $this->earlyExitIfDepth === 0
            && $this->transactionDepth === 0
            && $this->manualTransactionDepth === 0
        ) {
            $this->ifElseBranchStack[] = [
                'pos' => $node->getStartFilePos(),
                'elsePos' => $node->else->getStartFilePos(),
                'inElse' => false,
                'ifWrites' => 0,
                'elseWrites' => 0,
                'ifLines' => [],
                'elseLines' => [],
            ];
        }

        // When entering the else-body of a tracked if/else: switch the active branch.
        if ($node instanceof Node\Stmt\Else_ && $this->ifElseBranchStack !== []) {
            $lastIdx = count($this->ifElseBranchStack) - 1;
            if ($this->ifElseBranchStack[$lastIdx]['elsePos'] === $node->getStartFilePos()) {
                $this->ifElseBranchStack[$lastIdx]['inElse'] = true;
            }
        }

        // Detect write operations
        if ($this->isWriteOperation($node)) {
            if ($this->transactionDepth > 0 || $this->manualTransactionDepth > 0) {
                // Protected write. Always tally in writeOperationsInTransaction.
                // If inside a tracked if/else branch, defer the writeOperations increment
                // to frame-pop so only the heavier branch counts; otherwise count now.
                $this->writeOperationsInTransaction++;
                if ($this->ifElseBranchStack !== []) {
                    $lastIdx = count($this->ifElseBranchStack) - 1;
                    if ($this->ifElseBranchStack[$lastIdx]['inElse']) {
                        $this->ifElseBranchStack[$lastIdx]['elseWrites']++;
                    } else {
                        $this->ifElseBranchStack[$lastIdx]['ifWrites']++;
                    }
                } else {
                    $this->writeOperations++;
                }
            } elseif ($this->earlyExitIfDepth > 0) {
                // Inside a guard-clause if-body: isolated from all subsequent writes.
                $this->writeOperations++;
                $this->isolatedWrites++;
            } elseif ($this->ifElseBranchStack !== []) {
                // Unprotected write inside a tracked if/else branch: defer accounting.
                $lastIdx = count($this->ifElseBranchStack) - 1;
                if ($this->ifElseBranchStack[$lastIdx]['inElse']) {
                    $this->ifElseBranchStack[$lastIdx]['elseWrites']++;
                    $this->ifElseBranchStack[$lastIdx]['elseLines'][] = $node->getLine();
                } else {
                    $this->ifElseBranchStack[$lastIdx]['ifWrites']++;
                    $this->ifElseBranchStack[$lastIdx]['ifLines'][] = $node->getLine();
                }
            } else {
                // Normal unprotected main-flow write.
                $this->writeOperations++;
                $this->unprotectedWriteLines[] = $node->getLine();
            }
        }

        return null;
    }

    public function leaveNode(Node $node): ?Node
    {
        // Restore the enclosing declaration's context on the way out. Must mirror the
        // ClassLike push in enterNode() exactly, or the stacks drift apart.
        if ($node instanceof Node\Stmt\ClassLike) {
            $this->propertyTypes = array_pop($this->propertyTypeStack) ?? [];
            $this->currentClassName = array_pop($this->classNameStack);
        }

        // Track leaving a closure: decrement transaction depth for a DB::transaction()
        // closure, otherwise fold the independent callback closure back into its
        // parent scope as a sibling (max, not sum).
        if ($node instanceof Node\Expr\Closure || $node instanceof Node\Expr\ArrowFunction) {
            $pos = $node->getStartFilePos();
            if (isset($this->transactionClosurePositions[$pos])) {
                if ($this->transactionDepth > 0) {
                    $this->transactionDepth--;
                }
            } else {
                $this->popClosureScope($node);
            }
        }

        // Decrement guard clause depth when leaving an early-exit if-block
        if ($node instanceof Node\Stmt\If_) {
            $pos = $node->getStartFilePos();
            if (isset($this->earlyExitIfPositions[$pos])) {
                $this->earlyExitIfDepth--;
                unset($this->earlyExitIfPositions[$pos]);
            }
        }

        // Pop a plain if/else frame on leaving its If_ node. Commit only the heavier branch
        // (by write count) to the parent frame or the main-flow counters, discarding the
        // writes of the lighter branch that can never co-execute on the same request.
        if ($node instanceof Node\Stmt\If_ && $this->ifElseBranchStack !== []) {
            $lastIdx = count($this->ifElseBranchStack) - 1;
            if ($this->ifElseBranchStack[$lastIdx]['pos'] === $node->getStartFilePos()) {
                $frame = $this->ifElseBranchStack[$lastIdx];
                array_pop($this->ifElseBranchStack);

                $effectiveWrites = max($frame['ifWrites'], $frame['elseWrites']);
                // Use the heavier branch's unprotected lines for the recommendation.
                $effectiveLines = $frame['ifWrites'] >= $frame['elseWrites']
                    ? $frame['ifLines']
                    : $frame['elseLines'];

                if ($this->ifElseBranchStack !== []) {
                    // Nested inside another tracked branch: propagate into that branch.
                    $parentIdx = count($this->ifElseBranchStack) - 1;
                    if ($this->ifElseBranchStack[$parentIdx]['inElse']) {
                        $this->ifElseBranchStack[$parentIdx]['elseWrites'] += $effectiveWrites;
                        $this->ifElseBranchStack[$parentIdx]['elseLines'] = array_merge(
                            $this->ifElseBranchStack[$parentIdx]['elseLines'],
                            $effectiveLines
                        );
                    } else {
                        $this->ifElseBranchStack[$parentIdx]['ifWrites'] += $effectiveWrites;
                        $this->ifElseBranchStack[$parentIdx]['ifLines'] = array_merge(
                            $this->ifElseBranchStack[$parentIdx]['ifLines'],
                            $effectiveLines
                        );
                    }
                } else {
                    // Top-level: commit to main-flow counters.
                    $this->writeOperations += $effectiveWrites;
                    $this->unprotectedWriteLines = array_merge(
                        $this->unprotectedWriteLines,
                        $effectiveLines
                    );
                }
            }
        }

        // Restore depth when leaving the else of a guard-clause if
        if ($node instanceof Node\Stmt\Else_) {
            $pos = $node->getStartFilePos();
            if (isset($this->guardClauseElsePositions[$pos])) {
                $this->earlyExitIfDepth++;
                unset($this->guardClauseElsePositions[$pos]);
            }
        }

        // When leaving a method, check if we need transactions
        if ($node instanceof Node\Stmt\ClassMethod) {
            // Isolated writes are in guard clauses (early-exit branches) that can never
            // co-execute with writes in the main flow, so exclude them from the threshold.
            $mainFlowWrites = $this->writeOperations - $this->isolatedWrites;
            $mainFlowUnprotected = $mainFlowWrites - $this->writeOperationsInTransaction;

            // Fold in the heaviest sibling callback closure. Main-flow writes co-execute
            // with whichever single callback fires, so we add the heaviest closure's
            // counts; sibling closures never co-execute with each other, so they are
            // not summed (only the max is kept).
            $effectiveWrites = $mainFlowWrites + $this->maxClosureWrites;
            $effectiveUnprotected = $mainFlowUnprotected + $this->maxClosureUnprotected;

            // An issue only when some effective write is unprotected and the method carries
            // at least the threshold number of writes.
            if ($effectiveUnprotected > 0 && $effectiveWrites >= $this->threshold) {
                // When every unprotected write lives inside a callback closure (the
                // method's own body has none), attribute the issue to that closure's
                // location instead of the method declaration. Otherwise a long Filament
                // table()/form() would be reported at its signature line, far from the
                // offending callback (e.g. an ->action(fn ...) handler).
                $closureDriven = $mainFlowUnprotected <= 0 && $this->maxClosureLine > 0;

                $subject = $closureDriven
                    ? sprintf('Closure in "%s::%s()"', $this->currentClassName ?? 'Unknown', $this->currentMethodName ?? 'unknown')
                    : sprintf('Method "%s::%s()"', $this->currentClassName ?? 'Unknown', $this->currentMethodName ?? 'unknown');

                $this->issues[] = [
                    'message' => sprintf(
                        '%s has %d database write operation(s) outside transaction protection',
                        $subject,
                        $effectiveUnprotected
                    ),
                    'line' => $closureDriven ? $this->maxClosureLine : $this->methodStartLine,
                    'severity' => Severity::High,
                    'recommendation' => sprintf(
                        'Wrap all related write operations in a database transaction to ensure atomicity. '.
                        'Unprotected write operations at lines: %s',
                        implode(', ', array_merge($this->unprotectedWriteLines, $this->maxClosureLines))
                    ),
                    'code' => null,
                ];
            }

            $this->popMethodScope();
        }

        return null;
    }

    /**
     * Snapshot the enclosing method's scope and start a fresh one for this method.
     * A class declared inside a method body brings methods of its own, and each of
     * them is a counting unit in its own right.
     */
    private function pushMethodScope(Node\Stmt\ClassMethod $node): void
    {
        $this->methodScopeStack[] = [
            'counters' => $this->snapshotCounters(),
            'currentMethodName' => $this->currentMethodName,
            'methodStartLine' => $this->methodStartLine,
            'transactionDepth' => $this->transactionDepth,
            'manualTransactionDepth' => $this->manualTransactionDepth,
            'transactionClosurePositions' => $this->transactionClosurePositions,
            'closureScopeStack' => $this->closureScopeStack,
        ];

        $this->restoreCounters($this->zeroCounters());

        $this->currentMethodName = $node->name->toString();
        $this->methodStartLine = $node->getStartLine();
        // Start inside a virtual transaction if this method is exclusively called
        // from within DB::transaction() closures (determined by the pre-scan, which
        // identifies a method by where its declaration starts, not by its name).
        $this->transactionDepth = isset($this->transactionDelegatedMethods[$node->getStartFilePos()]) ? 1 : 0;
        $this->manualTransactionDepth = 0;
        $this->transactionClosurePositions = [];
        $this->closureScopeStack = [];
    }

    /**
     * The counters a method scope and a closure scope both carry, as they stand now.
     *
     * @return ScopeCounters
     */
    private function snapshotCounters(): array
    {
        return [
            'writeOperations' => $this->writeOperations,
            'writeOperationsInTransaction' => $this->writeOperationsInTransaction,
            'unprotectedWriteLines' => $this->unprotectedWriteLines,
            'isolatedWrites' => $this->isolatedWrites,
            'earlyExitIfDepth' => $this->earlyExitIfDepth,
            'earlyExitIfPositions' => $this->earlyExitIfPositions,
            'guardClauseElsePositions' => $this->guardClauseElsePositions,
            'ifElseBranchStack' => $this->ifElseBranchStack,
            'maxClosureWrites' => $this->maxClosureWrites,
            'maxClosureUnprotected' => $this->maxClosureUnprotected,
            'maxClosureLines' => $this->maxClosureLines,
            'maxClosureLine' => $this->maxClosureLine,
            'nonDbVariables' => $this->nonDbVariables,
        ];
    }

    /**
     * @param  ScopeCounters  $counters
     */
    private function restoreCounters(array $counters): void
    {
        $this->writeOperations = $counters['writeOperations'];
        $this->writeOperationsInTransaction = $counters['writeOperationsInTransaction'];
        $this->unprotectedWriteLines = $counters['unprotectedWriteLines'];
        $this->isolatedWrites = $counters['isolatedWrites'];
        $this->earlyExitIfDepth = $counters['earlyExitIfDepth'];
        $this->earlyExitIfPositions = $counters['earlyExitIfPositions'];
        $this->guardClauseElsePositions = $counters['guardClauseElsePositions'];
        $this->ifElseBranchStack = $counters['ifElseBranchStack'];
        $this->maxClosureWrites = $counters['maxClosureWrites'];
        $this->maxClosureUnprotected = $counters['maxClosureUnprotected'];
        $this->maxClosureLines = $counters['maxClosureLines'];
        $this->maxClosureLine = $counters['maxClosureLine'];
        $this->nonDbVariables = $counters['nonDbVariables'];
    }

    /**
     * What a scope counts before it has counted anything.
     *
     * @return ScopeCounters
     */
    private function zeroCounters(): array
    {
        return [
            'writeOperations' => 0,
            'writeOperationsInTransaction' => 0,
            'unprotectedWriteLines' => [],
            'isolatedWrites' => 0,
            'earlyExitIfDepth' => 0,
            'earlyExitIfPositions' => [],
            'guardClauseElsePositions' => [],
            'ifElseBranchStack' => [],
            'maxClosureWrites' => 0,
            'maxClosureUnprotected' => 0,
            'maxClosureLines' => [],
            'maxClosureLine' => 0,
            'nonDbVariables' => [],
        ];
    }

    /**
     * Hand the enclosing method back the scope it had before this one was entered.
     * Nothing is folded outward: sibling methods are separate units already, and a
     * method of a nested class is no different.
     */
    private function popMethodScope(): void
    {
        $frame = array_pop($this->methodScopeStack);

        $this->restoreCounters($frame['counters'] ?? $this->zeroCounters());

        $this->currentMethodName = $frame['currentMethodName'] ?? null;
        $this->methodStartLine = $frame['methodStartLine'] ?? 0;
        $this->transactionDepth = $frame['transactionDepth'] ?? 0;
        $this->manualTransactionDepth = $frame['manualTransactionDepth'] ?? 0;
        $this->transactionClosurePositions = $frame['transactionClosurePositions'] ?? [];
        $this->closureScopeStack = $frame['closureScopeStack'] ?? [];
    }

    /**
     * Snapshot the current scope's write counters and reset them so the callback
     * closure body is counted as its own independent unit. Transaction depth is
     * intentionally inherited, so a synchronous closure inside DB::transaction()
     * remains protected.
     */
    private function pushClosureScope(Node\Expr\Closure|Node\Expr\ArrowFunction $closure): void
    {
        $this->closureScopeStack[] = $this->snapshotCounters();

        // Every counter starts at zero except the facade markers, which the closure keeps:
        // a marker reached by `use ($disk)` really is looking at the enclosing handle. That
        // one exception is the whole difference between a closure scope and a method scope.
        $counters = $this->zeroCounters();
        $counters['nonDbVariables'] = $this->nonDbVariables;
        $this->restoreCounters($counters);

        // A marker reached by `use ($disk)` stays, because the closure really is looking
        // at the same handle. A parameter of the same name is a different variable, so
        // its marker is dropped for the body of the closure.
        foreach ($closure->params as $param) {
            if ($param->var instanceof Node\Expr\Variable && is_string($param->var->name)) {
                unset($this->nonDbVariables[$param->var->name]);
            }
        }
    }

    /**
     * Restore the parent scope's counters and fold this closure in as a sibling:
     * its effective writes (own main flow + its own heaviest child closure)
     * contribute to the parent via max(), never summed across siblings.
     */
    private function popClosureScope(Node $closure): void
    {
        if ($this->closureScopeStack === []) {
            return;
        }

        // Effective metrics for the closure we are leaving (mirror the method check).
        $closureMainWrites = $this->writeOperations - $this->isolatedWrites;
        $closureMainUnprotected = $closureMainWrites - $this->writeOperationsInTransaction;
        $effClosureWrites = $closureMainWrites + $this->maxClosureWrites;
        $effClosureUnprotected = $closureMainUnprotected + $this->maxClosureUnprotected;
        $effClosureLines = array_merge($this->unprotectedWriteLines, $this->maxClosureLines);

        $this->restoreCounters(array_pop($this->closureScopeStack) ?? $this->zeroCounters());

        // Fold the just-left closure into the restored parent as the heaviest sibling.
        // Only closures that contain unprotected writes can add transaction risk to the
        // parent; fully-protected closures (e.g. an ->action() that wraps its writes in
        // DB::transaction()) contribute nothing. Among the unprotected siblings we keep
        // the heaviest (by write count) as a COHERENT unit — its own writes, unprotected
        // count, lines and declaration line are kept together. Metrics are never mixed
        // across siblings, which never co-execute on the same request: doing so would,
        // for example, pair a protected sibling's write count with another sibling's lone
        // unprotected write and report a phantom multi-write transaction gap.
        if ($effClosureUnprotected > 0 && $effClosureWrites > $this->maxClosureWrites) {
            $this->maxClosureWrites = $effClosureWrites;
            $this->maxClosureUnprotected = $effClosureUnprotected;
            $this->maxClosureLines = $effClosureLines;
            // Record this closure's declaration line so the issue can point at it.
            $this->maxClosureLine = $closure->getStartLine();
        }
    }

    /**
     * @return array<int, array{message: string, line: int, severity: Severity, recommendation: string, code: string|null}>
     */
    public function getIssues(): array
    {
        return $this->issues;
    }

    /**
     * Return the method name of a call made on the DB facade, in either spelling:
     * the direct static call DB::transaction(), or the connection-scoped chain
     * DB::connection('tenant')->transaction(). The latter is the only way to open a
     * transaction on a non-default connection, so it has to count as one.
     */
    private function dbFacadeMethod(Node\Expr\StaticCall|Node\Expr\MethodCall $node): ?string
    {
        if (! $node->name instanceof Node\Identifier) {
            return null;
        }

        $root = $node;
        while ($root instanceof Node\Expr\MethodCall) {
            $root = $root->var;
        }

        if (! $root instanceof Node\Expr\StaticCall || ! $root->class instanceof Node\Name) {
            return null;
        }

        return $this->classMatches($root->class, self::DB_FACADE) ? $node->name->toString() : null;
    }

    private function isTransactionCall(Node\Expr\StaticCall|Node\Expr\MethodCall $node): bool
    {
        return in_array($this->dbFacadeMethod($node), ['transaction', 'beginTransaction'], true);
    }

    /**
     * Check if the call is a transaction end (commit or rollBack).
     */
    private function isTransactionEndCall(Node\Expr\StaticCall|Node\Expr\MethodCall $node): bool
    {
        return in_array($this->dbFacadeMethod($node), ['commit', 'rollBack'], true);
    }

    /**
     * Check if a static call is on a non-database facade.
     */
    private function isNonDbFacadeCall(Node\Expr\StaticCall $node): bool
    {
        if ($node->class instanceof Node\Name) {
            return $this->classMatches($node->class, self::NON_DB_FACADE_FQNS);
        }

        return false;
    }

    /**
     * Check if a method call chain originates from a non-database facade.
     */
    private function isNonDbFacadeChain(Node\Expr\MethodCall $node): bool
    {
        $current = $node->var;

        // Walk up the chain to find the root
        while ($current instanceof Node\Expr\MethodCall) {
            $current = $current->var;
        }

        // Check if root is a static call on a non-DB facade
        if ($current instanceof Node\Expr\StaticCall && $current->class instanceof Node\Name) {
            return $this->classMatches($current->class, self::NON_DB_FACADE_FQNS);
        }

        // Two or more levels of property access (e.g. $this->stripe->customers->update())
        // indicates an external service client, not a query builder chain.
        // One level ($this->model->update()) is intentionally left flaggable.
        if (
            $current instanceof Node\Expr\PropertyFetch
            && $current->var instanceof Node\Expr\PropertyFetch
        ) {
            return true;
        }

        // A variable holding a non-database facade, e.g. $disk = Storage::disk('s3').
        if ($current instanceof Node\Expr\Variable
            && is_string($current->name)
            && isset($this->nonDbVariables[$current->name])
        ) {
            return true;
        }

        // A single level of property access is flaggable unless the property is declared
        // as a cache/filesystem/queue/session/Redis client. That keeps $this->model->update()
        // reported while $this->cache->delete() is not.
        if ($current instanceof Node\Expr\PropertyFetch
            && $current->var instanceof Node\Expr\Variable
            && $current->var->name === 'this'
            && $current->name instanceof Node\Identifier
        ) {
            $type = $this->propertyTypes[$current->name->toString()] ?? null;

            return $type !== null && in_array($type, self::NON_DB_CLIENT_TYPES, true);
        }

        return false;
    }

    /**
     * The declared property types the declaration being entered holds without declaring them
     * itself.
     *
     * Named here rather than by PropertyTypeScanner, which stopped indexing before this pass
     * began, so its import table holds whichever file it read last; the node belongs to the file
     * this visitor is walking, so this visitor is the one that can name it, and the scanner is
     * asked by name. An anonymous class has no name to ask by, and the extends clause and trait
     * uses on the node name the declarations it draws from just as well.
     *
     * @return array<string, string>
     */
    private function inheritedTypesFor(Node\Stmt\ClassLike $node): array
    {
        $fqn = $this->declarationFqn($node);

        return $fqn !== null
            ? $this->classes->inheritedPropertyTypes($fqn)
            : $this->classes->gatherFrom($this->declaredAncestorsOf($node));
    }

    /**
     * The non-database client types the declarations drawing from this one agree on, keyed by
     * property name so the receiver check above reads them like any other declared type.
     *
     * A method declared in a trait or a parent writes through a property the using or child
     * class declares, which the declaration holding the method cannot see, so those writes
     * were reported. Those declarations are not one type, so a property only counts when
     * every type any of them declares for it is a non-database client. One of them naming a
     * model leaves the property out, and the writes stay reported. Every candidate therefore
     * satisfies the check below, which is why any of them can stand for the property.
     *
     * @return array<string, string>
     */
    private function descendantClientTypes(Node\Stmt\ClassLike $node): array
    {
        $agreed = [];
        $fqn = $this->declarationFqn($node);

        // An anonymous class has no key to have been filed under and can only ever be a leaf,
        // so it supplies nothing here; that is the one asymmetry with the upward walk, which
        // does seed itself from the node for that case.
        $descendants = $fqn !== null ? $this->classes->descendantPropertyTypes($fqn) : [];

        foreach ($descendants as $property => $types) {
            if (array_diff($types, self::NON_DB_CLIENT_TYPES) === []) {
                $agreed[$property] = $types[0];
            }
        }

        return $agreed;
    }

    /**
     * True when a chain bottoms out in a static call on a non-database facade,
     * e.g. the right-hand side of $disk = Storage::disk('s3').
     *
     * Matched on the fully qualified name, not the short one. Marking a variable
     * suppresses every later write on it, so an application model named Session or
     * Queue would otherwise silence real writes that were reported before the marker
     * existed. The FQN comes from the import table this visitor fills as it walks
     * (TracksImportedNames), not from a resolving pass over the tree.
     */
    private function isNonDbFacadeRooted(Node\Expr $expr): bool
    {
        $current = $expr;

        while ($current instanceof Node\Expr\MethodCall) {
            $current = $current->var;
        }

        return $current instanceof Node\Expr\StaticCall
            && $current->class instanceof Node\Name
            && $this->isNonDbFacadeName($current->class);
    }

    /**
     * True when a class reference names one of the non-database facades, matched on the
     * fully qualified name. An unqualified single-segment name falls back to the short
     * name, which is the container alias spelling (`Storage::disk()` in a file with no
     * namespace); a resolved App\Models\Session must not borrow that exemption.
     */
    private function isNonDbFacadeName(Node\Name $class): bool
    {
        return $this->classMatches($class, self::NON_DB_FACADE_FQNS);
    }

    /**
     * Detect a fluent builder chain rooted at a `SomeComponent::make(...)` static call
     * — the universal factory convention for Filament/Livewire/Forms builders. Methods
     * such as ->toggle()/->sync() on such a chain configure UI; they are not Eloquent
     * relationship writes. A real relationship op is rooted on a model instance
     * (e.g. $user->roles()->toggle()) or a query (User::find($id)->roles()->sync()),
     * neither of which has a `make` root.
     */
    private function isFluentMakeBuilderChain(Node\Expr\MethodCall $node): bool
    {
        $current = $node->var;

        while ($current instanceof Node\Expr\MethodCall) {
            $current = $current->var;
        }

        return $current instanceof Node\Expr\StaticCall
            && $current->name instanceof Node\Identifier
            && $current->name->toString() === 'make';
    }

    private function isWriteOperation(Node $node): bool
    {
        // Static method calls
        if ($node instanceof Node\Expr\StaticCall) {
            // Skip non-database facades (Cache, Redis, etc.)
            if ($this->isNonDbFacadeCall($node)) {
                return false;
            }

            if ($node->name instanceof Node\Identifier) {
                $method = $node->name->toString();

                // First check if this is a DB class method
                if ($node->class instanceof Node\Name && $this->classMatches($node->class, self::DB_FACADE)) {
                    // Exclude transaction management methods
                    if (in_array($method, ['transaction', 'beginTransaction', 'commit', 'rollBack'], true)) {
                        return false;
                    }

                    // Check for DB facade write methods
                    $dbWriteMethods = ['insert', 'update', 'delete', 'statement'];
                    if (in_array($method, $dbWriteMethods, true)) {
                        return true;
                    }
                }

                // Check for Model static write methods
                $writeMethods = [
                    'create', 'insert', 'update', 'delete', 'forceDelete',
                    'upsert', 'updateOrInsert', 'updateOrCreate', 'firstOrCreate',
                ];
                if (in_array($method, $writeMethods, true)) {
                    if ($node->class instanceof Node\Name && ! $this->isLikelyDatabaseClass($node->class)) {
                        return false;
                    }

                    return true;
                }
            }
        }

        // Method calls: $model->save(), $model->delete(), etc.
        // Also includes query builder chained calls like DB::table()->update()
        if ($node instanceof Node\Expr\MethodCall) {
            // Skip method calls on non-database facade chains
            if ($this->isNonDbFacadeChain($node)) {
                return false;
            }

            if ($node->name instanceof Node\Identifier) {
                $method = $node->name->toString();
                $writeMethods = [
                    'save', 'delete', 'forceDelete', 'update',
                    'increment', 'decrement', 'touch',
                    'create', 'insert', 'updateOrCreate', 'firstOrCreate', 'updateOrInsert',
                    'upsert',
                    // Raw DDL/DML. DB::statement() counts as a write in the static branch
                    // above, so DB::connection('tenant')->statement() has to count here.
                    'statement',
                ];
                if (in_array($method, $writeMethods, true)) {
                    return true;
                }

                // Relationship sync/attach/detach
                $relationMethods = ['sync', 'attach', 'detach', 'toggle', 'syncWithoutDetaching'];
                if (in_array($method, $relationMethods, true)) {
                    // Skip fluent builder chains like Filament's
                    // Filter::make('x')->...->toggle(), which configure UI and are not
                    // Eloquent relationship writes.
                    if ($this->isFluentMakeBuilderChain($node)) {
                        return false;
                    }

                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Returns true if the class Name likely descends from Illuminate\Database\Eloquent\Model.
     *
     * Three-tier strategy:
     * 1. Reflection (class_exists + is_a) — accurate when the Laravel autoloader is active.
     * 2. AST parent registry — follows up to 3 levels for project-file classes.
     * 3. Namespace heuristics — fallback for test contexts where model files are not
     *    present in the scanned directory and the autoloader cannot resolve them.
     */
    private function isLikelyDatabaseClass(Node\Name $name): bool
    {
        $fqn = $this->resolvedClassFqn($name);

        if (! str_contains($fqn, '\\')) {
            return true; // Unnamespaced class — conservative
        }

        $eloquentBase = 'Illuminate\\Database\\Eloquent\\Model';

        // Tier 1: reflection covers the full hierarchy in one call (project + vendor)
        if (class_exists($fqn, false) || class_exists($fqn)) {
            return is_a($fqn, $eloquentBase, true);
        }

        // Tier 2: AST registry — follow parent chain up to 3 levels
        $current = $fqn;
        for ($depth = 0; $depth < 3; $depth++) {
            if ($current === $eloquentBase) {
                return true;
            }

            $parent = $this->hierarchy->parentOf($current);
            if ($parent === null) {
                break; // Unknown, or known with no parent: fall through to heuristics
            }

            $current = $parent;
        }

        // Tier 3: namespace heuristics — catches App\Models\* and *\Models\* patterns
        // (handles test contexts where models are not in the scanned temp directory)
        return str_starts_with($fqn, 'App\\Models\\')
            || str_starts_with($fqn, 'App\\Model\\')
            || str_contains($fqn, '\\Models\\');
    }

    /**
     * A "guard clause" if is one whose body always terminates (return/throw).
     * Elseif branches are not allowed (complex control flow), but a plain else
     * is fine — the if-body still terminates early, so writes inside it are
     * isolated. Writes in the else are in the main flow and handled separately.
     */
    private function isGuardClauseIf(Node\Stmt\If_ $node): bool
    {
        if (! empty($node->elseifs)) {
            return false;
        }
        if (empty($node->stmts)) {
            return false;
        }
        $last = end($node->stmts);

        // PHP-Parser 5.x: throw is an expression (Node\Expr\Throw_) wrapped in Node\Stmt\Expression
        if ($last instanceof Node\Stmt\Expression && $last->expr instanceof Node\Expr\Throw_) {
            return true;
        }

        return $last instanceof Node\Stmt\Return_ || $last instanceof Node\Expr\Throw_;
    }
}

/**
 * Pre-scan visitor that identifies methods whose every execution path runs
 * inside a DB::transaction() — and which therefore should not be flagged for
 * missing transaction protection.
 *
 * Protection is resolved transitively over the file's `$this->method()` call
 * graph. A method is "delegated" when, for every call site:
 *   - the call sits lexically inside a DB::transaction() closure, OR
 *   - the caller is itself a delegated *private/protected* method (so it has
 *     no externally-reachable entry point that could bypass the transaction).
 *
 * The visibility gate matters only for transitive propagation: a public
 * intermediary may be invoked externally without a transaction, so protection
 * never flows *through* it. A method whose call sites are *all* directly inside
 * transaction closures is delegated regardless of its own visibility.
 *
 * A method is identified by its declaration, never by its name: two classes in one file can
 * each declare a method of the same name, and a call to one says nothing about the other. The
 * name a finding is reported under is no substitute either, because two anonymous classes in
 * one method share it, and so do two classes of one short name in two namespaces. So each
 * method is keyed by where its declaration starts in the file, which TransactionVisitor reads
 * off the same node.
 */
class TransactionDelegatedMethodScanner extends NodeVisitorAbstract
{
    use IdentifiesNonQueryClasses;
    use ReadsClassDeclarations;
    use TracksImportedNames;

    private const DB_FACADE = ['Illuminate\\Support\\Facades\\DB'];

    /** @var array<int, true> File positions of closures passed directly to DB::transaction(). */
    private array $transactionClosurePositions = [];

    private int $transactionDepth = 0;

    /** File position of the method the walk is inside, null outside any. */
    private ?int $currentMethod = null;

    /**
     * Saved method and transaction depth of each enclosing method. A method body can declare a
     * class of its own, and both halves have to come back when that class's method ends: the
     * method, or the call edges recorded after it carry no caller and break the chain protection
     * propagates along; the depth, or a call later in the same transaction closure loses it.
     *
     * The depth is also reset on the way in. A class declared inside a transaction closure does
     * not run its methods there, because the object can leave the closure and be called after
     * the transaction has committed, so its call edges are not protected by that closure.
     *
     * @var list<array{method: int|null, depth: int}>
     */
    private array $methodScopeStack = [];

    /** @var list<int> File positions of the class-like declarations the walk is inside, innermost last. */
    private array $declarationStack = [];

    /**
     * Every class-like declaration in the file, by file position: the folded names of the
     * declarations it draws members from directly, traits first as PHP orders them, and the
     * methods it declares, by lowercased name, since PHP resolves a method name without regard
     * to case. `preferred` holds the folded name of the trait an `insteadof` picks for a method,
     * which overrides the order the traits are listed in.
     *
     * @var array<int, array{ancestors: list<string>, methods: array<string, int>, preferred: array<string, string>}>
     */
    private array $declarations = [];

    /** @var array<string, int> Folded name of each named declaration in the file => its file position. */
    private array $declarationsByKey = [];

    /** @var array<int, bool> Method file position → whether it is declared private or protected. */
    private array $methodIsHidden = [];

    /**
     * Each `$this->method()` call, with the method and declaration it sits in. Which method it
     * reaches is only known once every declaration in the file has been read.
     *
     * @var list<array{caller: int|null, from: int, method: string, inTx: bool}>
     */
    private array $calls = [];

    /** @var array<int, list<int>> Declaration file position => its lineage, memoised. */
    private array $lineages = [];

    public function enterNode(Node $node): ?Node
    {
        // Before anything reads a class name: the table then holds the imports the walk has
        // reached, which is the set PHP applies at this point in the file.
        $this->trackImports($node);

        if ($node instanceof Node\Stmt\ClassLike) {
            $position = $node->getStartFilePos();
            $this->declarationStack[] = $position;
            $this->declarations[$position] = [
                'ancestors' => array_map(ClassHierarchyIndex::key(...), $this->declaredAncestorsOf($node)),
                'methods' => [],
                'preferred' => $this->preferredTraitsOf($node),
            ];

            $fqn = $this->declarationFqn($node);
            if ($fqn !== null) {
                $this->declarationsByKey[ClassHierarchyIndex::key($fqn)] = $position;
            }
        }

        // Track the method we are currently inside (and its visibility).
        if ($node instanceof Node\Stmt\ClassMethod) {
            $this->methodScopeStack[] = ['method' => $this->currentMethod, 'depth' => $this->transactionDepth];
            $this->currentMethod = $node->getStartFilePos();
            $this->transactionDepth = 0;
            $this->methodIsHidden[$this->currentMethod] = $node->isPrivate() || $node->isProtected();

            $declaration = end($this->declarationStack);
            if ($declaration !== false) {
                $this->declarations[$declaration]['methods'][strtolower($node->name->toString())] = $this->currentMethod;
            }
        }

        // Record closures passed directly to DB::transaction(), including the
        // connection-scoped spelling DB::connection('tenant')->transaction().
        if (($node instanceof Node\Expr\StaticCall || $node instanceof Node\Expr\MethodCall)
            && $this->isDbTransactionCall($node)
            && ! empty($node->args)
        ) {
            $firstArgNode = $node->args[0];
            $firstArg = $firstArgNode instanceof Node\Arg ? $firstArgNode->value : null;
            if ($firstArg instanceof Node\Expr\Closure || $firstArg instanceof Node\Expr\ArrowFunction) {
                $this->transactionClosurePositions[$firstArg->getStartFilePos()] = true;
            }
        }

        // Track entering a recorded transaction closure.
        if ($node instanceof Node\Expr\Closure || $node instanceof Node\Expr\ArrowFunction) {
            if (isset($this->transactionClosurePositions[$node->getStartFilePos()])) {
                $this->transactionDepth++;
            }
        }

        // Record each $this->method() call with its caller and transaction context. Outside
        // any class-like, $this is whatever the closure gets bound to at runtime, which names
        // no method in this file.
        $declaration = end($this->declarationStack);
        if (
            $declaration !== false
            && $node instanceof Node\Expr\MethodCall
            && $node->var instanceof Node\Expr\Variable
            && $node->var->name === 'this'
            && $node->name instanceof Node\Identifier
        ) {
            $this->calls[] = [
                'caller' => $this->currentMethod,
                'from' => $declaration,
                'method' => strtolower($node->name->toString()),
                'inTx' => $this->transactionDepth > 0,
            ];
        }

        return null;
    }

    /**
     * True when the call opens a transaction on the DB facade, either as DB::transaction()
     * or through a connection chain such as DB::connection('tenant')->transaction().
     */
    private function isDbTransactionCall(Node\Expr\StaticCall|Node\Expr\MethodCall $node): bool
    {
        if (! $node->name instanceof Node\Identifier || $node->name->toString() !== 'transaction') {
            return false;
        }

        $root = $node;
        while ($root instanceof Node\Expr\MethodCall) {
            $root = $root->var;
        }

        return $root instanceof Node\Expr\StaticCall
            && $root->class instanceof Node\Name
            && $this->classMatches($root->class, self::DB_FACADE);
    }

    public function leaveNode(Node $node): ?Node
    {
        if ($node instanceof Node\Stmt\ClassLike) {
            array_pop($this->declarationStack);
        }

        if ($node instanceof Node\Stmt\ClassMethod) {
            $frame = array_pop($this->methodScopeStack);
            $this->currentMethod = $frame['method'] ?? null;
            $this->transactionDepth = $frame['depth'] ?? 0;
        }

        if ($node instanceof Node\Expr\Closure || $node instanceof Node\Expr\ArrowFunction) {
            if (isset($this->transactionClosurePositions[$node->getStartFilePos()]) && $this->transactionDepth > 0) {
                $this->transactionDepth--;
            }
        }

        return null;
    }

    /**
     * File positions of the methods whose every call path runs inside a transaction,
     * resolved to a fixed point over the file's call graph.
     *
     * @return array<int, true>
     */
    public function getDelegatedMethods(): array
    {
        /** @var array<int, list<array{caller: int|null, from: int, method: string, inTx: bool}>> $callsByCallee */
        $callsByCallee = [];
        foreach ($this->calls as $call) {
            foreach ($this->methodsReached($call['from'], $call['method']) as $callee) {
                $callsByCallee[$callee][] = $call;
            }
        }

        /** @var array<int, true> $delegated */
        $delegated = [];

        do {
            $changed = false;

            foreach ($callsByCallee as $callee => $calls) {
                if (isset($delegated[$callee])) {
                    continue;
                }

                $allInTx = true;
                $allProtected = true;

                foreach ($calls as $call) {
                    if ($call['inTx']) {
                        continue;
                    }
                    $allInTx = false;

                    // A non-transaction call is only protected when the caller is
                    // itself a delegated private/protected method (no external entry).
                    $caller = $call['caller'];
                    $safeCaller = $caller !== null
                        && isset($delegated[$caller])
                        && ($this->methodIsHidden[$caller] ?? false);

                    if (! $safeCaller) {
                        $allProtected = false;
                    }
                }

                // Direct case: every call site is inside a transaction closure
                // (preserves prior behavior, regardless of the callee's visibility).
                // Transitive case: protection only propagates to a private/protected
                // callee, since a public callee may be reached externally without one.
                if ($allInTx || ($allProtected && ($this->methodIsHidden[$callee] ?? false))) {
                    $delegated[$callee] = true;
                    $changed = true;
                }
            }
        } while ($changed);

        return $delegated;
    }

    /**
     * The methods in this file a `$this->$method()` call written in $from can run.
     *
     * $this there is an instance of $from or of anything drawing from it: a subclass, or for a
     * trait the class using it. So every declaration in the file whose lineage passes through
     * $from is a candidate, and for each the call runs the first declaration of the method along
     * that lineage, which is PHP's own precedence of own over trait over inherited, with an
     * `insteadof` deciding between two traits that both declare it. That is what
     * keeps a helper a class takes from a trait or a parent, a trait method calling into the
     * class using it, and a parent calling an override, connected as they are at runtime.
     *
     * A declaration outside the file contributes nothing, as before: its call sites are not here.
     *
     * @return list<int>
     */
    private function methodsReached(int $from, string $method): array
    {
        $reached = [];

        foreach (array_keys($this->declarations) as $candidate) {
            $lineage = $this->lineageOf($candidate);
            if (! in_array($from, $lineage, true)) {
                continue;
            }

            $declared = $this->methodRunBy($candidate, $method, []);
            if ($declared !== null) {
                $reached[$declared] = true;
            }
        }

        return array_keys($reached);
    }

    /**
     * The method in this file an instance of $declaration runs for $method: the first along its
     * lineage to declare it, unless a declaration on the way settles a trait conflict with
     * `insteadof`, which hands the method to the trait it names. Null when that trait, or every
     * declaration of the method, lies outside the file.
     *
     * @param  list<int>  $visited  traits already followed, which ends an `insteadof` chain that names its own user
     */
    private function methodRunBy(int $declaration, string $method, array $visited): ?int
    {
        foreach ($this->lineageOf($declaration) as $current) {
            $declared = $this->declarations[$current]['methods'][$method] ?? null;
            if ($declared !== null) {
                return $declared;
            }

            $preferred = $this->declarations[$current]['preferred'][$method] ?? null;
            if ($preferred === null) {
                continue;
            }

            $trait = $this->declarationsByKey[$preferred] ?? null;
            if ($trait === null || in_array($trait, $visited, true)) {
                return null;
            }

            return $this->methodRunBy($trait, $method, [...$visited, $trait]);
        }

        return null;
    }

    /**
     * The trait each `insteadof` in $class picks for a method, by lowercased method name.
     *
     * @return array<string, string>
     */
    private function preferredTraitsOf(Node\Stmt\ClassLike $class): array
    {
        $preferred = [];

        foreach ($class->getTraitUses() as $use) {
            foreach ($use->adaptations as $adaptation) {
                if ($adaptation instanceof Node\Stmt\TraitUseAdaptation\Precedence && $adaptation->trait !== null) {
                    $preferred[strtolower($adaptation->method->toString())] = ClassHierarchyIndex::key($this->resolvedClassFqn($adaptation->trait));
                }
            }
        }

        return $preferred;
    }

    /**
     * A declaration followed by every declaration in this file it draws members from, depth
     * first and traits before the parent, so that the first to declare a method is the one PHP
     * would run. The visited set ends a hierarchy that refers back to itself, which an AST can
     * express even though PHP could not load it.
     *
     * @return list<int>
     */
    private function lineageOf(int $declaration): array
    {
        if (isset($this->lineages[$declaration])) {
            return $this->lineages[$declaration];
        }

        /** @var array<int, true> $seen */
        $seen = [];
        $pending = [$declaration];

        while ($pending !== []) {
            $current = array_pop($pending);
            if (isset($seen[$current])) {
                continue;
            }
            $seen[$current] = true;

            // Pushed in reverse so the first ancestor is popped, and so walked, first.
            foreach (array_reverse($this->declarations[$current]['ancestors'] ?? []) as $ancestor) {
                if (isset($this->declarationsByKey[$ancestor])) {
                    $pending[] = $this->declarationsByKey[$ancestor];
                }
            }
        }

        return $this->lineages[$declaration] = array_keys($seen);
    }
}

/**
 * Pre-scan that records the declared type of every property each class-like declaration in the
 * project holds, and answers what a declaration sees for a property it does not declare itself.
 *
 * The declaration a later pass needs is often not the one it is standing in. A service that
 * writes to an injected cache client routinely inherits that property from an abstract base in
 * another file, or picks it up from a trait, and a visitor reading only the node it entered can
 * see neither. The edges followed to find them are ClassHierarchyIndex's; only the property
 * payload and the rules for weighing it live here.
 *
 * Names are resolved from the imports this scanner collects as it walks, so no resolving pass
 * runs ahead of it and nothing it does is written into the tree parseFile() shares. The table
 * is per traversal and a traverser is built per file, so the reset TracksImportedNames does in
 * beforeTraverse() applies even though one scanner instance indexes the whole project.
 *
 * Keys come from ClassHierarchyIndex, which folds case, because PHP resolves a class name
 * without regard to case and a reference spelled differently from its declaration names the
 * same class.
 *
 * @internal
 */
class PropertyTypeScanner extends NodeVisitorAbstract
{
    use ReadsClassDeclarations;
    use TracksImportedNames;

    /** @var array<string, array<string, string>> class or trait key => property name => type FQN */
    private array $propertyTypes = [];

    /**
     * Neither flattening cache is invalidated, unlike the index's own, because nothing asks
     * one of these while the index is still filling: the analyzer records every file before
     * it reads the first. A caller that interleaved the two would read a remembered answer
     * from before the redeclaration that retracted it.
     *
     * @var array<string, array<string, string>> class key => flattened inherited property types
     */
    private array $inheritedCache = [];

    /**
     * Every property a declaration holds, private included and
     * ReadsClassDeclarations::untypable() where there is no single type to record. Read
     * only by the walk inwards: see scatter().
     *
     * @var array<string, array<string, string>> class or trait key => property name => type FQN
     */
    private array $allPropertyTypes = [];

    /** Whether the file currently being indexed is one the analysis pass will judge. */
    private bool $judging = true;

    /**
     * Which declarations came from a file this pass will judge, keyed as record() answers.
     * The mark is this analyzer's policy rather than a fact about the hierarchy, so it is
     * kept here and handed to the index as a predicate.
     *
     * @var array<string, bool>
     */
    private array $judged = [];

    /**
     * Not invalidated either, on the same grounds as inheritedCache above.
     *
     * @var array<string, array<string, non-empty-list<string>>> class key => flattened descendant property types
     */
    private array $descendantCache = [];

    private ClassHierarchyIndex $hierarchy;

    public function __construct()
    {
        // Built here rather than taken, so that nothing this scanner did not record can reach
        // the index: descendantView() reads its payload maps by the keys descendantsOf()
        // answers with, and a graph filled by anyone else would name declarations it has no
        // payload for.
        $this->hierarchy = new ClassHierarchyIndex;
        $this->hierarchy->answeringInwards(fn (string $key): bool => $this->judged[$key] ?? false);
    }

    /**
     * The graph this scanner filled, for a caller asking what a declaration extends rather
     * than what it holds. Read only in practice: this scanner is its one writer.
     */
    public function hierarchy(): ClassHierarchyIndex
    {
        return $this->hierarchy;
    }

    /**
     * Declare the standing of the file about to be traversed. Called once per file, before
     * the traversal, because a visitor cannot see which file it is walking.
     */
    public function indexing(bool $judged): void
    {
        $this->judging = $judged;
    }

    public function enterNode(Node $node): ?Node
    {
        // Before anything reads a class name: the table then holds the imports the walk has
        // reached, which is the set PHP applies at this point in the file.
        $this->trackImports($node);

        if (! ($node instanceof Node\Stmt\ClassLike)) {
            return null;
        }

        $fqn = $this->declarationFqn($node);
        if ($fqn === null) {
            // An anonymous class, which nothing elsewhere can name to ask about.
            return null;
        }

        $traits = [];
        foreach ($node->getTraitUses() as $use) {
            foreach ($use->traits as $trait) {
                $traits[] = $this->resolvedClassFqn($trait);
            }
        }

        // A trait records a null parent, which reads the same as having none.
        $key = $this->hierarchy->record(
            $fqn,
            $node instanceof Node\Stmt\Class_ && $node->extends !== null
                ? $this->resolvedClassFqn($node->extends)
                : null,
            $traits,
        );
        $this->judged[$key] = $this->judging;

        // Both views come off one walk of the statements, filed under the key the index just
        // returned, so the payload and the edges cannot drift apart: a name declared twice
        // leaves one declaration's parent beside that same declaration's properties.
        // descendantView() reads allPropertyTypes without a fallback on that basis.
        $views = $this->propertyViews($node);
        $this->propertyTypes[$key] = $views['inheritable'];
        $this->allPropertyTypes[$key] = $views['declared'];

        return null;
    }

    /**
     * The declared property types reachable from a list of declarations, for a caller holding a
     * declaration this scanner has no key for.
     *
     * @param  list<string>  $ancestors
     * @return array<string, string>
     */
    public function gatherFrom(array $ancestors): array
    {
        return $this->gather($ancestors, []);
    }

    /**
     * The declared property types $fqn holds without declaring them itself, gathered from
     * the traits it uses and the classes it extends.
     *
     * Memoized, because every sibling under a shared base would otherwise re-flatten the
     * same ancestors once per declaration the second pass enters.
     *
     * @return array<string, string>
     */
    public function inheritedPropertyTypes(string $fqn): array
    {
        $key = ClassHierarchyIndex::key($fqn);

        return $this->inheritedCache[$key] ??= $this->gather($this->hierarchy->ancestorsOf($fqn), [$key => true]);
    }

    /**
     * Breadth first from the given declarations outwards, so that a declaration nearer the
     * child wins: array + array keeps the entry already present. The visited set makes the
     * walk terminate on a hierarchy that refers back to itself, which an AST can express
     * even though PHP could not load it.
     *
     * @param  list<string>  $queue
     * @param  array<string, true>  $seen
     * @return array<string, string>
     */
    private function gather(array $queue, array $seen): array
    {
        $types = [];

        while ($queue !== []) {
            $ancestor = ClassHierarchyIndex::key(array_shift($queue));

            if (isset($seen[$ancestor])) {
                continue;
            }
            $seen[$ancestor] = true;

            $types += $this->propertyTypes[$ancestor] ?? [];

            foreach ($this->hierarchy->ancestorsOf($ancestor) as $next) {
                $queue[] = $next;
            }
        }

        return $types;
    }

    /**
     * The property types the declarations drawing from $fqn hold, gathered from the classes
     * using it as a trait and the classes extending it.
     *
     * Memoized for the reason the upward walk is: every declaration above a shared subtree
     * would otherwise re-walk it.
     *
     * @return array<string, non-empty-list<string>>
     */
    public function descendantPropertyTypes(string $fqn): array
    {
        $key = ClassHierarchyIndex::key($fqn);

        return $this->descendantCache[$key] ??= $this->scatter($key);
    }

    /**
     * The type each declaration drawing from one declaration sees for each of its properties.
     *
     * Every candidate is kept rather than the nearest, because two classes drawing from one
     * trait are two different runtime types and neither is nearer than the other; the caller
     * has to weigh them all.
     *
     * What a descendant sees is its own declarations over what it inherits, the same
     * composition the second pass applies to the node it enters. Its own alone would not do: a
     * class that picks the property up from a second trait declares nothing for it, and
     * counting that as no candidate would let it agree by silence with a sibling that does
     * declare one.
     *
     * @return array<string, non-empty-list<string>>
     */
    private function scatter(string $key): array
    {
        $candidates = [];

        foreach ($this->hierarchy->descendantsOf($key) as $descendant => $inlined) {
            foreach ($this->descendantView($descendant, $inlined) as $property => $type) {
                if (! in_array($type, $candidates[$property] ?? [], true)) {
                    $candidates[$property][] = $type;
                }
            }
        }

        return $candidates;
    }

    /**
     * The type one descendant sees for each of its properties: what it declares itself over
     * what it inherits, with its own private declarations counted only when the declaration
     * asking shares its scope.
     *
     * Out of scope, a private property does not become no property. The method asking is
     * reading a name the descendant has declared and it cannot reach, so what it reads is a
     * dynamic property that anything may have been put in, a model included. That is
     * untypable(), the same answer an untyped declaration gives, and either must be a
     * candidate or the descendant agrees by silence with a sibling that named a client.
     *
     * The inherited half is the visible one either way. A property the descendant picks up
     * from somewhere this walk cannot reduce to a single type is the gap left: it is absent
     * rather than untypable(), and an absent candidate cannot dissent.
     *
     * @return array<string, string>
     */
    private function descendantView(string $key, bool $inlined): array
    {
        // Indexed without a fallback: the index is this scanner's own and enterNode() is its
        // only writer, so every key descendantsOf() can answer with was written here, beside
        // the payload, in one step. Taking an index from outside would be what put a key
        // within reach that these maps do not hold.
        $own = $this->allPropertyTypes[$key];

        if (! $inlined) {
            // Whatever is declared but not inheritable is private, untyped or composite,
            // and from outside the scope those come to the same thing: a name the reader
            // cannot put a type to.
            $visible = $this->propertyTypes[$key];

            foreach ($own as $property => $type) {
                if (! isset($visible[$property])) {
                    $own[$property] = self::untypable();
                }
            }
        }

        return $own + $this->inheritedPropertyTypes($key);
    }
}
