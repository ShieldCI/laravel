<?php

declare(strict_types=1);

namespace ShieldCI\Analyzers\BestPractices;

use Illuminate\Contracts\Config\Repository as Config;
use PhpParser\Comment;
use PhpParser\Node;
use PhpParser\NodeTraverser;
use PhpParser\NodeVisitorAbstract;
use ShieldCI\AnalyzersCore\Abstracts\AbstractFileAnalyzer;
use ShieldCI\AnalyzersCore\Contracts\ParserInterface;
use ShieldCI\AnalyzersCore\Contracts\ResultInterface;
use ShieldCI\AnalyzersCore\Enums\Category;
use ShieldCI\AnalyzersCore\Enums\Severity;
use ShieldCI\AnalyzersCore\ValueObjects\AnalyzerMetadata;
use ShieldCI\Concerns\MatchesProjectPaths;

/**
 * Detects empty catch blocks and error suppression.
 */
class SilentFailureAnalyzer extends AbstractFileAnalyzer
{
    use MatchesProjectPaths;

    /** @var array<string> */
    private array $whitelistDirs = [];

    /** @var array<string> */
    private array $whitelistClasses = [];

    /** @var array<string> */
    private array $whitelistExceptions = [];

    /** @var array<string> */
    private array $whitelistErrorSuppressionFunctions = [];

    /** @var array<string> */
    private array $whitelistErrorSuppressionStaticMethods = [];

    /** @var array<string> */
    private array $whitelistErrorSuppressionInstanceMethods = [];

    public function __construct(
        private ParserInterface $parser,
        private Config $config
    ) {
        $this->loadConfiguration();
    }

    private function loadConfiguration(): void
    {
        $baseKey = 'shieldci.analyzers.best-practices.silent-failure';

        // Load whitelisted directories (tests, seeders, etc.)
        $configDirs = $this->config->get("{$baseKey}.whitelist_dirs", [
            'tests',
            'database/seeders',
            'database/factories',
        ]);
        $this->whitelistDirs = is_array($configDirs) ? array_values(array_filter($configDirs, 'is_string')) : [];

        // Load whitelisted classes (test classes, seeders, etc.)
        $configClasses = $this->config->get("{$baseKey}.whitelist_classes", [
            '*Test',
            '*TestCase',
            '*Seeder',
            'DatabaseSeeder',
        ]);
        $this->whitelistClasses = is_array($configClasses) ? array_values(array_filter($configClasses, 'is_string')) : [];

        // Load whitelisted exception types (expected exceptions that can be safely caught)
        $configExceptions = $this->config->get("{$baseKey}.whitelist_exceptions", [
            'ModelNotFoundException',
            'NotFoundException',
            'NotFoundHttpException',
            'ValidationException',
        ]);
        $this->whitelistExceptions = is_array($configExceptions) ? array_values(array_filter($configExceptions, 'is_string')) : [];

        // Load whitelisted functions for error suppression (legitimate uses of @)
        $configFunctions = $this->config->get("{$baseKey}.whitelist_error_suppression_functions", [
            'unlink',
            'fopen',
            'file_get_contents',
            'mkdir',
            'rmdir',
        ]);
        $this->whitelistErrorSuppressionFunctions = is_array($configFunctions) ? array_values(array_filter($configFunctions, 'is_string')) : [];

        // Load whitelisted static methods for error suppression (e.g., @Storage::delete())
        $configStaticMethods = $this->config->get("{$baseKey}.whitelist_error_suppression_static_methods", [
            'Storage::delete',
            'Storage::deleteDirectory',
            'File::delete',
            'File::deleteDirectory',
        ]);
        $this->whitelistErrorSuppressionStaticMethods = is_array($configStaticMethods) ? array_values(array_filter($configStaticMethods, 'is_string')) : [];

        // Load whitelisted instance methods for error suppression (e.g., @$file->delete())
        $configInstanceMethods = $this->config->get("{$baseKey}.whitelist_error_suppression_instance_methods", [
            'delete',
            'close',
            'unlink',
        ]);
        $this->whitelistErrorSuppressionInstanceMethods = is_array($configInstanceMethods) ? array_values(array_filter($configInstanceMethods, 'is_string')) : [];
    }

    protected function metadata(): AnalyzerMetadata
    {
        return new AnalyzerMetadata(
            id: 'silent-failure',
            name: 'Silent Failure Analyzer',
            description: 'Detects empty catch blocks and error suppression that hide failures',
            category: Category::BestPractices,
            severity: Severity::High,
            tags: ['laravel', 'exceptions', 'error-handling', 'debugging', 'monitoring'],
            timeToFix: 20
        );
    }

    private function isWhitelistedDirectory(string $file): bool
    {
        foreach ($this->whitelistDirs as $dir) {
            if ($this->isInProjectDirectory($file, $dir)) {
                return true;
            }
        }

        return false;
    }

    protected function runAnalysis(): ResultInterface
    {
        $issues = [];
        $phpFiles = $this->getPhpFiles();

        foreach ($phpFiles as $file) {
            // Skip whitelisted directories
            if ($this->isWhitelistedDirectory($file)) {
                continue;
            }

            try {
                $ast = $this->parser->parseFile($file);
                if (empty($ast)) {
                    continue;
                }

                $visitor = new SilentFailureVisitor(
                    $this->whitelistClasses,
                    $this->whitelistExceptions,
                    $this->whitelistErrorSuppressionFunctions,
                    $this->whitelistErrorSuppressionStaticMethods,
                    $this->whitelistErrorSuppressionInstanceMethods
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
                continue;
            }
        }

        return $this->resultBySeverity(
            empty($issues) ? 'No silent failures detected' : sprintf('Found %d silent failure(s)', count($issues)),
            $issues
        );
    }
}

class SilentFailureVisitor extends NodeVisitorAbstract
{
    /** @var array<int, array{message: string, line: int, severity: Severity, recommendation: string, code: string|null}> */
    private array $issues = [];

    private ?string $currentClass = null;

    private int $whitelistedClassDepth = 0;

    /** @var array<string> Exception types too broad to whitelist in unions */
    private array $broadExceptionTypes = ['Throwable', 'Exception', 'Error'];

    /** @var array<string> Variable name patterns that indicate fallback intent */
    private array $fallbackVariablePatterns = [
        'default', 'fallback', 'backup', 'cached', 'empty', 'placeholder', 'alternative',
    ];

    /** @var array<string> Method name patterns that indicate fallback intent */
    private array $fallbackMethodPatterns = [
        'default', 'fallback', 'backup', 'empty', 'cached',
        'retry', 'attempt', 'recover', 'restore',
    ];

    /** @var array<string> Static class names commonly used for fallback operations */
    private array $fallbackStaticClasses = [
        'Cache', 'Config', 'Session', 'Storage', 'Redis',
    ];

    /**
     * @param  array<string>  $whitelistClasses
     * @param  array<string>  $whitelistExceptions
     * @param  array<string>  $whitelistErrorSuppressionFunctions
     * @param  array<string>  $whitelistErrorSuppressionStaticMethods
     * @param  array<string>  $whitelistErrorSuppressionInstanceMethods
     */
    public function __construct(
        private array $whitelistClasses = [],
        private array $whitelistExceptions = [],
        private array $whitelistErrorSuppressionFunctions = [],
        private array $whitelistErrorSuppressionStaticMethods = [],
        private array $whitelistErrorSuppressionInstanceMethods = []
    ) {}

    /**
     * Mark checked error suppressions in the file's top-level statements.
     *
     * Statement lists nested in other nodes are marked when enterNode reaches
     * their owner, which always happens before their ErrorSuppress nodes are visited.
     *
     * @param  array<Node>  $nodes
     * @return array<Node>|null
     */
    public function beforeTraverse(array $nodes): ?array
    {
        $this->markCheckedErrorSuppressions($nodes);

        return null;
    }

    public function enterNode(Node $node): ?Node
    {
        // Any node owning a statement list (function, method, closure, branch, loop, case, namespace)
        if (property_exists($node, 'stmts') && is_array($node->stmts)) {
            $this->markCheckedErrorSuppressions($node->stmts);
        }

        // A ternary on `@call()` or `$x = @call()` falls back on failure: `@call() ?: $default`
        if ($node instanceof Node\Expr\Ternary) {
            foreach ($this->getTernaryConditionSubjects($node, true) as $subject) {
                $this->markInlineSuppression($subject);
            }
        }

        // Track current class name and whitelisted depth
        if ($node instanceof Node\Stmt\Class_) {
            $this->currentClass = $node->name?->toString();

            if ($this->whitelistedClassDepth > 0 || $this->isWhitelistedClass($this->currentClass)) {
                $this->whitelistedClassDepth++;
            }
        }

        // Skip whitelisted classes (depth > 0 means we're inside a whitelisted class, including nested anonymous classes)
        if ($this->whitelistedClassDepth > 0) {
            return null;
        }

        // Check for empty catch blocks
        if ($node instanceof Node\Stmt\TryCatch) {
            foreach ($node->catches as $catch) {
                // Mark ErrorSuppress nodes inside this catch for later severity detection
                $this->markErrorSuppressionsInCatch($catch);
                // Check for non-whitelisted types in union
                $nonWhitelisted = $this->getNonWhitelistedExceptionTypes($catch->types);

                // All types whitelisted → skip
                if ($nonWhitelisted === null) {
                    continue;
                }

                // Partial whitelist → flag non-whitelisted types
                if (count($catch->types) > count($nonWhitelisted)) {
                    $nonWhitelistedStr = implode('|', $nonWhitelisted);
                    $this->issues[] = [
                        'message' => "Catch union includes non-whitelisted type(s): {$nonWhitelistedStr}",
                        'line' => $catch->getLine(),
                        'severity' => Severity::Medium,
                        'recommendation' => "Consider splitting into separate catch blocks: one for whitelisted exceptions, one for {$nonWhitelistedStr}. This makes exception handling intent clearer",
                        'code' => null,
                    ];
                }

                // Check if catch block is empty or only contains comments (Nop statements)
                if ($this->isEmptyOrCommentOnlyCatch($catch)) {
                    // Check if catch block has an explanatory comment (intentional ignore)
                    if ($this->hasExplanatoryComment($catch)) {
                        continue;
                    }

                    $this->issues[] = [
                        'message' => 'Empty catch block silently swallows exceptions',
                        'line' => $catch->getLine(),
                        'severity' => Severity::High,
                        'recommendation' => 'Never use empty catch blocks. At minimum, log the exception. If you truly need to ignore an exception, add a comment explaining why',
                        'code' => null,
                    ];
                } else {
                    // Get exception variable name
                    $exceptionVar = $catch->var?->name;
                    $exceptionVarName = is_string($exceptionVar) ? $exceptionVar : null;

                    // Recursively check if catch block has logging, reporting, fallback, or rethrow
                    $hasLogging = $this->subtreeContainsMatch($catch->stmts, function (Node $n): bool {
                        return $this->isLoggingOrReportingStatement($n) || $this->hasGracefulFallback($n);
                    });

                    $hasRethrow = $this->subtreeContainsMatch($catch->stmts, function (Node $n): bool {
                        return $n instanceof Node\Expr\Throw_
                            || ($n instanceof Node\Stmt\Expression && $n->expr instanceof Node\Expr\Throw_);
                    });

                    // Bug 3: Flag broad exception types even with logging (unless rethrowing)
                    // Severity depends on how well the developer handles the exception:
                    //   High   — no logging at all (genuinely silent failure)
                    //   Medium — logging present but exception variable unused (details lost)
                    //   (hasLogging && usesVar) → acceptable handling, no issue added
                    $addedBroadIssue = false;
                    $broadInfo = $this->getBroadExceptionInfo($catch->types);
                    if ($broadInfo['isBroad'] && ! $hasRethrow) {
                        $broadTypeStr = implode('|', $broadInfo['types']);
                        $usesVar = $this->usesExceptionVariable($catch->stmts, $exceptionVarName);

                        if (! $hasLogging) {
                            $this->issues[] = [
                                'message' => "Catching {$broadTypeStr} is overly broad and can mask fatal errors",
                                'line' => $catch->getLine(),
                                'severity' => Severity::High,
                                'recommendation' => "Catch specific exception types instead of {$broadTypeStr}. Broad catches hide programming errors like TypeError, ArgumentCountError",
                                'code' => null,
                            ];
                            $addedBroadIssue = true;
                        } elseif (! $usesVar) {
                            $this->issues[] = [
                                'message' => "Catching {$broadTypeStr} is overly broad and can mask fatal errors",
                                'line' => $catch->getLine(),
                                'severity' => Severity::Medium,
                                'recommendation' => "Catch specific exception types instead of {$broadTypeStr}. Also include the exception variable in your log call to preserve debugging context",
                                'code' => null,
                            ];
                            $addedBroadIssue = true;
                        }
                        // else: hasLogging && usesVar → well-handled broad catch, no issue added
                    }

                    // Exception variable usage only counts as "handling" when combined with logging/rethrow/fallback
                    // Just inspecting $e (e.g., $e instanceof TimeoutException) without proper handling is still a silent failure
                    if ($this->usesExceptionVariable($catch->stmts, $exceptionVarName) && ($hasLogging || $hasRethrow)) {
                        continue;
                    }

                    // Skip no-logging warning if we already flagged broad exception
                    // (broad catch is the root cause - fixing it naturally leads to better error handling)
                    if (! $hasLogging && ! $hasRethrow && ! $addedBroadIssue) {
                        $this->issues[] = [
                            'message' => 'Catch block does not log exception or rethrow',
                            'line' => $catch->getLine(),
                            'severity' => Severity::Medium,
                            'recommendation' => 'Always log caught exceptions using the Log facade or the report helper, or rethrow them. Silent catch blocks make debugging extremely difficult.',
                            'code' => null,
                        ];
                    }
                }
            }
        }

        // Check for error suppression operator (@)
        if ($node instanceof Node\Expr\ErrorSuppress) {
            // Check if it's a whitelisted function call
            if ($this->isWhitelistedErrorSuppression($node->expr)) {
                return null;
            }

            // The result is checked for failure, so the error is handled, not hidden
            if ($node->getAttribute('shieldci_checked_suppression', false)) {
                return null;
            }

            // Bug 5: Severity differentiation for error suppression
            $isInCatch = (bool) $node->getAttribute('shieldci_in_catch', false);
            $severity = $this->getErrorSuppressionSeverity($node);
            $this->issues[] = [
                'message' => $this->getErrorSuppressionMessage($severity, $isInCatch),
                'line' => $node->getLine(),
                'severity' => $severity,
                'recommendation' => $severity === Severity::High
                    ? 'Dynamic or nested error suppression is highly discouraged. Use explicit try-catch with logging'
                    : 'Avoid using @ operator. Handle errors explicitly with try-catch or check return values',
                'code' => null,
            ];
        }

        return null;
    }

    /**
     * Reset class context when leaving a class to prevent context leaking in multi-class files.
     */
    public function leaveNode(Node $node): ?Node
    {
        if ($node instanceof Node\Stmt\Class_) {
            if ($this->whitelistedClassDepth > 0) {
                $this->whitelistedClassDepth--;
            }
            $this->currentClass = null;
        }

        return null;
    }

    /**
     * Check if the catch block is empty or only contains Nop statements (comments only).
     */
    private function isEmptyOrCommentOnlyCatch(Node\Stmt\Catch_ $catch): bool
    {
        if (empty($catch->stmts)) {
            return true;
        }

        // Check if all statements are Nop (comment-only)
        foreach ($catch->stmts as $stmt) {
            if (! $stmt instanceof Node\Stmt\Nop) {
                return false;
            }
        }

        return true;
    }

    /**
     * Check if the catch block has a non-empty comment — evidence the developer made a deliberate choice.
     */
    private function hasExplanatoryComment(Node\Stmt\Catch_ $catch): bool
    {
        $allComments = $catch->getComments();

        foreach ($catch->stmts as $stmt) {
            if ($stmt instanceof Node\Stmt\Nop) {
                $allComments = array_merge($allComments, $stmt->getComments());
            }
        }

        /** @var array<Comment> $attributes */
        $attributes = $catch->getAttribute('comments', []);
        $allComments = array_merge($allComments, $attributes);

        foreach ($allComments as $comment) {
            if ($this->commentHasContent($comment->getText())) {
                return true;
            }
        }

        return false;
    }

    private function commentHasContent(string $text): bool
    {
        if (str_starts_with($text, '//')) {
            return trim(substr($text, 2)) !== '';
        }

        if (str_starts_with($text, '#')) {
            return trim(substr($text, 1)) !== '';
        }

        // Block comments: strip /* ... */ markers
        $inner = preg_replace('/^\/\*+|\*+\/$/', '', $text);

        return trim($inner ?? '') !== '';
    }

    /**
     * Check if the exception variable is used within the catch block statements.
     *
     * @param  array<Node>  $stmts
     */
    private function usesExceptionVariable(array $stmts, ?string $exceptionVar): bool
    {
        if ($exceptionVar === null) {
            return false;
        }

        foreach ($stmts as $stmt) {
            if ($this->nodeContainsVariable($stmt, $exceptionVar)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Recursively check if a node contains a reference to the given variable.
     */
    private function nodeContainsVariable(Node $node, string $varName): bool
    {
        // Check if this node is the variable
        if ($node instanceof Node\Expr\Variable && $node->name === $varName) {
            return true;
        }

        // Recursively check child nodes
        foreach ($node->getSubNodeNames() as $name) {
            $subNode = $node->$name;
            if ($subNode instanceof Node) {
                if ($this->nodeContainsVariable($subNode, $varName)) {
                    return true;
                }
            } elseif (is_array($subNode)) {
                foreach ($subNode as $child) {
                    if ($child instanceof Node && $this->nodeContainsVariable($child, $varName)) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /**
     * Recursively check if any node in the subtree satisfies the predicate.
     *
     * @param  array<Node|mixed>  $nodes
     * @param  callable(Node): bool  $predicate
     */
    private function subtreeContainsMatch(array $nodes, callable $predicate): bool
    {
        foreach ($nodes as $node) {
            if (! $node instanceof Node) {
                continue;
            }
            if ($predicate($node)) {
                return true;
            }
            foreach ($node->getSubNodeNames() as $name) {
                $subNode = $node->$name;
                if ($subNode instanceof Node) {
                    if ($this->subtreeContainsMatch([$subNode], $predicate)) {
                        return true;
                    }
                } elseif (is_array($subNode)) {
                    if ($this->subtreeContainsMatch($subNode, $predicate)) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /**
     * Mark all ErrorSuppress nodes inside a catch block with an attribute.
     *
     * This is needed because the normal enterNode/leaveNode traversal for Catch_ nodes
     * is unreliable - the whitelist check returns early, and Catch_ nodes are array
     * elements inside TryCatch->catches. By marking nodes during TryCatch processing,
     * we ensure the "inside catch" context is preserved.
     */
    private function markErrorSuppressionsInCatch(Node\Stmt\Catch_ $catch): void
    {
        $this->subtreeContainsMatch($catch->stmts, function (Node $n): bool {
            if ($n instanceof Node\Expr\ErrorSuppress) {
                $n->setAttribute('shieldci_in_catch', true);
            }

            return false; // Continue searching, don't short-circuit
        });
    }

    /**
     * Mark ErrorSuppress nodes whose result is checked for failure, and whose failure is handled.
     *
     * Three shapes are credited: `$x = @call();` immediately followed by an if whose
     * condition checks `$x` against false, a condition that checks the assignment
     * itself, such as `if (($x = @call()) === false)`, and a condition that checks the
     * call directly, such as `if (! @call())`. The check must be the next statement, so
     * any code between the call and the check keeps the issue.
     *
     * The if or elseif body must hold a statement: it handles the failure for a failure
     * check (`=== false`, `!`), and for a success check (`!== false`) it is the only
     * code that reads the result, so the failure value is never used. A while condition
     * credits a success check when the loop body is not empty, since leaving the loop
     * is the failure path. A return or assignment of a ternary on `$x` right after
     * `$x = @call();` is credited too, as a fallback for the failure value, and so is a
     * returned `$x && ...` or a returned comparison of `@call()` with true or false.
     *
     * The assignment may also be the last statement of a branch of the preceding
     * if/else, as in `if ($a) { $x = decode(); } else { $x = @call(); }`, or assign a
     * ternary with `@call()` as one branch.
     *
     * @param  array<mixed>  $stmts
     */
    private function markCheckedErrorSuppressions(array $stmts): void
    {
        $stmts = array_values($stmts);

        foreach ($stmts as $index => $stmt) {
            $assignments = $this->getPrecedingAssignments($stmts[$index - 1] ?? null);

            $ternary = $this->getStatementTernary($stmt);
            if ($ternary !== null) {
                foreach ($this->getTernaryConditionSubjects($ternary, false) as $subject) {
                    $this->markAssignedVariableCheck($subject, $assignments);
                }

                continue;
            }

            if ($stmt instanceof Node\Stmt\Return_ && $stmt->expr !== null) {
                $this->markReturnedCheck($stmt->expr, $assignments);

                continue;
            }

            if ($stmt instanceof Node\Stmt\While_) {
                if ($this->hasRealStatement($stmt->stmts)) {
                    foreach ($this->getFailureChecks($stmt->cond) as $check) {
                        if ($check['success']) {
                            $this->markInlineSuppression($check['subject']);
                        }
                    }
                }

                continue;
            }

            if (! $stmt instanceof Node\Stmt\If_) {
                continue;
            }

            $clauses = [[$stmt->cond, $stmt->stmts]];
            foreach ($stmt->elseifs as $elseif) {
                $clauses[] = [$elseif->cond, $elseif->stmts];
            }

            foreach ($clauses as $position => [$condition, $body]) {
                if (! $this->hasRealStatement($body)) {
                    continue;
                }

                foreach ($this->getFailureChecks($condition) as $check) {
                    $this->markInlineSuppression($check['subject']);

                    // The preceding assignment is checked only by the if's own condition, and only
                    // by a check that runs every time: its call ran before any guard was evaluated
                    if ($position === 0 && ! $check['inlineOnly']) {
                        $this->markAssignedVariableCheck($check['subject'], $assignments);
                    }
                }
            }
        }
    }

    /**
     * Return the suppressed assignments a statement leaves for the next one to check.
     *
     * That is `$x = @call();` itself, or the last statement of each branch of an
     * if/else, since every path through it ends there.
     *
     * @return array<array{variable: string, suppresses: array<Node\Expr\ErrorSuppress>}>
     */
    private function getPrecedingAssignments(mixed $previous): array
    {
        if ($previous instanceof Node\Stmt\Expression) {
            $assignment = $this->getSuppressedAssignment($previous->expr);

            return $assignment === null ? [] : [$assignment];
        }

        if (! $previous instanceof Node\Stmt\If_ || $previous->else === null) {
            return [];
        }

        $branches = [$previous->stmts, $previous->else->stmts];
        foreach ($previous->elseifs as $elseif) {
            $branches[] = $elseif->stmts;
        }

        $assignments = [];
        foreach ($branches as $branch) {
            $last = end($branch);
            if ($last instanceof Node\Stmt\Expression) {
                $assignment = $this->getSuppressedAssignment($last->expr);
                if ($assignment !== null) {
                    $assignments[] = $assignment;
                }
            }
        }

        return $assignments;
    }

    /**
     * Mark a preceding `$x = @call()` when the subject is a read of `$x`.
     *
     * @param  array<array{variable: string, suppresses: array<Node\Expr\ErrorSuppress>}>  $assignments
     */
    private function markAssignedVariableCheck(Node\Expr $subject, array $assignments): void
    {
        if (! $subject instanceof Node\Expr\Variable) {
            return;
        }

        foreach ($assignments as $assignment) {
            if ($subject->name === $assignment['variable']) {
                $this->markSuppressions($assignment['suppresses']);
            }
        }
    }

    /**
     * Credit a returned check: `return @call() === true;`, or `return $x && ...;`
     * right after `$x = @call();`, where `$x` is read as truthy or checked against false.
     *
     * @param  array<array{variable: string, suppresses: array<Node\Expr\ErrorSuppress>}>  $assignments
     */
    private function markReturnedCheck(Node\Expr $expr, array $assignments): void
    {
        if ($expr instanceof Node\Expr\BinaryOp\Identical
            || $expr instanceof Node\Expr\BinaryOp\Equal
            || $expr instanceof Node\Expr\BinaryOp\NotIdentical
            || $expr instanceof Node\Expr\BinaryOp\NotEqual) {
            foreach ([[$expr->left, $expr->right], [$expr->right, $expr->left]] as [$side, $other]) {
                if ($side instanceof Node\Expr\ErrorSuppress
                    && $this->isCreditableSuppression($side)
                    && $this->isBooleanConstant($other)) {
                    $this->markSuppressions([$side]);
                }
            }

            return;
        }

        if (! $expr instanceof Node\Expr\BinaryOp\BooleanAnd) {
            return;
        }

        $this->markAssignedVariableCheck($expr->left, $assignments);
        foreach ($this->getFailureChecks($expr->left) as $check) {
            if ($check['success']) {
                $this->markAssignedVariableCheck($check['subject'], $assignments);
            }
        }
    }

    /**
     * @param  array<Node\Expr\ErrorSuppress>  $suppresses
     */
    private function markSuppressions(array $suppresses): void
    {
        foreach ($suppresses as $suppress) {
            $suppress->setAttribute('shieldci_checked_suppression', true);
        }
    }

    /**
     * Return the ternary a statement returns or assigns, such as `return $x ? a : b;`.
     */
    private function getStatementTernary(mixed $stmt): ?Node\Expr\Ternary
    {
        if ($stmt instanceof Node\Stmt\Return_ && $stmt->expr instanceof Node\Expr\Ternary) {
            return $stmt->expr;
        }

        if ($stmt instanceof Node\Stmt\Expression
            && $stmt->expr instanceof Node\Expr\Assign
            && $stmt->expr->expr instanceof Node\Expr\Ternary) {
            return $stmt->expr->expr;
        }

        return null;
    }

    /**
     * Return the expressions a ternary's condition tests: the condition itself as a
     * truthiness test, and any expression it compares with false.
     *
     * Pass $inline as false when matching a preceding assignment, which leaves out
     * checks that only credit a call made inside the condition.
     *
     * @return array<Node\Expr>
     */
    private function getTernaryConditionSubjects(Node\Expr\Ternary $ternary, bool $inline): array
    {
        $subjects = [$ternary->cond];
        foreach ($this->getFailureChecks($ternary->cond) as $check) {
            if ($inline || ! $check['inlineOnly']) {
                $subjects[] = $check['subject'];
            }
        }

        return $subjects;
    }

    /**
     * Mark the suppression a condition checks in place: `@call()` or `$x = @call()`.
     */
    private function markInlineSuppression(Node\Expr $subject): void
    {
        if ($subject instanceof Node\Expr\ErrorSuppress && $this->isCreditableSuppression($subject)) {
            $subject->setAttribute('shieldci_checked_suppression', true);

            return;
        }

        $assignment = $this->getSuppressedAssignment($subject);
        if ($assignment !== null) {
            $this->markSuppressions($assignment['suppresses']);
        }
    }

    /**
     * Return the variable name and ErrorSuppress nodes of `$x = @call()`, or null for any other expression.
     *
     * The assigned value may also be a ternary with `@call()` as a branch, as in
     * `$x = $cond ? $a : @call()`, since a check on `$x` covers either branch.
     *
     * @return array{variable: string, suppresses: array<Node\Expr\ErrorSuppress>}|null
     */
    private function getSuppressedAssignment(Node $expr): ?array
    {
        if (! $expr instanceof Node\Expr\Assign
            || ! $expr->var instanceof Node\Expr\Variable
            || ! is_string($expr->var->name)) {
            return null;
        }

        $candidates = $expr->expr instanceof Node\Expr\Ternary
            ? [$expr->expr->if, $expr->expr->else]
            : [$expr->expr];

        $suppresses = [];
        foreach ($candidates as $candidate) {
            if ($candidate instanceof Node\Expr\ErrorSuppress && $this->isCreditableSuppression($candidate)) {
                $suppresses[] = $candidate;
            }
        }

        return $suppresses === [] ? null : ['variable' => $expr->var->name, 'suppresses' => $suppresses];
    }

    /**
     * Only a call named in the code can be credited: its return value reports the failure.
     *
     * A dynamic call is never credited, and a suppressed instantiation, variable, array
     * or property read has no failure value to check.
     */
    private function isCreditableSuppression(Node\Expr\ErrorSuppress $node): bool
    {
        $expr = $node->expr;

        if ($expr instanceof Node\Expr\NullsafeMethodCall) {
            return $expr->name instanceof Node\Identifier;
        }

        if (! $expr instanceof Node\Expr\FuncCall
            && ! $expr instanceof Node\Expr\MethodCall
            && ! $expr instanceof Node\Expr\StaticCall) {
            return false;
        }

        return ! $this->isDynamicCall($expr);
    }

    /**
     * @param  array<Node\Stmt>  $stmts
     */
    private function hasRealStatement(array $stmts): bool
    {
        foreach ($stmts as $stmt) {
            if (! $stmt instanceof Node\Stmt\Nop) {
                return true;
            }
        }

        return false;
    }

    /**
     * Return the expressions a condition compares with false, and the check's direction.
     *
     * A failure check (`=== false`, `== false`, `!`) is true when the call failed and
     * still decides the branch through `||`. A success check (`!== false`, `!= false`,
     * or a bare truthiness test such as `if ($x)`) is true when the call succeeded and
     * still decides the branch through `&&`. The right operand of `&&` only runs once
     * the left is true, so a failure check there decides the branch too, but only for a
     * call made inside that operand: such a check is flagged inlineOnly. A type check
     * (`is_array($x)`, `$x instanceof Foo`) is a success check, and a failure check
     * when negated.
     *
     * @return array<array{subject: Node\Expr, success: bool, inlineOnly: bool}>
     */
    private function getFailureChecks(Node\Expr $condition): array
    {
        if ($condition instanceof Node\Expr\BinaryOp\BooleanOr || $condition instanceof Node\Expr\BinaryOp\BooleanAnd) {
            $isAnd = $condition instanceof Node\Expr\BinaryOp\BooleanAnd;
            $checks = [];

            foreach ([[$condition->left, $condition->right, false], [$condition->right, $condition->left, true]] as [$operand, $other, $isRight]) {
                // `$x === false && $raw !== serialize(false)` tells a failed unserialize() from a stored false
                $decidesBranch = ! $isAnd || $this->isSerializedFalseComparison($other);
                // The right operand of `&&` runs only once the left is true, so a call made inside it fails exactly
                // when its failure check is true; a call made before the condition ran whatever the left side was
                $guarded = $isAnd && $isRight && ! $decidesBranch;

                foreach ($this->getFailureChecks($operand) as $check) {
                    if ($check['success'] ? $isAnd : ($decidesBranch || $guarded)) {
                        $check['inlineOnly'] = $check['inlineOnly'] || (! $check['success'] && $guarded);
                        $checks[] = $check;
                    }
                }
            }

            return $checks;
        }

        if ($condition instanceof Node\Expr\BooleanNot) {
            return [['subject' => $this->getTypeCheckSubject($condition->expr) ?? $condition->expr, 'success' => false, 'inlineOnly' => false]];
        }

        $typeChecked = $this->getTypeCheckSubject($condition);
        if ($typeChecked !== null) {
            return [['subject' => $typeChecked, 'success' => true, 'inlineOnly' => false]];
        }

        if ($condition instanceof Node\Expr\BinaryOp\Identical
            || $condition instanceof Node\Expr\BinaryOp\Equal
            || $condition instanceof Node\Expr\BinaryOp\NotIdentical
            || $condition instanceof Node\Expr\BinaryOp\NotEqual) {
            $success = $condition instanceof Node\Expr\BinaryOp\NotIdentical
                || $condition instanceof Node\Expr\BinaryOp\NotEqual;

            if ($this->isFalseConstant($condition->right)) {
                return [['subject' => $condition->left, 'success' => $success, 'inlineOnly' => false]];
            }
            if ($this->isFalseConstant($condition->left)) {
                return [['subject' => $condition->right, 'success' => $success, 'inlineOnly' => false]];
            }
        }

        // A bare `@call()`, `$x = @call()` or `$x` is a truthiness test of the result
        if ($condition instanceof Node\Expr\ErrorSuppress
            || $condition instanceof Node\Expr\Assign
            || $condition instanceof Node\Expr\Variable) {
            return [['subject' => $condition, 'success' => true, 'inlineOnly' => false]];
        }

        return [];
    }

    /**
     * Return the expression a type check tests: `$x` in `is_array($x)` or `$x instanceof Foo`.
     */
    private function getTypeCheckSubject(Node\Expr $expr): ?Node\Expr
    {
        if ($expr instanceof Node\Expr\Instanceof_) {
            return $expr->expr;
        }

        if ($expr instanceof Node\Expr\FuncCall
            && $expr->name instanceof Node\Name
            && in_array($expr->name->toLowerString(), ['is_array', 'is_string', 'is_int', 'is_resource', 'is_object'], true)
            && isset($expr->args[0])
            && $expr->args[0] instanceof Node\Arg) {
            return $expr->args[0]->value;
        }

        return null;
    }

    private function isFalseConstant(Node\Expr $expr): bool
    {
        return $expr instanceof Node\Expr\ConstFetch && $expr->name->toLowerString() === 'false';
    }

    private function isBooleanConstant(Node\Expr $expr): bool
    {
        return $expr instanceof Node\Expr\ConstFetch
            && in_array($expr->name->toLowerString(), ['true', 'false'], true);
    }

    /**
     * Check for a test that the input is not the serialized form of false: `!== serialize(false)` or `!= 'b:0;'`.
     */
    private function isSerializedFalseComparison(Node\Expr $expr): bool
    {
        if (! $expr instanceof Node\Expr\BinaryOp\NotIdentical
            && ! $expr instanceof Node\Expr\BinaryOp\NotEqual) {
            return false;
        }

        foreach ([$expr->left, $expr->right] as $side) {
            if ($side instanceof Node\Scalar\String_ && $side->value === 'b:0;') {
                return true;
            }

            if ($side instanceof Node\Expr\FuncCall
                && $side->name instanceof Node\Name
                && $side->name->toLowerString() === 'serialize'
                && count($side->args) === 1
                && $side->args[0] instanceof Node\Arg
                && $this->isFalseConstant($side->args[0]->value)) {
                return true;
            }
        }

        return false;
    }

    private function isLoggingOrReportingStatement(Node $stmt): bool
    {
        if (! $stmt instanceof Node\Stmt\Expression) {
            return false;
        }

        $expr = $stmt->expr;

        // Check for Log::* calls (Log::error, Log::warning, etc.)
        if ($expr instanceof Node\Expr\StaticCall && $expr->class instanceof Node\Name) {
            $className = $expr->class->toString();

            if ($className === 'Log') {
                return true;
            }

            // DB::rollback()
            if ($className === 'DB' && $expr->name instanceof Node\Identifier && $expr->name->toString() === 'rollback') {
                return true;
            }

            // Sentry: \Sentry\captureException()
            if (str_contains($className, 'Sentry')) {
                return true;
            }

            // Bugsnag: Bugsnag::notifyException()
            if (str_contains($className, 'Bugsnag')) {
                return true;
            }

            // Raygun, Rollbar, etc.
            if (in_array($className, ['Raygun', 'Rollbar', 'Honeybadger'], true)) {
                return true;
            }
        }

        // Check for function calls
        if ($expr instanceof Node\Expr\FuncCall && $expr->name instanceof Node\Name) {
            $functionName = $expr->name->toString();

            // Bug 1: Removed 'rescue' from this list - it's a fallback, not logging
            // Laravel error reporting helpers
            if (in_array($functionName, ['logger', 'report'], true)) {
                return true;
            }

            // Laravel abort helpers
            if (in_array($functionName, ['abort', 'abort_if', 'abort_unless'], true)) {
                return true;
            }

            // Bug 1: rescue() with third parameter = true reports exceptions
            if ($functionName === 'rescue' && count($expr->args) >= 3) {
                $thirdArg = $expr->args[2]->value ?? null;
                if ($thirdArg instanceof Node\Expr\ConstFetch &&
                    strtolower($thirdArg->name->toString()) === 'true') {
                    return true;
                }
            }
        }

        // Check for method calls
        if ($expr instanceof Node\Expr\MethodCall && $expr->name instanceof Node\Identifier) {
            $method = $expr->name->toString();

            // Logger methods (PSR-3)
            if (in_array($method, ['error', 'warning', 'info', 'debug', 'log', 'critical', 'alert', 'emergency', 'notice'], true)) {
                return true;
            }

            // Error reporting service methods (Sentry, Bugsnag, etc.)
            if (in_array($method, ['captureException', 'notifyException', 'report'], true)) {
                return true;
            }

            // Notification method: $user->notify(), $notifiable->notify()
            if ($method === 'notify') {
                return true;
            }

            // Session flash methods: session()->flash(), session()->put()
            if (in_array($method, ['flash', 'put', 'push'], true) && $this->isSessionMethodCall($expr)) {
                return true;
            }

            // Custom handler method calls on $this (e.g., $this->logError(), $this->handleException())
            if ($expr->var instanceof Node\Expr\Variable && $expr->var->name === 'this') {
                $handlerPatterns = ['log', 'error', 'exception', 'report', 'handle', 'notify', 'fail'];
                foreach ($handlerPatterns as $pattern) {
                    if (stripos($method, $pattern) !== false) {
                        return true;
                    }
                }
            }
        }

        // Check for namespace function calls like \Sentry\captureException()
        if ($expr instanceof Node\Expr\FuncCall && $expr->name instanceof Node\Name\FullyQualified) {
            $functionName = $expr->name->toString();

            if (str_contains($functionName, 'Sentry\\captureException') ||
                str_contains($functionName, 'Bugsnag\\') ||
                str_contains($functionName, 'report')) {
                return true;
            }
        }

        return false;
    }

    /**
     * Check if a method call is on a session object.
     */
    private function isSessionMethodCall(Node\Expr\MethodCall $expr): bool
    {
        // Check for session()->flash() pattern
        if ($expr->var instanceof Node\Expr\FuncCall &&
            $expr->var->name instanceof Node\Name &&
            $expr->var->name->toString() === 'session') {
            return true;
        }

        // Check for $session->flash() pattern
        if ($expr->var instanceof Node\Expr\Variable &&
            is_string($expr->var->name) &&
            str_contains(strtolower($expr->var->name), 'session')) {
            return true;
        }

        return false;
    }

    private function hasGracefulFallback(Node $stmt): bool
    {
        // Check for return (with or without value — void return is a valid early exit)
        if ($stmt instanceof Node\Stmt\Return_) {
            return true;
        }

        // Check for continue (common in loops wrapping try/catch)
        if ($stmt instanceof Node\Stmt\Continue_) {
            return true;
        }

        // Check for break (common in loops wrapping try/catch)
        if ($stmt instanceof Node\Stmt\Break_) {
            return true;
        }

        // Check for assignment — NEW: require semantic intent for fallback
        if ($stmt instanceof Node\Stmt\Expression &&
            $stmt->expr instanceof Node\Expr\Assign) {
            return $this->isSemanticFallbackAssignment($stmt->expr);
        }

        // Bug 1: rescue() function call is a fallback mechanism
        if ($stmt instanceof Node\Stmt\Expression &&
            $stmt->expr instanceof Node\Expr\FuncCall &&
            $stmt->expr->name instanceof Node\Name &&
            $stmt->expr->name->toString() === 'rescue') {
            return true;
        }

        return false;
    }

    /**
     * Determine if an assignment represents a semantic fallback (not just arbitrary assignment).
     *
     * Passes: $default = new GuestUser(); $config = $this->getDefaultConfig(); $val = Cache::get('key', $default);
     * Fails: $x = true; $hasError = true; $data = [];
     */
    private function isSemanticFallbackAssignment(Node\Expr\Assign $assign): bool
    {
        $var = $assign->var;
        $expr = $assign->expr;

        // 1. Variable name indicates fallback (e.g., $default, $fallback, $cached)
        if ($var instanceof Node\Expr\Variable && is_string($var->name)) {
            if ($this->isFallbackVariableName($var->name)) {
                return true;
            }
        }

        // 2. RHS is method call with fallback semantics (e.g., $this->getDefaultConfig())
        if ($expr instanceof Node\Expr\MethodCall) {
            return $this->isFallbackMethodCall($expr);
        }

        // 3. RHS is static call (Cache::get with default, Config::get, etc.)
        if ($expr instanceof Node\Expr\StaticCall) {
            return $this->isFallbackStaticCall($expr);
        }

        // 4. RHS is function call with fallback semantics
        if ($expr instanceof Node\Expr\FuncCall) {
            return $this->isFallbackFunctionCall($expr);
        }

        // 5. RHS is null coalescing with meaningful alternative
        if ($expr instanceof Node\Expr\BinaryOp\Coalesce) {
            return $this->isSemanticCoalesce($expr);
        }

        // 6. RHS is ternary with meaningful alternative
        if ($expr instanceof Node\Expr\Ternary) {
            return $this->isSemanticTernary($expr);
        }

        // 7. RHS is new instance (factory pattern)
        if ($expr instanceof Node\Expr\New_) {
            return true;
        }

        // FAIL: Simple scalars, empty arrays, arbitrary expressions
        return false;
    }

    /**
     * Check if variable name indicates fallback intent.
     */
    private function isFallbackVariableName(string $name): bool
    {
        $lowerName = strtolower($name);
        foreach ($this->fallbackVariablePatterns as $pattern) {
            if (str_contains($lowerName, $pattern)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Check if method call has fallback semantics (method name contains fallback patterns).
     */
    private function isFallbackMethodCall(Node\Expr\MethodCall $call): bool
    {
        if (! $call->name instanceof Node\Identifier) {
            return false;
        }
        $methodName = strtolower($call->name->toString());
        foreach ($this->fallbackMethodPatterns as $pattern) {
            if (str_contains($methodName, strtolower($pattern))) {
                return true;
            }
        }

        return false;
    }

    /**
     * Check if static call represents a fallback pattern.
     *
     * Examples: Cache::get('key', $default), Cache::remember(), Config::get()
     */
    private function isFallbackStaticCall(Node\Expr\StaticCall $call): bool
    {
        if (! $call->class instanceof Node\Name || ! $call->name instanceof Node\Identifier) {
            return false;
        }

        $className = $call->class->toString();
        $shortName = str_contains($className, '\\')
            ? substr($className, strrpos($className, '\\') + 1)
            : $className;

        if (! in_array($shortName, $this->fallbackStaticClasses, true)) {
            return false;
        }

        $methodName = $call->name->toString();

        // Cache::get with default parameter (2+ args)
        if ($methodName === 'get' && count($call->args) >= 2) {
            return true;
        }

        // Cache::remember, rememberForever always have fallback
        if (in_array($methodName, ['remember', 'rememberForever', 'pull'], true)) {
            return true;
        }

        return false;
    }

    /**
     * Check if function call has fallback semantics.
     */
    private function isFallbackFunctionCall(Node\Expr\FuncCall $call): bool
    {
        if (! $call->name instanceof Node\Name) {
            return false;
        }
        $funcName = strtolower($call->name->toString());
        foreach ($this->fallbackMethodPatterns as $pattern) {
            if (str_contains($funcName, strtolower($pattern))) {
                return true;
            }
        }

        return false;
    }

    /**
     * Check if null coalescing has a meaningful alternative (not just a scalar).
     *
     * Passes: $cached ?? $this->compute(); $data ?? new EmptyCollection();
     * Fails: $data ?? [];
     */
    private function isSemanticCoalesce(Node\Expr\BinaryOp\Coalesce $coalesce): bool
    {
        $right = $coalesce->right;

        // Meaningful: method call, static call, function call, new instance
        return $right instanceof Node\Expr\MethodCall
            || $right instanceof Node\Expr\StaticCall
            || $right instanceof Node\Expr\FuncCall
            || $right instanceof Node\Expr\New_;
    }

    /**
     * Check if ternary has a meaningful alternative in else branch.
     */
    private function isSemanticTernary(Node\Expr\Ternary $ternary): bool
    {
        // Check else branch has meaningful alternative
        $else = $ternary->else;

        return $else instanceof Node\Expr\MethodCall
            || $else instanceof Node\Expr\StaticCall
            || $else instanceof Node\Expr\FuncCall
            || $else instanceof Node\Expr\New_;
    }

    /**
     * Check if the suppressed expression is whitelisted.
     *
     * Supports:
     * - Function calls: @unlink(), @\unlink()
     * - Static method calls: @Storage::delete()
     * - Instance method calls: @$file->delete()
     * - Does NOT whitelist dynamic calls: @$func() (always flagged)
     */
    private function isWhitelistedErrorSuppression(Node $expr): bool
    {
        if ($expr instanceof Node\Expr\FuncCall) {
            return $this->isWhitelistedFunctionCall($expr);
        }

        if ($expr instanceof Node\Expr\StaticCall) {
            return $this->isWhitelistedStaticMethodCall($expr);
        }

        if ($expr instanceof Node\Expr\MethodCall) {
            return $this->isWhitelistedInstanceMethodCall($expr);
        }

        return false;
    }

    /**
     * Check if a function call is whitelisted (handles both simple and namespaced).
     */
    private function isWhitelistedFunctionCall(Node\Expr\FuncCall $expr): bool
    {
        if (! $expr->name instanceof Node\Name) {
            // Dynamic function call like @$func() - not whitelisted
            return false;
        }

        $functionName = $expr->name->toString();
        $shortName = str_contains($functionName, '\\')
            ? substr($functionName, strrpos($functionName, '\\') + 1)
            : $functionName;

        foreach ($this->whitelistErrorSuppressionFunctions as $pattern) {
            if ($this->matchesPattern($functionName, $pattern) ||
                $this->matchesPattern($shortName, $pattern)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Check if a static method call is whitelisted (e.g., Storage::delete).
     */
    private function isWhitelistedStaticMethodCall(Node\Expr\StaticCall $expr): bool
    {
        if (! $expr->class instanceof Node\Name) {
            // Dynamic class like @$class::method() - not whitelisted
            return false;
        }

        if (! $expr->name instanceof Node\Identifier) {
            // Dynamic method like @Storage::$method() - not whitelisted
            return false;
        }

        $fullClassName = $expr->class->toString();
        $shortClassName = $expr->class->getLast();
        $methodName = $expr->name->toString();

        $fullPattern = $fullClassName.'::'.$methodName;
        $shortPattern = $shortClassName.'::'.$methodName;

        foreach ($this->whitelistErrorSuppressionStaticMethods as $pattern) {
            if ($this->matchesPattern($fullPattern, $pattern) ||
                $this->matchesPattern($shortPattern, $pattern)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Check if an instance method call is whitelisted (matches by method name only).
     */
    private function isWhitelistedInstanceMethodCall(Node\Expr\MethodCall $expr): bool
    {
        if (! $expr->name instanceof Node\Identifier) {
            // Dynamic method like @$obj->$method() - not whitelisted
            return false;
        }

        $methodName = $expr->name->toString();

        foreach ($this->whitelistErrorSuppressionInstanceMethods as $pattern) {
            if ($this->matchesPattern($methodName, $pattern)) {
                return true;
            }
        }

        return false;
    }

    protected function matchesPattern(string $className, string $pattern): bool
    {
        // Convert wildcard pattern to regex
        $pattern = str_replace('*', 'WILDCARD_PLACEHOLDER', $pattern);
        $pattern = preg_quote($pattern, '/');
        $pattern = str_replace('WILDCARD_PLACEHOLDER', '.*', $pattern);
        $regex = '/^'.$pattern.'$/i';

        return (bool) preg_match($regex, $className);
    }

    private function isWhitelistedClass(?string $className): bool
    {
        if ($className === null) {
            return false;
        }

        foreach ($this->whitelistClasses as $pattern) {
            if ($this->matchesPattern($className, $pattern)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Get information about broad exception types in the catch.
     *
     * @param  array<Node\Name>  $types
     * @return array{isBroad: bool, types: array<string>}
     */
    private function getBroadExceptionInfo(array $types): array
    {
        $broadTypes = [];
        foreach ($types as $type) {
            $typeName = $type->toString();
            $shortName = str_contains($typeName, '\\')
                ? substr($typeName, strrpos($typeName, '\\') + 1)
                : $typeName;

            if (in_array($shortName, $this->broadExceptionTypes, true)) {
                $broadTypes[] = $shortName;
            }
        }

        return ['isBroad' => ! empty($broadTypes), 'types' => $broadTypes];
    }

    private function isWhitelistedException(string $exceptionType): bool
    {
        foreach ($this->whitelistExceptions as $pattern) {
            if ($this->matchesPattern($exceptionType, $pattern)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Get non-whitelisted exception types in a union.
     *
     * Returns null if ALL types are whitelisted (skip catch).
     * Returns array of non-whitelisted type names if SOME are not whitelisted.
     *
     * @param  array<Node\Name>  $types
     * @return array<string>|null
     */
    private function getNonWhitelistedExceptionTypes(array $types): ?array
    {
        $nonWhitelisted = [];

        foreach ($types as $type) {
            $typeName = $type->toString();
            $shortName = str_contains($typeName, '\\')
                ? substr($typeName, strrpos($typeName, '\\') + 1)
                : $typeName;

            // Broad types are ALWAYS non-whitelisted
            if (in_array($shortName, $this->broadExceptionTypes, true)) {
                $nonWhitelisted[] = $shortName;

                continue;
            }

            if (! $this->isWhitelistedException($typeName)) {
                $nonWhitelisted[] = $shortName;
            }
        }

        return empty($nonWhitelisted) ? null : $nonWhitelisted;
    }

    /**
     * Bug 5: Determine severity for error suppression based on context.
     */
    private function getErrorSuppressionSeverity(Node\Expr\ErrorSuppress $node): Severity
    {
        $expr = $node->expr;

        // Inside catch = double silencing = High (detected via attribute set during TryCatch processing)
        if ($node->getAttribute('shieldci_in_catch', false)) {
            return Severity::High;
        }

        return $this->isDynamicCall($expr) ? Severity::High : Severity::Medium;
    }

    /**
     * Dynamic function @$func(), dynamic static @$class::method() or dynamic instance @$obj->$method().
     */
    private function isDynamicCall(Node\Expr $expr): bool
    {
        return ($expr instanceof Node\Expr\FuncCall && ! $expr->name instanceof Node\Name)
            || ($expr instanceof Node\Expr\StaticCall && ! $expr->class instanceof Node\Name)
            || ($expr instanceof Node\Expr\MethodCall && ! $expr->name instanceof Node\Identifier);
    }

    /**
     * Bug 5: Get appropriate message for error suppression based on severity.
     */
    private function getErrorSuppressionMessage(Severity $severity, bool $isInCatch): string
    {
        if ($isInCatch) {
            return 'Error suppression operator (@) inside catch block creates double silencing';
        }
        if ($severity === Severity::High) {
            return 'Dynamic error suppression is particularly dangerous';
        }

        return 'Error suppression operator (@) hides errors';
    }

    /**
     * @return array<int, array{message: string, line: int, severity: Severity, recommendation: string, code: string|null}>
     */
    public function getIssues(): array
    {
        return $this->issues;
    }
}
