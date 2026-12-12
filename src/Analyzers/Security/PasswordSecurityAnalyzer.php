<?php

declare(strict_types=1);

namespace ShieldCI\Analyzers\Security;

use PhpParser\NameContext;
use PhpParser\Node;
use PhpParser\NodeFinder;
use ShieldCI\AnalyzersCore\Abstracts\AbstractFileAnalyzer;
use ShieldCI\AnalyzersCore\Contracts\ParserInterface;
use ShieldCI\AnalyzersCore\Contracts\ResultInterface;
use ShieldCI\AnalyzersCore\Enums\Category;
use ShieldCI\AnalyzersCore\Enums\Severity;
use ShieldCI\AnalyzersCore\Support\AstParser;
use ShieldCI\AnalyzersCore\Support\ConfigFileHelper;
use ShieldCI\AnalyzersCore\Support\FileParser;
use ShieldCI\AnalyzersCore\Support\PackageDetector;
use ShieldCI\AnalyzersCore\ValueObjects\AnalyzerMetadata;
use ShieldCI\AnalyzersCore\ValueObjects\Issue;
use ShieldCI\AnalyzersCore\ValueObjects\Location;
use ShieldCI\Concerns\DetectsLaravelVersion;
use ShieldCI\Concerns\MatchesProjectPaths;
use ShieldCI\Concerns\TracksImportedNames;
use ShieldCI\Support\ClassHierarchyIndex;
use ShieldCI\Support\EloquentModelDetector;
use ShieldCI\Support\FunctionScopeIndex;
use ShieldCI\Support\ModelCastResolver;

/**
 * Validates password security: hashing configuration AND password policies.
 *
 * Hashing checks (from original HashingStrengthAnalyzer):
 * - Bcrypt rounds >= 12 (default 10 is weak)
 * - Argon2 memory >= 65536 KB
 * - Argon2 time >= 2
 * - Argon2 threads >= 2
 * - Weak hashing algorithms (MD5, SHA1, SHA256)
 * - Weak password_hash() algorithms
 *
 * Password policy checks (new):
 * - Password::defaults() usage in AppServiceProvider
 * - Minimum password length in validation rules
 * - Complexity rules (letters, mixedCase, numbers, symbols)
 * - Breached password check (uncompromised())
 * - Password confirmation timeout in auth config
 */
class PasswordSecurityAnalyzer extends AbstractFileAnalyzer
{
    use DetectsLaravelVersion, MatchesProjectPaths, TracksImportedNames;

    /**
     * Hashing configuration is environment-specific, not applicable in CI.
     */
    public static bool $runInCI = false;

    /** @var array<int, string> */
    private const PASSWORD_PERSISTENCE_METHODS = [
        'insert', 'create', 'update', 'fill', 'forceCreate',
        'updateOrCreate', 'upsert', 'firstOrCreate', 'firstOrNew',
        'forceFill', 'setAttribute', 'updateQuietly', 'createQuietly', 'forceCreateQuietly',
        'insertGetId', 'insertOrIgnore', 'updateOrInsert', 'setRawAttributes',
    ];

    /**
     * Request methods that return one input value by key.
     *
     * @var array<int, string>
     */
    private const REQUEST_INPUT_METHODS = ['input', 'get', 'post', 'query', 'json', 'string', 'str', 'validated'];

    /**
     * The request methods read as raw input everywhere, a bare local assignment included.
     * The others count only as written values.
     *
     * @var array<int, string>
     */
    private const LEGACY_REQUEST_INPUT_METHODS = ['input', 'get', 'post', 'query', 'json'];

    /**
     * Query builder writes whose values argument may be a list of rows rather than one row.
     *
     * @var array<int, string>
     */
    private const MULTI_ROW_METHODS = ['insert', 'insertOrIgnore', 'upsert'];

    /**
     * Persistence methods that build a model instance, so the model's casts apply, whether
     * they are called on the model class, a query builder for it or a model instance.
     *
     * @var array<int, string>
     */
    private const MODEL_BUILDING_METHODS = [
        'create', 'forceCreate', 'updateOrCreate', 'firstOrCreate', 'firstOrNew',
        'createQuietly', 'forceCreateQuietly',
    ];

    /**
     * Persistence methods that apply the model's casts only on a model instance. On a query
     * builder, update() writes the values to the table as given.
     *
     * @var array<int, string>
     */
    private const MODEL_INSTANCE_METHODS = ['update', 'fill', 'forceFill', 'setAttribute', 'updateQuietly'];

    /**
     * Builder methods a chain rooted at the model class may pass through and still build that
     * model, alongside any where...() or orWhere...() constraint.
     *
     * @var array<int, string>
     */
    private const MODEL_QUERY_METHODS = [
        'query', 'newQuery', 'newModelQuery', 'withTrashed', 'onlyTrashed', 'withoutTrashed',
        'withoutGlobalScope', 'withoutGlobalScopes', 'lockForUpdate', 'sharedLock',
    ];

    /**
     * Query methods that fetch a list of stored rows, and those that fetch one.
     *
     * @var array<int, string>
     */
    private const STORED_ROWS_METHODS = ['get', 'cursor', 'lazy', 'lazyById', 'lazyByIdDesc'];

    /** @var array<int, string> */
    private const STORED_RECORD_METHODS = ['first', 'firstOrFail', 'find', 'findOrFail', 'sole'];

    /**
     * Calls that rebind a closure's $this or scope, or register it to be rebound.
     *
     * @var array<int, string>
     */
    private const CLOSURE_BINDING_METHODS = ['bind', 'bindTo', 'call', 'macro', 'mixin'];

    /**
     * Model methods that read a row without changing its attributes.
     *
     * @var array<int, string>
     */
    private const READ_ONLY_MODEL_METHODS = ['getKey', 'getAttribute', 'getOriginal', 'getRawOriginal', 'toArray'];

    /**
     * Builder calls, beyond MODEL_QUERY_METHODS and the where, orderBy, join, having, groupBy
     * and select families, that return the query they narrow or order.
     *
     * @var array<int, string>
     */
    private const QUERY_LINK_METHODS = [
        'on', 'table', 'from', 'distinct', 'with', 'withCount', 'latest', 'oldest',
        'limit', 'take', 'skip', 'offset', 'forPage', 'inRandomOrder', 'reorder', 'addSelect',
    ];

    /**
     * The model Laravel's own config/auth.php authenticates, read when the app has not
     * published the file.
     */
    private const DEFAULT_AUTH_MODEL = 'App\\Models\\User';

    private ?bool $projectUsesPasswordsCache = null;

    private ?ModelCastResolver $castResolver = null;

    private ?EloquentModelDetector $modelDetector = null;

    /**
     * The project's class and trait declarations found so far this run. Only files whose text
     * names a class being asked about are parsed, so the index grows as receivers need it.
     */
    private ?ClassHierarchyIndex $hierarchy = null;

    /** @var array<string, string> folded key => the name as declared */
    private array $declaredNames = [];

    /** @var array<string, bool> folded key => whether the declaration is a class */
    private array $declaredClasses = [];

    /** @var list<string>|false|null the files a declaration may live in, false when a directory could not be read */
    private array|false|null $discoveryFiles = null;

    /** @var array<string, array<string, true>|false> file => its lower-cased whole words, for files not yet indexed */
    private array $fileWords = [];

    /** @var array<string, true> files already parsed into the index */
    private array $indexedFiles = [];

    /** @var array<string, true> lower-cased short names whose mentions have been looked for */
    private array $searchedNames = [];

    /** Whether a file that may declare a searched-for class could not be read or parsed. */
    private bool $discoveryIncomplete = false;

    private ?bool $usesSanctum = null;

    /** @var array<string, bool> lower-cased model FQN => whether it casts password to hashed */
    private array $hashedPasswordModels = [];

    /** @var array<string, list<string>|null> guard name ('' for every guard) => the models it authenticates */
    private array $authModels = [];

    /** @var array{Node\Expr\Array_|null, array<Node>}|false|null config/auth.php's array and AST, false when unpublished */
    private array|false|null $authConfig = null;

    /** @var \WeakMap<Node, list<array{int, int, NameContext}>>|null file root => [start, end, imports] per statement */
    private ?\WeakMap $importScopes = null;

    /** @var \WeakMap<Node, bool>|null file root => whether the file declares a request() function */
    private ?\WeakMap $requestFunctions = null;

    /** @var array<string, list<string>|null> lower-cased class or trait => its project descendants */
    private array $descendants = [];

    /** @var array<int, array{bindings: array<string, list<Node>>, mentions: array<string, list<Node\Expr\Variable>>, reads: array<int, true>, iterations: array<int, true>, loops: array<string, list<Node\Stmt\Foreach_>>, touched: array<string, true>, opaque: bool, reflective: bool}> spl_object_id(function) => what it does with its variables */
    private array $scopeIndexes = [];

    /** @var array<string, bool> "spl_object_id(function):name" => whether every assignment hashes */
    private array $hashedVariables = [];

    /** @var array<string, bool> "spl_object_id(function):name:iterated" => onlyReads() */
    private array $onlyReadVariables = [];

    /** @var array<string, bool> "spl_object_id(function):name" => onlyReadsRows() */
    private array $onlyReadRowLists = [];

    /** @var array<int, Node\FunctionLike> spl_object_id(node) => innermost enclosing function */
    private array $enclosingFunctions = [];

    private ?Node $enclosingFunctionsRoot = null;

    /**
     * Functions that always return a new array, so a variable assigned from one is a plain local array.
     */
    private const ARRAY_RETURNING_FUNCTIONS = [
        'array_chunk', 'array_column', 'array_combine', 'array_diff', 'array_diff_assoc',
        'array_diff_key', 'array_fill', 'array_fill_keys', 'array_filter', 'array_flip',
        'array_intersect', 'array_intersect_assoc', 'array_intersect_key', 'array_keys',
        'array_map', 'array_merge', 'array_merge_recursive', 'array_pad', 'array_replace',
        'array_replace_recursive', 'array_reverse', 'array_slice', 'array_unique',
        'array_values', 'compact',
    ];

    /**
     * Request methods that return an array whatever their arguments.
     */
    private const REQUEST_ARRAY_METHODS = ['only', 'except', 'validate', 'validateWithBag'];

    /**
     * Request methods that return an array when called without a key.
     */
    private const REQUEST_ARRAY_METHODS_WITHOUT_KEY = ['all', 'validated', 'input', 'post'];

    /**
     * Classes a request parameter may be typed as, or extend, for its arrays to count as local.
     */
    private const REQUEST_CLASSES = [
        'illuminate\\http\\request',
        'illuminate\\foundation\\http\\formrequest',
    ];

    /**
     * Functions that read a variable in place without letting it escape: hashing, verifying
     * and measuring a password.
     */
    private const PASSWORD_SAFE_FUNCTIONS = ['bcrypt', 'password_hash', 'password_verify', 'strlen', 'mb_strlen'];

    /**
     * Functions that read or write the local variables they are not handed, so variable flow
     * through a scope that calls one cannot be followed.
     */
    private const SCOPE_OPAQUE_FUNCTIONS = ['compact', 'extract', 'get_defined_vars', 'parse_str', 'func_get_args', 'func_get_arg'];

    /**
     * Variables PHP shares across every scope, so they are never a function's own array.
     */
    private const SUPERGLOBALS = ['_SESSION', '_COOKIE', '_GET', '_POST', '_REQUEST', '_SERVER', '_ENV', '_FILES', 'GLOBALS'];

    /**
     * Validator methods that report the outcome of validation without handing back its data.
     * after() and sometimes() are not among them: their callbacks receive the validator or
     * its data.
     */
    private const VALIDATOR_OUTCOME_METHODS = ['fails', 'passes', 'errors', 'messages'];

    /**
     * Classes whose `$this->validate()` is Laravel's, returning the validated array.
     */
    private const VALIDATE_PROVIDERS = [
        'illuminate\\foundation\\validation\\validatesrequests',
        'livewire\\component',
        'livewire\\volt\\component',
    ];

    private const HASH_FACADE = 'Illuminate\\Support\\Facades\\Hash';

    private const AUTH_FACADE = 'Illuminate\\Support\\Facades\\Auth';

    private const PASSWORD_FACADE = 'Illuminate\\Support\\Facades\\Password';

    private const VALIDATOR_FACADE = 'Illuminate\\Support\\Facades\\Validator';

    private const ARR_CLASS = 'Illuminate\\Support\\Arr';

    /**
     * Auth guard methods that check or rehash a password without storing it raw.
     */
    private const AUTH_GUARD_METHODS = ['attempt', 'attemptWhen', 'once', 'validate', 'logoutOtherDevices'];

    private const AUTHENTICATES_USERS = 'Illuminate\\Foundation\\Auth\\AuthenticatesUsers';

    /** @var array<string, bool> base path and class => whether it is a request class */
    private array $requestClassCache = [];

    /**
     * Per-file memo of scope scans, keyed by scope id and variable name. Scope ids are object
     * ids, which PHP reuses once a file's index is freed, so it is cleared for every file.
     *
     * @var array<string, mixed>
     */
    private array $scopeScanCache = [];

    /**
     * Per-file memo of the names each scope writes indirectly, cleared with the scan cache.
     *
     * @var array<int, array<string, true>>
     */
    private array $indirectlyWrittenCache = [];

    /** @var \WeakMap<Node, array<int, array{Node\Expr\CallLike, int}>>|null file root => spl_object_id(closure) => [call, argument position] */
    private ?\WeakMap $callbackCalls = null;

    public function __construct(
        private ParserInterface $parser
    ) {}

    protected function metadata(): AnalyzerMetadata
    {
        return new AnalyzerMetadata(
            id: 'password-security',
            name: 'Password Security Analyzer',
            description: 'Validates password hashing configuration and password policy enforcement',
            category: Category::Security,
            severity: Severity::Critical,
            tags: ['hashing', 'passwords', 'bcrypt', 'argon2', 'security', 'policy', 'validation'],
            timeToFix: 20
        );
    }

    public function shouldRun(): bool
    {
        $hashingConfig = ConfigFileHelper::getConfigPath(
            $this->getBasePath(),
            'hashing.php',
            fn ($file) => function_exists('config_path') ? config_path($file) : null
        );

        if (file_exists($hashingConfig)) {
            return true;
        }

        $phpFiles = $this->getPhpFiles();

        return ! empty($phpFiles);
    }

    public function getSkipReason(): string
    {
        return 'No hashing configuration file found and no PHP files to scan';
    }

    protected function runAnalysis(): ResultInterface
    {
        $this->projectUsesPasswordsCache = null;
        $this->castResolver = null;
        $this->modelDetector = null;
        $this->hierarchy = null;
        $this->declaredNames = [];
        $this->declaredClasses = [];
        $this->discoveryFiles = null;
        $this->indexedFiles = [];
        $this->fileWords = [];
        $this->searchedNames = [];
        $this->discoveryIncomplete = false;
        $this->usesSanctum = null;
        $this->hashedPasswordModels = [];
        $this->authModels = [];
        $this->authConfig = null;
        $this->importScopes = null;
        $this->requestFunctions = null;
        $this->descendants = [];
        $this->scopeIndexes = [];
        $this->hashedVariables = [];
        $this->onlyReadVariables = [];
        $this->onlyReadRowLists = [];
        $this->enclosingFunctions = [];
        $this->enclosingFunctionsRoot = null;
        $issues = [];

        $this->checkHashingConfig($issues);
        $this->checkWeakHashingInCode($issues);
        $this->checkPasswordPolicyDefaults($issues);
        $this->checkPasswordValidationRules($issues);
        $this->checkPasswordConfirmationTimeout($issues);
        $this->checkPasswordRehashUsage($issues);

        $summary = empty($issues)
            ? 'Password security configuration is strong'
            : sprintf('Found %d password security issue%s', count($issues), count($issues) === 1 ? '' : 's');

        return $this->resultBySeverity($summary, $issues);
    }

    /**
     * @param  array<int, Issue>  $issues
     */
    private function checkHashingConfig(array &$issues): void
    {
        $hashingConfig = ConfigFileHelper::getConfigPath($this->getBasePath(), 'hashing.php', fn ($file) => function_exists('config_path') ? config_path($file) : null);

        if (! file_exists($hashingConfig)) {
            return;
        }

        $configArray = $this->loadHashingConfigArray($hashingConfig);

        if (! is_array($configArray)) {
            return;
        }
        $config = $this->getConfiguration();
        $lineMap = $this->mapConfigKeyLines($hashingConfig);

        $driverValue = $configArray['driver'] ?? null;
        $driver = is_string($driverValue) ? strtolower($driverValue) : null;

        if ($driver !== null && in_array($driver, ['md5', 'sha1', 'sha256'], true)) {
            $issues[] = $this->createIssueWithSnippet(
                message: sprintf('Weak hashing driver "%s" configured', $driver),
                filePath: $hashingConfig,
                lineNumber: $lineMap['driver'] ?? 1,
                severity: Severity::Critical,
                recommendation: 'Use "bcrypt" or "argon2id" as the hashing driver',
                metadata: ['driver' => $driver, 'issue_type' => 'weak_driver']
            );
        }

        $minRounds = $config['bcrypt_min_rounds'];

        $bcrypt = $configArray['bcrypt'] ?? null;
        $bcryptRounds = is_array($bcrypt) ? $this->toWorkFactor($bcrypt['rounds'] ?? null) : null;

        if ($bcryptRounds !== null && $bcryptRounds < $minRounds) {
            $issues[] = $this->createIssueWithSnippet(
                message: sprintf(
                    'Bcrypt rounds (%d) is below recommended minimum of %d',
                    $bcryptRounds,
                    $minRounds
                ),
                filePath: $hashingConfig,
                lineNumber: $lineMap['rounds'] ?? ($lineMap['bcrypt'] ?? 1),
                severity: Severity::Critical,
                recommendation: sprintf(
                    'Set bcrypt rounds to at least %d for better protection against brute-force attacks',
                    $minRounds
                ),
                metadata: [
                    'rounds' => $bcryptRounds,
                    'issue_type' => 'weak_bcrypt_rounds',
                ]
            );
        }

        $isArgonDriver = in_array($driver, ['argon2id', 'argon2i', 'argon'], true);

        if (! $isArgonDriver) {
            return;
        }

        $argon = $configArray['argon'] ?? $configArray['argon2id'] ?? null;

        if (! is_array($argon)) {
            return;
        }

        $argonMemory = $this->toWorkFactor($argon['memory'] ?? null);
        $argonTime = $this->toWorkFactor($argon['time'] ?? null);
        $argonThreads = $this->toWorkFactor($argon['threads'] ?? null);

        $minArgonMemory = $config['argon2_min_memory'];

        if ($argonMemory !== null && $argonMemory < $minArgonMemory) {
            $issues[] = $this->createIssueWithSnippet(
                message: sprintf(
                    'Argon2 memory (%d KB) is below recommended minimum of %d KB',
                    $argonMemory,
                    $minArgonMemory
                ),
                filePath: $hashingConfig,
                lineNumber: $lineMap['memory'] ?? ($lineMap['argon'] ?? 1),
                severity: Severity::Critical,
                recommendation: sprintf(
                    'Set argon2 memory to at least %d KB',
                    $minArgonMemory
                ),
                metadata: [
                    'memory' => $argonMemory,
                    'issue_type' => 'weak_argon2_memory',
                ]
            );
        }

        $minArgonTime = $config['argon2_min_time'];
        if ($argonTime !== null && $argonTime < $minArgonTime) {
            $issues[] = $this->createIssueWithSnippet(
                message: sprintf(
                    'Argon2 time cost (%d) is below recommended minimum of %d',
                    $argonTime,
                    $minArgonTime
                ),
                filePath: $hashingConfig,
                lineNumber: $lineMap['time'] ?? ($lineMap['argon'] ?? 1),
                severity: Severity::Medium,
                recommendation: sprintf(
                    'Set argon2 time cost to at least %d',
                    $minArgonTime
                ),
                metadata: [
                    'time' => $argonTime,
                    'issue_type' => 'weak_argon2_time',
                ]
            );
        }

        $minArgonThreads = $config['argon2_min_threads'];
        if ($argonThreads !== null && $argonThreads < $minArgonThreads) {
            $issues[] = $this->createIssueWithSnippet(
                message: sprintf(
                    'Argon2 threads (%d) is below recommended minimum of %d',
                    $argonThreads,
                    $minArgonThreads
                ),
                filePath: $hashingConfig,
                lineNumber: $lineMap['threads'] ?? ($lineMap['argon'] ?? 1),
                severity: Severity::Low,
                recommendation: sprintf(
                    'Set argon2 threads to at least %d',
                    $minArgonThreads
                ),
                metadata: [
                    'threads' => $argonThreads,
                    'issue_type' => 'weak_argon2_threads',
                ]
            );
        }
    }

    /**
     * @param  array<int, Issue>  $issues
     */
    private function checkWeakHashingInCode(array &$issues): void
    {
        $config = $this->getConfiguration();

        foreach ($this->getPhpFiles() as $file) {
            if ($this->shouldSkipFileForCodeScan($file, $config)) {
                continue;
            }

            $ast = $this->parser->parseFile($file);
            if (empty($ast)) {
                continue;
            }

            $this->detectWeakHashing($file, $ast, $config, $issues);
            $this->detectWeakPasswordHashAlgorithm($file, $ast, $config, $issues);

            // Same-file dehydrateStateUsing() + Hash::make is conclusive on its own:
            // the hash runs before $data reaches any handler, whether the host is a
            // Filament resource page or a standalone Livewire component with InteractsWithForms.
            if ($this->astHasPasswordDehydration($ast)) {
                continue;
            }

            // For Filament resource pages, also check sibling files in the same Pages/
            // directory — CreateRecord pages typically delegate their form definition to
            // the co-located EditRecord page, so the dehydrateStateUsing lives next door.
            if ($this->isFilamentResourcePage($ast) && $this->hasSiblingWithPasswordDehydration($file)) {
                continue;
            }

            // Built only once a file holds a password write that needs it: most files do not.
            $this->scopeScanCache = [];
            $this->indirectlyWrittenCache = [];
            $index = null;
            $scopes = static function () use (&$index, $ast): FunctionScopeIndex {
                return $index ??= new FunctionScopeIndex($ast);
            };

            $this->detectPlainTextPasswordStorage($file, $ast, $scopes, $issues);
            $this->detectPlainTextPasswordInMethodCalls($file, $ast, $issues);
        }
    }

    /**
     * @param  array<Node>  $ast
     * @param  array{bcrypt_min_rounds: int, argon2_min_memory: int, argon2_min_time: int, argon2_min_threads: int, ignored_paths: array<int, string>, allowed_weak_hash_patterns: array<int, string>, password_confirmation_max_timeout: int}  $config
     * @param  array<int, Issue>  $issues
     */
    private function detectWeakHashing(string $file, array $ast, array $config, array &$issues): void
    {
        $weakFunctions = ['md5', 'sha1'];
        $weakHashAlgorithms = ['md5', 'sha1', 'sha256', 'sha384', 'sha512'];

        /** @var array<Node\Expr\FuncCall> $calls */
        $calls = $this->parser->findNodes($ast, Node\Expr\FuncCall::class);

        foreach ($calls as $call) {
            if (! $call instanceof Node\Expr\FuncCall) {
                continue;
            }

            if (! $call->name instanceof Node\Name) {
                continue;
            }

            $func = $call->name->toString();

            if (in_array($func, $weakFunctions, true)) {
                if (empty($call->args) || ! isset($call->args[0]) || ! $call->args[0] instanceof Node\Arg) {
                    continue;
                }

                if (! $this->isPasswordRelatedArgument($call->args[0]->value, $ast)) {
                    continue;
                }

                $lineNumber = $call->getStartLine();
                $lineContent = $this->getLineContent($file, $lineNumber);

                /** @var array<int, string> $allowedPatterns */
                $allowedPatterns = $config['allowed_weak_hash_patterns'];
                if ($lineContent !== null && $this->isAllowedWeakHashPattern($lineContent, $allowedPatterns)) {
                    continue;
                }

                $issues[] = $this->createIssueWithSnippet(
                    message: sprintf('Weak hashing function %s() used for password', $func),
                    filePath: $file,
                    lineNumber: $lineNumber,
                    severity: Severity::Critical,
                    recommendation: 'Use Laravel\'s Hash facade or the bcrypt helper to hash passwords instead of weak or bare PHP hashing functions.',
                    metadata: ['function' => $func, 'issue_type' => 'weak_hash_function']
                );
            } elseif ($func === 'hash') {
                if (count($call->args) < 2
                    || ! isset($call->args[0], $call->args[1])
                    || ! $call->args[0] instanceof Node\Arg
                    || ! $call->args[1] instanceof Node\Arg) {
                    continue;
                }

                $algoArg = $call->args[0]->value;
                if (! $algoArg instanceof Node\Scalar\String_) {
                    continue;
                }

                $algo = strtolower($algoArg->value);
                if (! in_array($algo, $weakHashAlgorithms, true)) {
                    continue;
                }

                if (! $this->isPasswordRelatedArgument($call->args[1]->value, $ast)) {
                    continue;
                }

                $lineNumber = $call->getStartLine();
                $lineContent = $this->getLineContent($file, $lineNumber);

                /** @var array<int, string> $allowedPatterns */
                $allowedPatterns = $config['allowed_weak_hash_patterns'];
                if ($lineContent !== null && $this->isAllowedWeakHashPattern($lineContent, $allowedPatterns)) {
                    continue;
                }

                $issues[] = $this->createIssueWithSnippet(
                    message: sprintf("Weak hashing algorithm hash('%s') used for password", $algo),
                    filePath: $file,
                    lineNumber: $lineNumber,
                    severity: Severity::Critical,
                    recommendation: 'Use Laravel\'s Hash facade or the bcrypt helper to hash passwords instead of weak or bare PHP hashing functions.',
                    metadata: ['function' => 'hash', 'algorithm' => $algo, 'issue_type' => 'weak_hash_function']
                );
            }
        }
    }

    /**
     * @param  array<Node>  $ast
     * @param  array{bcrypt_min_rounds: int, argon2_min_memory: int, argon2_min_time: int, argon2_min_threads: int, ignored_paths: array<int, string>, allowed_weak_hash_patterns: array<int, string>, password_confirmation_max_timeout: int}  $config
     * @param  array<int, Issue>  $issues
     */
    private function detectWeakPasswordHashAlgorithm(string $file, array $ast, array $config, array &$issues): void
    {
        $safeConstants = ['PASSWORD_DEFAULT', 'PASSWORD_BCRYPT', 'PASSWORD_ARGON2I', 'PASSWORD_ARGON2ID'];

        // Since PHP 7.4 the algorithm constants are these string ids, so the
        // literal ids select the same algorithms.
        $safeAlgorithmIds = [
            '2y' => 'PASSWORD_BCRYPT',
            'argon2i' => 'PASSWORD_ARGON2I',
            'argon2id' => 'PASSWORD_ARGON2ID',
        ];

        // PHP still accepts the integer ids from before 7.4, with 0 (like null)
        // selecting the default algorithm.
        $legacyAlgorithmIds = [
            0 => 'PASSWORD_DEFAULT',
            1 => 'PASSWORD_BCRYPT',
            2 => 'PASSWORD_ARGON2I',
            3 => 'PASSWORD_ARGON2ID',
        ];

        /** @var array<Node\Expr\FuncCall> $calls */
        $calls = $this->parser->findNodes($ast, Node\Expr\FuncCall::class);

        foreach ($calls as $call) {
            if (! $call instanceof Node\Expr\FuncCall) {
                continue;
            }

            if (! $call->name instanceof Node\Name || $call->name->toString() !== 'password_hash') {
                continue;
            }

            $passwordArg = $this->findCallArgument($call, 0, 'password');

            if ($passwordArg === null || ! $this->isPasswordRelatedArgument($passwordArg, $ast)) {
                continue;
            }

            $algoArg = $this->findCallArgument($call, 1, 'algo');

            if ($algoArg === null) {
                continue;
            }

            $algoName = null;
            if ($algoArg instanceof Node\Expr\ConstFetch
                && in_array($algoArg->name->toString(), $safeConstants, true)) {
                $algoName = $algoArg->name->toString();
            } elseif ($algoArg instanceof Node\Expr\ConstFetch
                && strtolower($algoArg->name->toString()) === 'null') {
                $algoName = 'PASSWORD_DEFAULT';
            } elseif ($algoArg instanceof Node\Scalar\String_
                && isset($safeAlgorithmIds[$algoArg->value])) {
                $algoName = $safeAlgorithmIds[$algoArg->value];
            } elseif ($algoArg instanceof Node\Scalar\Int_
                && isset($legacyAlgorithmIds[$algoArg->value])) {
                $algoName = $legacyAlgorithmIds[$algoArg->value];
            }

            if ($algoName === null) {
                $issues[] = $this->createIssueWithSnippet(
                    message: 'password_hash() called with potentially weak or unknown algorithm',
                    filePath: $file,
                    lineNumber: $call->getStartLine(),
                    severity: Severity::Critical,
                    recommendation: 'Use PASSWORD_DEFAULT, PASSWORD_BCRYPT, or PASSWORD_ARGON2ID as the algorithm argument',
                    metadata: ['issue_type' => 'weak_password_hash_algorithm']
                );

                continue;
            }

            $optionsArg = $this->findCallArgument($call, 2, 'options');

            if ($optionsArg instanceof Node\Expr\Array_) {
                $this->validatePasswordHashOptions($file, $call, $optionsArg, $algoName, $config, $issues);
            }
        }
    }

    /**
     * Find a call argument by parameter name when it is passed by name, or by
     * position otherwise. Positional arguments precede named ones, so a named
     * argument never occupies the position of another parameter. An unpacked
     * argument at or before the parameter stands in for it, so the caller sees
     * an expression it cannot resolve rather than a missing argument.
     */
    private function findCallArgument(Node\Expr\FuncCall $call, int $position, string $name): ?Node\Expr
    {
        foreach ($call->args as $index => $arg) {
            if (! $arg instanceof Node\Arg) {
                return null;
            }

            if ($arg->unpack) {
                return $arg->value;
            }

            if ($arg->name !== null) {
                if ($arg->name->toString() === $name) {
                    return $arg->value;
                }

                continue;
            }

            if ($index === $position) {
                return $arg->value;
            }
        }

        return null;
    }

    /**
     * @param  array{bcrypt_min_rounds: int, argon2_min_memory: int, argon2_min_time: int, argon2_min_threads: int, ignored_paths: array<int, string>, allowed_weak_hash_patterns: array<int, string>, password_confirmation_max_timeout: int}  $config
     * @param  array<int, Issue>  $issues
     */
    private function validatePasswordHashOptions(
        string $file,
        Node\Expr\FuncCall $call,
        Node\Expr\Array_ $optionsArray,
        string $algoName,
        array $config,
        array &$issues
    ): void {
        if ($algoName === 'PASSWORD_DEFAULT') {
            $issues[] = $this->createIssueWithSnippet(
                message: 'password_hash() uses PASSWORD_DEFAULT with an explicit options array; options are algorithm-specific and may become invalid if PHP changes the default algorithm',
                filePath: $file,
                lineNumber: $call->getStartLine(),
                severity: Severity::Info,
                recommendation: "Use Laravel's Hash facade to hash passwords, or specify an explicit algorithm constant such as PASSWORD_BCRYPT or PASSWORD_ARGON2ID when algorithm-specific options are needed.",
                metadata: ['issue_type' => 'password_default_with_options']
            );

            return;
        }

        $isBcrypt = $algoName === 'PASSWORD_BCRYPT';
        $isArgon = in_array($algoName, ['PASSWORD_ARGON2I', 'PASSWORD_ARGON2ID'], true);

        $validKeys = $isBcrypt
            ? ['cost']
            : ($isArgon ? ['memory_cost', 'time_cost', 'threads'] : []);

        $unknownKeys = [];
        foreach ($optionsArray->items as $item) {
            if (! $item instanceof Node\Expr\ArrayItem) {
                continue;
            }

            $key = $this->extractPasswordHashArrayKey($item->key);
            if ($key === null) {
                continue;
            }

            if (! in_array($key, $validKeys, true)) {
                $unknownKeys[] = $key;
            }

            $value = $this->extractLiteralWorkFactor($item->value);
            if ($value === null) {
                continue;
            }

            if ($isBcrypt && $key === 'cost' && $value < $config['bcrypt_min_rounds']) {
                $issues[] = $this->createIssueWithSnippet(
                    message: sprintf(
                        'password_hash() bcrypt cost (%d) is below recommended minimum of %d',
                        $value,
                        $config['bcrypt_min_rounds']
                    ),
                    filePath: $file,
                    lineNumber: $item->getStartLine(),
                    severity: Severity::Critical,
                    recommendation: sprintf(
                        'Set bcrypt cost to at least %d for better protection against brute-force attacks',
                        $config['bcrypt_min_rounds']
                    ),
                    metadata: ['cost' => $value, 'issue_type' => 'weak_password_hash_bcrypt_cost']
                );
            }

            if ($isArgon && $key === 'memory_cost' && $value < $config['argon2_min_memory']) {
                $issues[] = $this->createIssueWithSnippet(
                    message: sprintf(
                        'password_hash() argon2 memory_cost (%d KB) is below recommended minimum of %d KB',
                        $value,
                        $config['argon2_min_memory']
                    ),
                    filePath: $file,
                    lineNumber: $item->getStartLine(),
                    severity: Severity::Critical,
                    recommendation: sprintf(
                        'Set argon2 memory_cost to at least %d KB',
                        $config['argon2_min_memory']
                    ),
                    metadata: ['memory_cost' => $value, 'issue_type' => 'weak_password_hash_argon2_memory']
                );
            }

            if ($isArgon && $key === 'time_cost' && $value < $config['argon2_min_time']) {
                $issues[] = $this->createIssueWithSnippet(
                    message: sprintf(
                        'password_hash() argon2 time_cost (%d) is below recommended minimum of %d',
                        $value,
                        $config['argon2_min_time']
                    ),
                    filePath: $file,
                    lineNumber: $item->getStartLine(),
                    severity: Severity::Medium,
                    recommendation: sprintf(
                        'Set argon2 time_cost to at least %d',
                        $config['argon2_min_time']
                    ),
                    metadata: ['time_cost' => $value, 'issue_type' => 'weak_password_hash_argon2_time']
                );
            }

            if ($isArgon && $key === 'threads' && $value < $config['argon2_min_threads']) {
                $issues[] = $this->createIssueWithSnippet(
                    message: sprintf(
                        'password_hash() argon2 threads (%d) is below recommended minimum of %d',
                        $value,
                        $config['argon2_min_threads']
                    ),
                    filePath: $file,
                    lineNumber: $item->getStartLine(),
                    severity: Severity::Low,
                    recommendation: sprintf(
                        'Set argon2 threads to at least %d',
                        $config['argon2_min_threads']
                    ),
                    metadata: ['threads' => $value, 'issue_type' => 'weak_password_hash_argon2_threads']
                );
            }
        }

        if (! empty($unknownKeys)) {
            $issues[] = $this->createIssueWithSnippet(
                message: sprintf('password_hash() options contain unknown key(s): %s', implode(', ', $unknownKeys)),
                filePath: $file,
                lineNumber: $call->getStartLine(),
                severity: Severity::Info,
                recommendation: sprintf('Valid options for %s are: %s. Remove unrecognized keys.', $algoName, implode(', ', $validKeys)),
                metadata: ['issue_type' => 'unknown_password_hash_options', 'unknown_keys' => $unknownKeys]
            );
        }
    }

    /**
     * Read a password_hash() option value written as an integer, float or
     * numeric string literal, or an (int) cast of one.
     */
    private function extractLiteralWorkFactor(Node\Expr $value): ?int
    {
        if ($value instanceof Node\Expr\Cast\Int_) {
            $value = $value->expr;
        }

        if ($value instanceof Node\Scalar\Int_
            || $value instanceof Node\Scalar\Float_
            || $value instanceof Node\Scalar\String_
        ) {
            return $this->toWorkFactor($value->value);
        }

        return null;
    }

    /**
     * Read a hashing work factor as the integer PHP hashes with. A value read
     * through env() arrives as a string, and password_hash() converts a numeric
     * string or a float to an integer, so both count as that integer; anything
     * else is not a work factor this check can grade.
     */
    private function toWorkFactor(mixed $value): ?int
    {
        if (is_int($value)) {
            return $value;
        }

        if (is_float($value)) {
            // Casting a float outside the integer range wraps around, so such a
            // value would read as a small, weak factor it does not have.
            if (! is_finite($value) || $value < (float) PHP_INT_MIN || $value >= (float) PHP_INT_MAX) {
                return null;
            }

            return (int) $value;
        }

        if (! is_string($value)) {
            return null;
        }

        $value = trim($value);

        if (! is_numeric($value)) {
            return null;
        }

        return $this->toWorkFactor(+$value);
    }

    /**
     * Extract a string key from an array item key node.
     */
    private function extractPasswordHashArrayKey(?Node\Expr $keyNode): ?string
    {
        if ($keyNode === null) {
            return null;
        }

        if ($keyNode instanceof Node\Scalar\String_) {
            return $keyNode->value;
        }

        return null;
    }

    /**
     * @param  array<Node>  $ast
     * @param  \Closure(): FunctionScopeIndex  $scopes
     * @param  array<int, Issue>  $issues
     */
    private function detectPlainTextPasswordStorage(string $file, array $ast, \Closure $scopes, array &$issues): void
    {
        /** @var array<Node\Expr\Assign> $assignments */
        $assignments = $this->parser->findNodes($ast, Node\Expr\Assign::class);

        $hasherVars = $this->findHasherVariables($assignments);
        $taintedVars = $this->findTaintedPasswordVariables($assignments, $hasherVars, $ast);
        $legacyTaintedVars = $this->findTaintedPasswordVariables($assignments, $hasherVars, $ast, true);
        $plaintextVars = array_values(array_unique($this->findPlaintextPasswordArrayVariables($assignments, $hasherVars, $ast, $taintedVars)));

        foreach ($assignments as $assign) {
            if (! $assign instanceof Node\Expr\Assign) {
                continue;
            }

            if (! $this->isPasswordAssignmentTarget($assign->var)) {
                continue;
            }

            if ($this->isHashedValue($assign->expr, $hasherVars)) {
                continue;
            }

            // A write to a model's password stores the value, so every raw input counts. A
            // property of anything else is read with the original request inputs alone, and a
            // local or array element exactly as before.
            $raw = match (true) {
                ! $assign->var instanceof Node\Expr\PropertyFetch => $this->isRawPasswordInput($assign->expr, $ast, true)
                    || $this->isTaintedVariable($assign->expr, $legacyTaintedVars),
                $this->isModelReceiver($assign->var->var, $ast) => $this->holdsPlaintext($assign->expr, $taintedVars, $ast),
                default => $this->holdsPlaintext($assign->expr, $legacyTaintedVars, $ast, true),
            };

            if (! $raw) {
                continue;
            }

            if ($assign->var instanceof Node\Expr\PropertyFetch
                && $this->modelsHashPassword($this->instanceModels($assign->var->var, $ast))) {
                continue;
            }

            if ($this->isLocalPasswordWriteNotStoredHere($assign, $scopes(), $plaintextVars)) {
                continue;
            }

            $issues[] = $this->createIssueWithSnippet(
                message: 'Potential plain-text password storage detected',
                filePath: $file,
                lineNumber: $assign->getStartLine(),
                severity: Severity::Critical,
                recommendation: 'Always hash passwords using Laravel\'s Hash facade or the bcrypt helper before storing them.',
                metadata: ['issue_type' => 'plain_text_password']
            );
        }
    }

    /**
     * @param  array<Node>  $ast
     * @param  array<int, Issue>  $issues
     */
    private function detectPlainTextPasswordInMethodCalls(string $file, array $ast, array &$issues): void
    {
        /** @var array<Node\Expr\Assign> $assignments */
        $assignments = $this->parser->findNodes($ast, Node\Expr\Assign::class);
        $hasherVars = $this->findHasherVariables($assignments);
        $taintedVars = $this->findTaintedPasswordVariables($assignments, $hasherVars, $ast);
        $plaintextVars = array_values(array_unique($this->findPlaintextPasswordArrayVariables($assignments, $hasherVars, $ast, $taintedVars)));

        $methodCalls = [
            ...$this->parser->findNodes($ast, Node\Expr\MethodCall::class),
            ...$this->parser->findNodes($ast, Node\Expr\NullsafeMethodCall::class),
        ];

        foreach ($methodCalls as $call) {
            if (! $call instanceof Node\Expr\MethodCall && ! $call instanceof Node\Expr\NullsafeMethodCall) {
                continue;
            }

            if (! $call->name instanceof Node\Identifier
                || ! in_array($call->name->name, self::PASSWORD_PERSISTENCE_METHODS, true)) {
                continue;
            }

            $before = count($issues);
            $this->checkArgsForPlaintextPassword($file, $call->name->name, $call->args, $call->getStartLine(), $hasherVars, $plaintextVars, $taintedVars, $ast, $issues);

            // The receiver is resolved only for a call that would be reported.
            if (count($issues) > $before && $this->modelsHashPassword($this->methodCallModels($call, $call->name->name, $ast))) {
                array_splice($issues, $before);
            }
        }

        /** @var array<Node\Expr\StaticCall> $staticCalls */
        $staticCalls = $this->parser->findNodes($ast, Node\Expr\StaticCall::class);

        foreach ($staticCalls as $call) {
            if (! $call instanceof Node\Expr\StaticCall) {
                continue;
            }

            if (! $call->name instanceof Node\Identifier
                || ! in_array($call->name->name, self::PASSWORD_PERSISTENCE_METHODS, true)) {
                continue;
            }

            $before = count($issues);
            $this->checkArgsForPlaintextPassword($file, $call->name->name, $call->args, $call->getStartLine(), $hasherVars, $plaintextVars, $taintedVars, $ast, $issues);

            if (count($issues) > $before
                && $call->class instanceof Node\Name
                && $this->modelsHashPassword($this->staticCallModels($call->class, $call->name->name, $call, $ast))) {
                array_splice($issues, $before);
            }
        }
    }

    /**
     * The models a static persistence call writes through. On a named class, only a method
     * that builds a model applies its casts. On parent::, self:: or static::, a method that
     * builds a model runs for the enclosing class or a subclass, and an instance method runs
     * on $this.
     *
     * @param  array<Node>  $ast
     * @return list<string>|null
     */
    private function staticCallModels(Node\Name $class, string $method, Node\Expr\StaticCall $call, array $ast): ?array
    {
        if (in_array($method, self::MODEL_BUILDING_METHODS, true)) {
            return $class->isSpecialClassName()
                ? $this->enclosingClassModels($call, $ast, false)
                : $this->listOf($this->classModel($class, $ast));
        }

        if (in_array($method, self::MODEL_INSTANCE_METHODS, true) && $class->isSpecialClassName()) {
            return $this->enclosingClassModels($call, $ast, true);
        }

        return null;
    }

    /**
     * Whether an expression provably holds an Eloquent model: every class instanceModels()
     * resolves it to is a project model.
     *
     * @param  array<Node>  $ast
     */
    private function isModelReceiver(Node\Expr $expr, array $ast): bool
    {
        $models = $this->instanceModels($expr, $ast);
        $detector = $this->modelDetector();

        if ($models === null || $models === [] || $detector === null) {
            return false;
        }

        foreach ($models as $model) {
            if (! $detector->provablyExtendsModel($model, $this->getBasePath())) {
                return false;
            }
        }

        return true;
    }

    /**
     * Whether a password written through a receiver is hashed whichever of its possible models
     * it lands in. Null, or no models, is a receiver that could not be resolved, and keeps the
     * finding.
     *
     * @param  list<string>|null  $models
     */
    private function modelsHashPassword(?array $models): bool
    {
        if ($models === null || $models === []) {
            return false;
        }

        foreach ($models as $model) {
            if (! $this->modelHashesPassword($model)) {
                return false;
            }
        }

        return true;
    }

    /**
     * @return list<string>|null
     */
    private function listOf(?string $model): ?array
    {
        return $model === null ? null : [$model];
    }

    /**
     * Whether a password written to $modelFqn is hashed by the model itself in setAttribute()
     * before it is stored. setAttribute() runs a set mutator for `password` instead of the
     * cast, so when the class or a project parent declares one, the mutators have to provably
     * hash the value. Otherwise the class has to be a project model whose casts provably map
     * `password` to `hashed`.
     *
     * Laravel added the hashed cast in 10.10.0. Before it, `hashed` is an unknown cast type and
     * the value is stored as given.
     */
    private function modelHashesPassword(string $modelFqn): bool
    {
        $key = strtolower($modelFqn);

        if (! array_key_exists($key, $this->hashedPasswordModels)) {
            $this->hashedPasswordModels[$key] = $this->readModelHashesPassword($modelFqn);
        }

        return $this->hashedPasswordModels[$key];
    }

    private function readModelHashesPassword(string $modelFqn): bool
    {
        $resolver = $this->castResolver();
        if ($resolver === null) {
            return false;
        }

        $mutator = $resolver->setMutatorsHash($modelFqn, 'password', $this->getBasePath(), fn (Node\Expr $value): bool => $this->isAlwaysHashed($value));

        if ($mutator !== null) {
            return $mutator;
        }

        if (version_compare(app()->version(), '10.10.0', '<')) {
            return false;
        }

        $cast = $resolver->castFor($modelFqn, 'password', $this->getBasePath(), $this->isLaravel11OrNewer());

        return $cast !== null && strtolower(trim($cast)) === 'hashed';
    }

    /**
     * The resolver needs the concrete parser to locate project classes, so a parser behind
     * any other implementation of the interface proves no cast and every finding stays.
     */
    private function castResolver(): ?ModelCastResolver
    {
        $detector = $this->modelDetector();

        if ($this->castResolver === null && $detector !== null) {
            $this->castResolver = new ModelCastResolver($detector);
        }

        return $this->castResolver;
    }

    private function modelDetector(): ?EloquentModelDetector
    {
        if ($this->modelDetector === null && $this->parser instanceof AstParser) {
            $this->modelDetector = new EloquentModelDetector($this->parser);
        }

        return $this->modelDetector;
    }

    /**
     * The models a variable typed as $fqn may hold: the class itself, and, unless it is final,
     * every project class extending it, any of which may override its casts or add a mutator.
     * Null when the project's classes could not all be read.
     *
     * @return list<string>|null
     */
    private function typedModels(string $fqn): ?array
    {
        $declaration = $this->modelDetector()?->findProjectClass($fqn, $this->getBasePath());

        if ($declaration !== null && $declaration[0]->isFinal()) {
            return [$fqn];
        }

        $models = $this->projectDescendants($fqn);

        return $models === null ? null : [$fqn, ...$models];
    }

    /**
     * The project classes that extend $fqn, or use it as a trait, directly or through other
     * project classes and traits, as declared. Null when a file that may declare one could not
     * be read.
     *
     * @return list<string>|null
     */
    private function projectDescendants(string $fqn): ?array
    {
        // A class or trait's descendants all name it, so its own search finds every one;
        // later searches only add classes outside its hierarchy.
        if ($this->discoveryIncomplete) {
            return null;
        }

        $key = strtolower($fqn);

        if (! array_key_exists($key, $this->descendants)) {
            $this->descendants[$key] = $this->readDescendants($fqn);
        }

        // discoverDescendants() answers null for the search that finds discovery incomplete.
        return $this->descendants[$key];
    }

    /**
     * @return list<string>|null
     */
    private function readDescendants(string $fqn): ?array
    {
        $hierarchy = $this->discoverDescendants($fqn);
        if ($hierarchy === null) {
            return null;
        }

        $descendants = [];

        foreach (array_keys($hierarchy->descendantsOf($fqn)) as $key) {
            if ($this->declaredClasses[$key] ?? false) {
                $descendants[] = $this->declaredNames[$key];
            }
        }

        return $descendants;
    }

    /**
     * Index every declaration that may descend from $fqn. A declaration names its parent or
     * trait in its file's text, under an alias only after naming it in the `use` line, so only
     * files mentioning a searched-for short name, as a whole word and without regard to case,
     * are parsed. Each descendant found adds its own short name to the search, until a pass
     * finds nothing new, so grandchildren are reached too. An anonymous class is indexed under
     * a name no class can have, so a hierarchy holding one proves nothing about its parent.
     */
    private function discoverDescendants(string $fqn): ?ClassHierarchyIndex
    {
        $files = $this->discoveryFiles();
        $hierarchy = $this->hierarchy ??= new ClassHierarchyIndex;

        if ($files === false || $this->discoveryIncomplete) {
            return null;
        }

        $pending = [$this->shortClassName($fqn)];

        // The names this search has followed. A name another search already looked for has its
        // files indexed, but this search still follows its own descendants through it.
        $followed = [];

        while ($pending !== []) {
            $names = [];
            $patterns = [];
            $widened = false;

            foreach ($pending as $name) {
                $folded = strtolower($name);
                if ($name === '' || isset($followed[$folded])) {
                    continue;
                }

                $followed[$folded] = true;
                $widened = true;

                if (isset($this->searchedNames[$folded])) {
                    continue;
                }

                $this->searchedNames[$folded] = true;

                // A name with a byte \w does not match is not one word of the text's.
                if (preg_match('/^\w+$/', $folded) === 1) {
                    $names[] = $folded;
                } else {
                    $patterns[] = preg_quote($name, '/');
                }
            }

            if (! $widened) {
                break;
            }

            // \b needs a word character on one side, which a UTF-8 byte is not, so identifier
            // bytes are matched around the name instead. Class names fold ASCII case only.
            $mentions = $patterns === [] ? null : '/(?<![A-Za-z0-9_\x80-\xff])(?:'.implode('|', $patterns).')(?![A-Za-z0-9_\x80-\xff])/i';
            $pending = [];

            foreach (($names === [] && $patterns === []) ? [] : $files as $file) {
                if (isset($this->indexedFiles[$file])) {
                    continue;
                }

                $words = $this->fileWords[$file] ??= $this->readWords($file);
                if ($words === false) {
                    $this->discoveryIncomplete = true;

                    return null;
                }

                if (! $this->mentionsAny($words, $names) && ! $this->matchesText($file, $mentions)) {
                    continue;
                }

                $this->indexedFiles[$file] = true;
                unset($this->fileWords[$file]);

                if (! $this->indexDeclarations($file, $hierarchy)) {
                    $this->discoveryIncomplete = true;

                    return null;
                }
            }

            // Only a declaration that descends from $fqn can have descendants of its own that
            // matter, so only its name widens the next pass.
            foreach (array_keys($hierarchy->descendantsOf($fqn)) as $key) {
                $pending[] = $this->shortClassName($this->declaredNames[$key]);
            }
        }

        return $hierarchy;
    }

    /**
     * The whole words a file's text holds, lower-cased, read once a run however many classes
     * are searched for: a name is mentioned as a whole word exactly when it is one of them.
     * False when the file cannot be read.
     *
     * @return array<string, true>|false
     */
    private function readWords(string $file): array|false
    {
        $content = FileParser::readFile($file);
        if ($content === null || preg_match_all('/\w+/', strtolower($content), $matches) === false) {
            return false;
        }

        return array_fill_keys($matches[0], true);
    }

    private function matchesText(string $file, ?string $pattern): bool
    {
        if ($pattern === null) {
            return false;
        }

        $content = FileParser::readFile($file);

        return $content === null || preg_match($pattern, $content) === 1;
    }

    /**
     * @param  array<string, true>  $words
     * @param  list<string>  $names  lower-cased short class names
     */
    private function mentionsAny(array $words, array $names): bool
    {
        foreach ($names as $name) {
            if (isset($words[$name])) {
                return true;
            }
        }

        return false;
    }

    /**
     * Record a file's class and trait declarations: each one's parent and the traits it uses,
     * resolved through the imports in effect where it is declared. False when the file does
     * not parse.
     */
    private function indexDeclarations(string $file, ClassHierarchyIndex $hierarchy): bool
    {
        $ast = $this->parser->parseFile($file);
        if ($ast === []) {
            return false;
        }

        /** @var array<Node\Stmt\ClassLike> $declarations */
        $declarations = $this->parser->findNodes($ast, Node\Stmt\ClassLike::class);

        foreach ($declarations as $declaration) {
            if (! $declaration instanceof Node\Stmt\Class_ && ! $declaration instanceof Node\Stmt\Trait_) {
                continue;
            }

            $this->startTrackingImports();
            $this->trackImportsUntil($ast, $declaration);
            $fqn = $this->declarationFqn($declaration) ?? 'class@anonymous '.$file.':'.$declaration->getStartLine();

            $parent = $declaration instanceof Node\Stmt\Class_ && $declaration->extends !== null
                ? $this->classModel($declaration->extends, $ast)
                : null;

            $traits = [];
            foreach ($declaration->getTraitUses() as $use) {
                foreach ($use->traits as $trait) {
                    $traits[] = $this->classModel($trait, $ast) ?? $trait->toString();
                }
            }

            $key = $hierarchy->record($fqn, $parent, $traits);
            $this->declaredNames[$key] = $fqn;
            $this->declaredClasses[$key] = $declaration instanceof Node\Stmt\Class_;
        }

        return true;
    }

    private function shortClassName(string $fqn): string
    {
        $position = strrpos($fqn, '\\');

        return $position === false ? $fqn : substr($fqn, $position + 1);
    }

    /**
     * The files a project declaration may live in: the analyzed files, and every PHP file
     * under app/, where project models live whatever paths the analysis is scoped to. app/ is
     * walked without the exclude patterns, which decide where findings are reported, not which
     * classes exist. False when a walk had to skip a directory it could not read, since a
     * class declared there would go unseen.
     *
     * @return list<string>|false
     */
    private function discoveryFiles(): array|false
    {
        if ($this->discoveryFiles !== null) {
            return $this->discoveryFiles;
        }

        $files = [];

        foreach ($this->getPhpFiles() as $file) {
            $files[realpath($file) ?: $file] = $file;
        }

        if ($this->getUnreadablePaths() !== []) {
            return $this->discoveryFiles = false;
        }

        // A clone walks app/ with this analyzer's base path, without disturbing the paths
        // and exclude patterns this one analyzes with.
        $appWalker = clone $this;
        $appWalker->setPaths(['app']);
        $appWalker->setExcludePatterns([]);

        foreach ($appWalker->getPhpFiles() as $file) {
            $files[realpath($file) ?: $file] ??= $file;
        }

        if ($appWalker->getUnreadablePaths() !== []) {
            return $this->discoveryFiles = false;
        }

        return $this->discoveryFiles = array_values($files);
    }

    /**
     * Whether the app requires laravel/sanctum, read from composer.lock or composer.json.
     */
    private function usesSanctum(): bool
    {
        if ($this->usesSanctum !== null) {
            return $this->usesSanctum;
        }

        if (PackageDetector::hasSanctum($this->getBasePath())) {
            return $this->usesSanctum = true;
        }

        $content = FileParser::readFile(rtrim($this->getBasePath(), '/').'/composer.json');
        $json = $content === null ? null : json_decode($content, true);

        if (! is_array($json)) {
            return $this->usesSanctum = false;
        }

        foreach (['require', 'require-dev'] as $section) {
            if (is_array($json[$section] ?? null) && array_key_exists('laravel/sanctum', $json[$section])) {
                return $this->usesSanctum = true;
            }
        }

        return $this->usesSanctum = false;
    }

    /**
     * The models a persistence method call may write through, or null when they cannot be
     * proven.
     *
     * The model-building methods apply the casts on a model instance or on a query rooted at
     * the model class. update() and fill() apply them only on a model instance, since update()
     * on a query writes the values to the table as given.
     *
     * @param  array<Node>  $ast
     * @return list<string>|null
     */
    private function methodCallModels(Node\Expr\MethodCall|Node\Expr\NullsafeMethodCall $call, string $method, array $ast): ?array
    {
        if (in_array($method, self::MODEL_BUILDING_METHODS, true)) {
            return $this->instanceModels($call->var, $ast) ?? $this->listOf($this->queryRootModel($call->var, $ast));
        }

        if (in_array($method, self::MODEL_INSTANCE_METHODS, true)) {
            return $this->instanceModels($call->var, $ast);
        }

        return null;
    }

    /**
     * The model class a query chain such as `Model::query()` or `Model::where(...)` is rooted
     * at. Every link has to be a query method, so that no relation or other call can hand the
     * chain to a different model.
     *
     * @param  array<Node>  $ast
     */
    private function queryRootModel(Node\Expr $expr, array $ast): ?string
    {
        while ($expr instanceof Node\Expr\MethodCall) {
            if (! $expr->name instanceof Node\Identifier || ! $this->isModelQueryMethod($expr->name->name)) {
                return null;
            }

            $expr = $expr->var;
        }

        if (! $expr instanceof Node\Expr\StaticCall
            || ! $expr->name instanceof Node\Identifier
            || ! $this->isModelQueryMethod($expr->name->name)
            || ! $expr->class instanceof Node\Name) {
            return null;
        }

        return $this->classModel($expr->class, $ast);
    }

    private function isModelQueryMethod(string $method): bool
    {
        return in_array($method, self::MODEL_QUERY_METHODS, true)
            || preg_match('/^(?:orW|w)here(?:[A-Z]|$)/', $method) === 1;
    }

    /**
     * The fully qualified class a name written in the file resolves to, through the
     * namespace and imports in effect where it is written. Null for self, static and parent,
     * which name a class the call site does not show.
     *
     * @param  array<Node>  $ast
     */
    private function classModel(Node\Name $name, array $ast): ?string
    {
        if ($name->isSpecialClassName()) {
            return null;
        }

        return ltrim($this->importsFor($name, $ast)->getResolvedClassName($name)->toString(), '\\');
    }

    /**
     * The imports in effect at $node: from the per-file table when the node carries a position,
     * otherwise tracked up to it.
     *
     * @param  array<Node>  $ast
     */
    private function importsFor(Node $node, array $ast): NameContext
    {
        $imports = $this->importsAt($node, $ast);

        if ($imports === null) {
            $this->startTrackingImports();
            $this->trackImportsUntil($ast, $node);
            $imports = $this->importedNames;
        }

        return $imports;
    }

    /**
     * The imports in effect at $node, read off a table built once per file: the state
     * trackImportsUntil() reaches at each top-level or namespace-level statement, in the order
     * the file writes them, so a `use` applies only from its own position on. The statement
     * holding $node is found by file position. Null when the node carries no position.
     *
     * @param  array<Node>  $ast
     */
    private function importsAt(Node $node, array $ast): ?NameContext
    {
        $root = $ast[0] ?? null;
        $position = $node->getStartFilePos();

        if ($root === null || $position < 0) {
            return null;
        }

        $cache = $this->importScopes ??= new \WeakMap;

        if (! isset($cache[$root])) {
            $this->startTrackingImports();
            $built = [];
            $this->collectImportScopes($ast, $built);
            $cache[$root] = $built;
        }

        $scopes = $cache[$root];
        $low = 0;
        $high = count($scopes) - 1;

        while ($low <= $high) {
            $middle = intdiv($low + $high, 2);
            [$start, $end, $imports] = $scopes[$middle];

            if ($position < $start) {
                $high = $middle - 1;
            } elseif ($position > $end) {
                $low = $middle + 1;
            } else {
                return $imports;
            }
        }

        return null;
    }

    /**
     * @param  array<Node>  $stmts
     * @param  list<array{int, int, NameContext}>  $scopes
     */
    private function collectImportScopes(array $stmts, array &$scopes): void
    {
        foreach ($stmts as $stmt) {
            $this->trackImports($stmt);

            if ($stmt instanceof Node\Stmt\Namespace_) {
                $this->collectImportScopes($stmt->stmts, $scopes);

                continue;
            }

            $scopes[] = [$stmt->getStartFilePos(), $stmt->getEndFilePos(), clone $this->importedNames];
        }
    }

    /**
     * The model class of an expression known to hold a model instance: a variable whose
     * enclosing function declares it as a parameter typed with the class, or the
     * authenticated user. No other inference is attempted.
     *
     * @param  array<Node>  $ast
     * @return list<string>|null
     */
    private function instanceModels(Node\Expr $expr, array $ast): ?array
    {
        if (! $expr instanceof Node\Expr\Variable) {
            return $this->authenticatedUserModels($expr, $ast);
        }

        if ($expr->name === 'this') {
            return $this->enclosingClassModels($expr, $ast, true);
        }

        $declared = $this->declaringParameter($expr, $ast);
        if ($declared === null) {
            return null;
        }

        [$scope, $position, $param] = $declared;

        if ($param->type === null) {
            return $position === 0 ? $this->resetCallbackModels($scope, $ast) : null;
        }

        $type = $this->paramClass($param, $ast);

        return $type === null ? null : $this->typedModels($type);
    }

    /**
     * The models $this may be at $node: the class whose method holds it, or any project
     * subclass. A closure or arrow function inherits the method's $this unless it is static
     * or the method rebinds or registers a closure. A static method has no $this, though its
     * class scope still serves a model-building parent::, self:: or static:: call. In a trait,
     * $this is any project class using it, directly or through another trait, or a subclass of
     * one. Null in an anonymous class, outside a class, or in a trait no project class uses.
     *
     * @param  array<Node>  $ast
     * @return list<string>|null
     */
    private function enclosingClassModels(Node $node, array $ast, bool $needsInstance): ?array
    {
        $scope = $this->enclosingFunction($node, $ast);
        $nested = false;

        while ($scope instanceof Node\Expr\Closure || $scope instanceof Node\Expr\ArrowFunction) {
            if ($needsInstance && $scope->static) {
                return null;
            }

            $nested = true;
            $scope = $this->enclosingFunction($scope, $ast);
        }

        if (! $scope instanceof Node\Stmt\ClassMethod
            || ($needsInstance && $scope->isStatic())
            || ($nested && $this->bindsClosures($scope))) {
            return null;
        }

        foreach ($this->parser->findNodes($ast, Node\Stmt\ClassLike::class) as $class) {
            if (! ($class instanceof Node\Stmt\Class_ || $class instanceof Node\Stmt\Trait_)
                || ! in_array($scope, $class->getMethods(), true)) {
                continue;
            }

            $fqn = $this->declaredClassFqn($class, $ast);

            if ($fqn === null) {
                return null;
            }

            if ($class instanceof Node\Stmt\Class_) {
                return $this->typedModels($fqn);
            }

            $users = $this->projectDescendants($fqn);

            return $users === [] ? null : $users;
        }

        return null;
    }

    private function bindsClosures(Node\FunctionLike $scope): bool
    {
        return (new NodeFinder)->findFirst($scope->getStmts() ?? [], static fn (Node $node): bool => ($node instanceof Node\Expr\MethodCall
            || $node instanceof Node\Expr\NullsafeMethodCall
            || $node instanceof Node\Expr\StaticCall)
            && $node->name instanceof Node\Identifier
            && in_array($node->name->name, self::CLOSURE_BINDING_METHODS, true)) !== null;
    }

    /**
     * The fully qualified name of a named class or trait declared in the file.
     *
     * @param  array<Node>  $ast
     */
    private function declaredClassFqn(Node\Stmt\ClassLike $class, array $ast): ?string
    {
        if ($class->name === null) {
            return null;
        }

        $imports = $this->importsAt($class, $ast);
        if ($imports === null) {
            return null;
        }

        $namespace = $imports->getNamespace();

        return $namespace === null
            ? $class->name->toString()
            : ltrim($namespace->toString(), '\\').'\\'.$class->name->toString();
    }

    /**
     * The model a password broker's reset callback receives as its first parameter: the
     * closure must be the callback of `Password::reset(...)`, `Password::broker(...)->reset(...)`
     * or `app('auth.password')->broker(...)->reset(...)`, and the user it is handed is an
     * instance of the broker's user provider's model.
     *
     * @param  array<Node>  $ast
     * @return list<string>|null
     */
    private function resetCallbackModels(Node\FunctionLike $scope, array $ast): ?array
    {
        $site = $this->callbackCall($scope, $ast);

        if ($site === null || $site[1] !== 1) {
            return null;
        }

        $call = $site[0];

        if (! ($call instanceof Node\Expr\StaticCall || $call instanceof Node\Expr\MethodCall)
            || ! $call->name instanceof Node\Identifier
            || $call->name->name !== 'reset') {
            return null;
        }

        $broker = $this->resetBroker($call, $ast);

        return $broker === false ? null : $this->brokerModels($broker);
    }

    /**
     * The broker a reset() call uses: null for the default, the name for one string literal,
     * false when it is not a password broker's reset or names the broker any other way.
     *
     * @param  array<Node>  $ast
     */
    private function resetBroker(Node\Expr\StaticCall|Node\Expr\MethodCall $call, array $ast): string|false|null
    {
        if ($call instanceof Node\Expr\StaticCall) {
            return $this->isPasswordFacade($call->class, $ast) ? null : false;
        }

        $source = $call->var;

        if (! ($source instanceof Node\Expr\StaticCall || $source instanceof Node\Expr\MethodCall)
            || ! $source->name instanceof Node\Identifier
            || $source->name->name !== 'broker') {
            return false;
        }

        $manager = $source instanceof Node\Expr\StaticCall
            ? $this->isPasswordFacade($source->class, $ast)
            : $source->var instanceof Node\Expr\FuncCall
                && $this->isFunctionNamed($source->var, 'app')
                && $this->guardArgument($source->var->args) === 'auth.password';

        return $manager ? $this->guardArgument($source->args) : false;
    }

    /**
     * @param  array<Node>  $ast
     */
    private function isPasswordFacade(Node\Expr|Node\Name $class, array $ast): bool
    {
        return $class instanceof Node\Name
            && in_array($this->classModel($class, $ast), ['Illuminate\\Support\\Facades\\Password', 'Password'], true);
    }

    /**
     * The model a password broker's user provider names in config/auth.php: the broker named,
     * or `defaults.passwords`. Laravel 11 and later merge the framework's `defaults` key when
     * the file leaves it out, and its `users` broker on the `users` provider into the
     * published brokers. Without a published config/auth.php, Laravel's own applies.
     *
     * @return list<string>|null
     */
    private function brokerModels(?string $broker): ?array
    {
        $config = $this->authConfig();

        if ($config === false) {
            return $broker === null || $broker === 'users' ? [self::DEFAULT_AUTH_MODEL] : null;
        }

        $keys = $this->configKeys($config[0]);
        if ($keys === null) {
            return null;
        }

        if ($broker === null) {
            if (! in_array('defaults', $keys, true)) {
                $broker = $this->isLaravel11OrNewer() ? 'users' : null;
            } else {
                $defaults = $this->configItem($config[0], 'defaults');
                $broker = in_array('passwords', $this->configKeys($defaults) ?? [], true)
                    ? $this->configString($this->configItem($defaults, 'passwords'))
                    : null;
            }
        }

        if ($broker === null) {
            return null;
        }

        $brokers = $this->configItem($config[0], 'passwords');
        $declared = in_array('passwords', $keys, true)
            ? $this->configKeys($brokers)
            : ($this->isLaravel11OrNewer() ? [] : null);

        if ($declared === null) {
            return null;
        }

        if (in_array($broker, $declared, true)) {
            $provider = $this->configString($this->configItem($this->configItem($brokers, $broker), 'provider'));
        } else {
            $provider = $broker === 'users' && $this->isLaravel11OrNewer() ? 'users' : null;
        }

        return $provider === null ? null : $this->listOf($this->providerModel($provider, $config));
    }

    /**
     * The call a closure or arrow function is passed to, with its argument position. Only a
     * plain positional argument counts.
     *
     * @param  array<Node>  $ast
     * @return array{Node\Expr\CallLike, int}|null
     */
    private function callbackCall(Node\FunctionLike $function, array $ast): ?array
    {
        $root = $ast[0] ?? null;
        if ($root === null) {
            return null;
        }

        $cache = $this->callbackCalls ??= new \WeakMap;

        if (! isset($cache[$root])) {
            $sites = [];

            foreach ($this->parser->findNodes($ast, Node\Expr\CallLike::class) as $call) {
                if (! $call instanceof Node\Expr\CallLike || $call->isFirstClassCallable()) {
                    continue;
                }

                foreach (array_values($call->getArgs()) as $position => $arg) {
                    if ($arg->name === null && ! $arg->unpack
                        && ($arg->value instanceof Node\Expr\Closure || $arg->value instanceof Node\Expr\ArrowFunction)) {
                        $sites[spl_object_id($arg->value)] = [$call, $position];
                    }
                }
            }

            $cache[$root] = $sites;
        }

        return $cache[$root][spl_object_id($function)] ?? null;
    }

    /**
     * The models `$request->user()`, `request()->user()`, `auth()->user()`, `Auth::user()` or
     * their guard forms may return: the model of the named guard's user provider in
     * config/auth.php, or, with no guard named, the models of every guard's provider, since
     * the auth middleware makes whichever guard it authenticated with the default.
     *
     * @param  array<Node>  $ast
     * @return list<string>|null
     */
    private function authenticatedUserModels(Node\Expr $expr, array $ast): ?array
    {
        if ($expr instanceof Node\Expr\StaticCall) {
            return $expr->name instanceof Node\Identifier
                && $expr->name->name === 'user'
                && $expr->args === []
                && $this->isAuthFacade($expr->class, $ast)
                    ? $this->authModelsFor(null)
                    : null;
        }

        if (! $expr instanceof Node\Expr\MethodCall
            || ! $expr->name instanceof Node\Identifier
            || $expr->name->name !== 'user') {
            return null;
        }

        $source = $expr->var;

        // $request->user() and request()->user(), with an optional guard argument.
        if ($this->isRequestExpression($source, $ast)) {
            $guard = $this->guardArgument($expr->args);

            return $guard === false ? null : $this->authModelsFor($guard);
        }

        if ($expr->args !== []) {
            return null;
        }

        // auth()->user() and auth('admin')->user()
        if ($source instanceof Node\Expr\FuncCall && $this->isFunctionNamed($source, 'auth')) {
            $guard = $this->guardArgument($source->args);

            return $guard === false ? null : $this->authModelsFor($guard);
        }

        // auth()->guard('admin')->user() and Auth::guard('admin')->user()
        $guarded = ($source instanceof Node\Expr\MethodCall
                && $source->var instanceof Node\Expr\FuncCall
                && $this->isFunctionNamed($source->var, 'auth')
                && $source->var->args === [])
            || ($source instanceof Node\Expr\StaticCall && $this->isAuthFacade($source->class, $ast));

        if ($guarded
            && ($source instanceof Node\Expr\MethodCall || $source instanceof Node\Expr\StaticCall)
            && $source->name instanceof Node\Identifier
            && $source->name->name === 'guard') {
            $guard = $this->guardArgument($source->args);

            return $guard === false ? null : $this->authModelsFor($guard);
        }

        return null;
    }

    /**
     * The guard a call names: null for none, the name for one string literal, false for
     * anything else.
     *
     * @param  array<Node>  $args  Raw argument list; only plain Args carry a value.
     */
    private function guardArgument(array $args): string|false|null
    {
        if ($args === []) {
            return null;
        }

        $first = $args[0] ?? null;

        if (count($args) === 1 && $first instanceof Node\Arg && ! $first->unpack && $first->value instanceof Node\Scalar\String_) {
            return $first->value->value;
        }

        return false;
    }

    private function isFunctionNamed(Node\Expr\FuncCall $call, string $name): bool
    {
        return $call->name instanceof Node\Name && $call->name->toLowerString() === $name;
    }

    /**
     * @param  array<Node>  $ast
     */
    private function isAuthFacade(Node\Expr|Node\Name $class, array $ast): bool
    {
        if (! $class instanceof Node\Name) {
            return false;
        }

        return in_array($this->classModel($class, $ast), ['Illuminate\\Support\\Facades\\Auth', 'Auth'], true);
    }

    /**
     * An expression holding the HTTP request: request(), a variable named $request, or a
     * parameter typed as Illuminate\Http\Request or a form request class.
     *
     * @param  array<Node>  $ast
     */
    private function isRequestExpression(Node\Expr $expr, array $ast): bool
    {
        if ($expr instanceof Node\Expr\FuncCall) {
            return $this->isFunctionNamed($expr, 'request') && $expr->args === [];
        }

        if (! $expr instanceof Node\Expr\Variable || ! is_string($expr->name)) {
            return false;
        }

        if ($expr->name === 'request') {
            return true;
        }

        $type = $this->parameterTypeFqn($expr, $ast);

        return $type !== null && str_ends_with($type, 'Request');
    }

    /**
     * The class a variable's enclosing function types it as, when the variable is that
     * function's parameter, or a closure's captured or an arrow function's inherited copy of
     * one, and nothing in the declaring function assigns to it again.
     *
     * @param  array<Node>  $ast
     */
    private function parameterTypeFqn(Node\Expr\Variable $variable, array $ast): ?string
    {
        $declared = $this->declaringParameter($variable, $ast);

        return $declared === null ? null : $this->paramClass($declared[2], $ast);
    }

    /**
     * The class a parameter is typed with, nullable or not.
     *
     * @param  array<Node>  $ast
     */
    private function paramClass(Node\Param $param, array $ast): ?string
    {
        $type = $param->type instanceof Node\NullableType ? $param->type->type : $param->type;

        return $type instanceof Node\Name ? $this->classModel($type, $ast) : null;
    }

    /**
     * The function whose parameter a variable is, with the parameter and its position, when
     * the variable is that parameter, or a closure's captured or an arrow function's
     * inherited copy of one, and nothing in the declaring function assigns to it again.
     *
     * @param  array<Node>  $ast
     * @return array{Node\FunctionLike, int, Node\Param}|null
     */
    private function declaringParameter(Node\Expr\Variable $variable, array $ast): ?array
    {
        $name = $variable->name;
        if (! is_string($name)) {
            return null;
        }

        $scope = $this->enclosingFunction($variable, $ast);

        while ($scope !== null) {
            foreach ($scope->getParams() as $position => $param) {
                if (! $param->var instanceof Node\Expr\Variable || $param->var->name !== $name) {
                    continue;
                }

                if ($param->variadic || $param->byRef || $this->assignsVariable($scope, $name)) {
                    return null;
                }

                return [$scope, $position, $param];
            }

            if ($scope instanceof Node\Expr\ArrowFunction || ($scope instanceof Node\Expr\Closure && $this->capturesByValue($scope, $name))) {
                if ($this->assignsVariable($scope, $name)) {
                    return null;
                }

                $scope = $this->enclosingFunction($scope, $ast);

                continue;
            }

            return null;
        }

        return null;
    }

    private function capturesByValue(Node\Expr\Closure $closure, string $name): bool
    {
        foreach ($closure->uses as $use) {
            if ($use->var->name === $name) {
                return ! $use->byRef;
            }
        }

        return false;
    }

    /**
     * Whether anything in a function, nested closures included, may give the variable another
     * value: an assignment, a foreach or catch binding, a by-reference capture, or a global
     * or static declaration.
     */
    private function assignsVariable(Node\FunctionLike $scope, string $name): bool
    {
        return ($this->scopeIndex($scope)['bindings'][$name] ?? []) !== [];
    }

    /**
     * The one statement in a function, nested closures included, that gives the variable a
     * value, when it is a plain assignment or a by-value foreach binding of it.
     */
    private function soleBinding(Node\FunctionLike $scope, string $name): Node\Expr\Assign|Node\Stmt\Foreach_|null
    {
        $bindings = $this->scopeIndex($scope)['bindings'][$name] ?? [];

        if (count($bindings) !== 1) {
            return null;
        }

        $binding = $bindings[0];

        if ($binding instanceof Node\Expr\Assign && $binding->var instanceof Node\Expr\Variable) {
            return $binding;
        }

        if ($binding instanceof Node\Stmt\Foreach_ && ! $binding->byRef
            && $binding->valueVar instanceof Node\Expr\Variable && $binding->valueVar->name === $name) {
            return $binding;
        }

        return null;
    }

    /**
     * What a function, nested closures included, does with each of its variables, read in one
     * walk and kept for the run:
     * - bindings: the nodes that give a variable a value (an assignment, a foreach or catch
     *   binding, a by-reference capture, a global or static declaration)
     * - mentions: every Variable node of a name
     * - reads: Variable nodes used only to read the value, as an object whose property is read
     *   or whose read-only model method is called, or as the target of a binding
     * - iterations: Variable nodes iterated by value in a foreach
     * - loops: the by-value foreach statements over a plain variable, by its name
     * - touched: names whose value may change through another name or a write into them: a
     *   property or offset written, a reference taken on either side, or a by-reference foreach
     * - opaque: whether the function can bind variables unseen, through extract(), parse_str(),
     *   a variable variable, include, require or eval
     * - reflective: whether it hands its variables on unnamed, through compact() or
     *   get_defined_vars(), which reads them without binding any
     *
     * @return array{bindings: array<string, list<Node>>, mentions: array<string, list<Node\Expr\Variable>>, reads: array<int, true>, iterations: array<int, true>, loops: array<string, list<Node\Stmt\Foreach_>>, touched: array<string, true>, opaque: bool, reflective: bool}
     */
    private function scopeIndex(Node\FunctionLike $scope): array
    {
        $key = spl_object_id($scope);

        if (isset($this->scopeIndexes[$key])) {
            return $this->scopeIndexes[$key];
        }

        $index = ['bindings' => [], 'mentions' => [], 'reads' => [], 'iterations' => [], 'loops' => [], 'touched' => [], 'opaque' => false, 'reflective' => false];

        foreach ((new NodeFinder)->find($scope->getStmts() ?? [], static fn (): bool => true) as $node) {
            foreach ($this->boundNames($node) as $name) {
                $index['bindings'][$name][] = $node;
            }

            if ($node instanceof Node\Expr\Variable) {
                if (is_string($node->name)) {
                    $index['mentions'][$node->name][] = $node;
                } else {
                    $index['opaque'] = true;
                }
            }

            if (($node instanceof Node\Expr\FuncCall && $node->name instanceof Node\Name
                    && in_array($node->name->toLowerString(), ['extract', 'parse_str'], true))
                || $node instanceof Node\Expr\Include_
                || $node instanceof Node\Expr\Eval_) {
                $index['opaque'] = true;
            }

            if ($node instanceof Node\Expr\FuncCall && $node->name instanceof Node\Name
                && in_array($node->name->toLowerString(), ['compact', 'get_defined_vars'], true)) {
                $index['reflective'] = true;
            }

            $targets = match (true) {
                $node instanceof Node\Expr\Assign, $node instanceof Node\Expr\AssignOp, $node instanceof Node\Expr\AssignRef,
                $node instanceof Node\Expr\PreInc, $node instanceof Node\Expr\PostInc,
                $node instanceof Node\Expr\PreDec, $node instanceof Node\Expr\PostDec => [$node->var],
                $node instanceof Node\Stmt\Unset_ => $node->vars,
                $node instanceof Node\Stmt\Foreach_ => array_filter([$node->valueVar, $node->keyVar]),
                default => [],
            };

            foreach ($targets as $target) {
                $this->indexTarget($target, $index);
            }

            if ($node instanceof Node\Expr\AssignRef) {
                $this->touchRoot($node->var, $index);
                $this->touchRoot($node->expr, $index);
            }

            if ($node instanceof Node\Expr\ArrayItem && $node->byRef) {
                $this->touchRoot($node->value, $index);
            }

            if ($node instanceof Node\Stmt\Foreach_) {
                if ($node->byRef) {
                    $this->touchRoot($node->valueVar, $index);
                    $this->touchRoot($node->expr, $index);
                } elseif ($node->expr instanceof Node\Expr\Variable && is_string($node->expr->name)) {
                    $index['iterations'][spl_object_id($node->expr)] = true;
                    $index['loops'][$node->expr->name][] = $node;
                }
            }

            if (($node instanceof Node\Expr\PropertyFetch || $node instanceof Node\Expr\NullsafePropertyFetch)
                || (($node instanceof Node\Expr\MethodCall || $node instanceof Node\Expr\NullsafeMethodCall)
                    && $node->name instanceof Node\Identifier
                    && in_array($node->name->name, self::READ_ONLY_MODEL_METHODS, true))) {
                $index['reads'][spl_object_id($node->var)] = true;
            }
        }

        return $this->scopeIndexes[$key] = $index;
    }

    /**
     * Record a binding or write target: a variable it binds is a read of nothing, a property or
     * offset it writes touches the variable that holds it, and a destructuring list is read
     * item by item.
     *
     * @param  array{bindings: array<string, list<Node>>, mentions: array<string, list<Node\Expr\Variable>>, reads: array<int, true>, iterations: array<int, true>, loops: array<string, list<Node\Stmt\Foreach_>>, touched: array<string, true>, opaque: bool, reflective: bool}  $index
     */
    private function indexTarget(Node $target, array &$index): void
    {
        if ($target instanceof Node\Expr\Variable) {
            $index['reads'][spl_object_id($target)] = true;

            return;
        }

        if ($target instanceof Node\Expr\List_ || $target instanceof Node\Expr\Array_) {
            foreach ($target->items as $item) {
                if ($item instanceof Node\Expr\ArrayItem) {
                    $this->indexTarget($item->value, $index);
                }
            }

            return;
        }

        $this->touchRoot($target, $index);
    }

    /**
     * Mark the variable an expression is rooted at, through property and offset fetches, as
     * one whose value may change unseen.
     *
     * @param  array{bindings: array<string, list<Node>>, mentions: array<string, list<Node\Expr\Variable>>, reads: array<int, true>, iterations: array<int, true>, loops: array<string, list<Node\Stmt\Foreach_>>, touched: array<string, true>, opaque: bool, reflective: bool}  $index
     */
    private function touchRoot(Node $expr, array &$index): void
    {
        $name = $expr instanceof Node\Expr ? $this->accessedVariableName($expr) : null;

        if ($name !== null) {
            $index['touched'][$name] = true;
        }
    }

    /**
     * The names a node gives a value: an assignment's or foreach's targets, destructuring
     * lists included, a catch variable, a by-reference capture, or a global or static
     * declaration.
     *
     * @return list<string>
     */
    private function boundNames(Node $node): array
    {
        return match (true) {
            $node instanceof Node\Expr\Assign, $node instanceof Node\Expr\AssignRef, $node instanceof Node\Expr\AssignOp => $this->targetNames($node->var),
            $node instanceof Node\Stmt\Foreach_ => [...$this->targetNames($node->valueVar), ...($node->keyVar === null ? [] : $this->targetNames($node->keyVar))],
            $node instanceof Node\Stmt\Catch_ => $node->var !== null && is_string($node->var->name) ? [$node->var->name] : [],
            $node instanceof Node\ClosureUse => $node->byRef && is_string($node->var->name) ? [$node->var->name] : [],
            $node instanceof Node\Stmt\Global_ => array_merge(...array_map(fn (Node\Expr $var): array => $this->targetNames($var), $node->vars)),
            $node instanceof Node\StaticVar => is_string($node->var->name) ? [$node->var->name] : [],
            default => [],
        };
    }

    /**
     * The variables an assignment target binds itself, directly or as elements of a
     * destructuring list. Writing to a property or offset leaves the variable bound to the
     * same value.
     *
     * @return list<string>
     */
    private function targetNames(Node $target): array
    {
        if ($target instanceof Node\Expr\Variable) {
            return is_string($target->name) ? [$target->name] : [];
        }

        $names = [];

        if ($target instanceof Node\Expr\List_ || $target instanceof Node\Expr\Array_) {
            foreach ($target->items as $item) {
                if ($item instanceof Node\Expr\ArrayItem) {
                    $names = [...$names, ...$this->targetNames($item->value)];
                }
            }
        }

        return $names;
    }

    /**
     * The innermost function, method, closure or arrow function whose body holds $node.
     *
     * @param  array<Node>  $ast
     */
    private function enclosingFunction(Node $node, array $ast): ?Node\FunctionLike
    {
        $root = $ast[0] ?? null;

        if ($root !== $this->enclosingFunctionsRoot) {
            $this->enclosingFunctionsRoot = $root;
            $this->enclosingFunctions = [];
            $this->scopeIndexes = [];
            $this->hashedVariables = [];
            $this->onlyReadVariables = [];
            $this->onlyReadRowLists = [];

            // findNodes() lists an outer function before the functions inside it, so an inner
            // function overwrites its outer one for the nodes they share.
            /** @var array<Node\FunctionLike> $functions */
            $functions = $this->parser->findNodes($ast, Node\FunctionLike::class);
            $finder = new NodeFinder;

            foreach ($functions as $function) {
                foreach ($finder->find($function->getStmts() ?? [], static fn (): bool => true) as $inner) {
                    $this->enclosingFunctions[spl_object_id($inner)] = $function;
                }
            }
        }

        return $this->enclosingFunctions[spl_object_id($node)] ?? null;
    }

    /**
     * The models a guard authenticates, read from config/auth.php: the guard's provider must use
     * the eloquent driver and name its model as a class constant, a string, or env() with one of
     * those as the default. With no guard named, every guard is read, and one that cannot be
     * read proves nothing. Without a published config/auth.php, Laravel's own applies, whose
     * only guard, `web`, authenticates App\Models\User.
     *
     * @return list<string>|null
     */
    private function authModelsFor(?string $guard): ?array
    {
        $key = $guard ?? '';

        if (! array_key_exists($key, $this->authModels)) {
            $this->authModels[$key] = $this->readAuthModels($guard);
        }

        return $this->authModels[$key];
    }

    /**
     * The configured models, plus, when the app requires Sanctum and no guard is named,
     * whatever Sanctum's own guard authenticates, since `auth:sanctum` makes it the default.
     * Sanctum registers a `sanctum` guard at runtime when config/auth.php declares none, so
     * that name is read as Sanctum's guard too.
     *
     * @return list<string>|null
     */
    private function readAuthModels(?string $guard): ?array
    {
        if (! $this->usesSanctum()) {
            return $this->configuredAuthModels($guard);
        }

        if ($guard === 'sanctum' && ! $this->declaresGuard('sanctum')) {
            return $this->sanctumGuardModels(null, true);
        }

        $models = $this->configuredAuthModels($guard);

        if ($guard !== null) {
            return $models;
        }

        $sanctum = $this->sanctumGuardModels(null, true);

        if ($models === null || $sanctum === null) {
            return null;
        }

        return array_values(array_unique([...$models, ...$sanctum]));
    }

    private function declaresGuard(string $guard): bool
    {
        $config = $this->authConfig();

        return $config !== false && array_key_exists($guard, $this->guardEntries($config[0]) ?? []);
    }

    /**
     * The models a guard on Sanctum's driver may return. It first tries the stateful guards
     * config/sanctum.php names, `web` by default, then authenticates a token's owner, any
     * project class using Laravel\Sanctum\HasApiTokens, through the guard's provider's model
     * when it names one.
     *
     * @return list<string>|null
     */
    private function sanctumGuardModels(?string $provider, bool $withStatefulGuards): ?array
    {
        $models = $this->projectDescendants('Laravel\\Sanctum\\HasApiTokens');
        if ($models === null) {
            return null;
        }

        if ($withStatefulGuards) {
            $stateful = $this->sanctumStatefulGuards();
            if ($stateful === null) {
                return null;
            }

            foreach ($stateful as $guard) {
                $guardModels = $this->configuredAuthModels($guard, false);
                if ($guardModels === null) {
                    return null;
                }

                $models = [...$models, ...$guardModels];
            }
        }

        if ($provider !== null) {
            $config = $this->authConfig();
            $model = $config === false ? null : $this->providerModel($provider, $config);

            if ($model === null) {
                return null;
            }

            $models[] = $model;
        }

        return array_values(array_unique($models));
    }

    /**
     * The guards config/sanctum.php's `guard` key names, `web` when the file or the key is
     * absent, as Sanctum's own default. Null when the value cannot be read.
     *
     * @return list<string>|null
     */
    private function sanctumStatefulGuards(): ?array
    {
        $configPath = ConfigFileHelper::getConfigPath(
            $this->getBasePath(),
            'sanctum.php',
            fn ($file) => function_exists('config_path') ? config_path($file) : null
        );

        if (! file_exists($configPath)) {
            return ['web'];
        }

        $config = null;
        foreach ($this->parser->parseFile($configPath) as $stmt) {
            if ($stmt instanceof Node\Stmt\Return_ && $stmt->expr instanceof Node\Expr\Array_) {
                $config = $stmt->expr;
            }
        }

        $keys = $this->configKeys($config);
        if ($keys === null) {
            return null;
        }

        if (! in_array('guard', $keys, true)) {
            return ['web'];
        }

        $value = $this->configItem($config, 'guard');
        $single = $this->configString($value);

        if ($single !== null) {
            return [$single];
        }

        if (! $value instanceof Node\Expr\Array_) {
            return null;
        }

        $guards = [];

        foreach ($value->items as $item) {
            if (! $item instanceof Node\Expr\ArrayItem) {
                continue;
            }

            $guard = $item->unpack || $item->key !== null ? null : $this->configString($item->value);
            if ($guard === null) {
                return null;
            }

            $guards[] = $guard;
        }

        return $guards;
    }

    /**
     * The models the given guard, or every guard, authenticates per config/auth.php. A guard
     * on Sanctum's driver contributes what sanctumGuardModels() reads, its stateful guards
     * included unless this is already the lookup of one.
     *
     * @return list<string>|null
     */
    private function configuredAuthModels(?string $guard, bool $withStatefulGuards = true): ?array
    {
        $config = $this->authConfig();

        if ($config === false) {
            return $guard === null || $guard === 'web' ? [self::DEFAULT_AUTH_MODEL] : null;
        }

        $guards = $this->guardEntries($config[0]);
        if ($guards === null) {
            return null;
        }

        if ($guard !== null) {
            if (! array_key_exists($guard, $guards)) {
                return null;
            }

            $guards = [$guard => $guards[$guard]];
        }

        $models = [];

        foreach ($guards as ['driver' => $driver, 'provider' => $provider]) {
            if ($provider === false) {
                return null;
            }

            if ($driver === 'sanctum') {
                $sanctum = $this->sanctumGuardModels($provider, $withStatefulGuards);
                if ($sanctum === null) {
                    return null;
                }

                $models = [...$models, ...$sanctum];

                continue;
            }

            $model = $provider === null ? null : $this->providerModel($provider, $config);
            if ($model === null) {
                return null;
            }

            $models[] = $model;
        }

        return $models === [] ? null : array_values(array_unique($models));
    }

    /**
     * The driver and provider of each guard in config/auth.php. A provider is false when it
     * cannot be read and null when the guard names none. Laravel 11 and later merge the
     * framework's own guards into the published ones, so `web` on the `users` provider is
     * added when the file leaves it out, guards key and all. Null when the guards cannot be
     * listed.
     *
     * @return array<string, array{driver: string|null, provider: string|false|null}>|null
     */
    private function guardEntries(?Node\Expr\Array_ $config): ?array
    {
        $keys = $this->configKeys($config);
        if ($keys === null) {
            return null;
        }

        $entries = [];

        if (in_array('guards', $keys, true)) {
            $guards = $this->configItem($config, 'guards');
            if (! $guards instanceof Node\Expr\Array_) {
                return null;
            }

            foreach ($guards->items as $item) {
                if (! $item instanceof Node\Expr\ArrayItem) {
                    continue;
                }

                if ($item->unpack || ! $item->key instanceof Node\Scalar\String_) {
                    return null;
                }

                $entries[$item->key->value] = [
                    'driver' => $this->configString($this->configItem($item->value, 'driver')),
                    'provider' => $this->guardProvider($item->value),
                ];
            }
        } elseif (! $this->isLaravel11OrNewer()) {
            return null;
        }

        if ($this->isLaravel11OrNewer() && ! array_key_exists('web', $entries)) {
            $entries['web'] = ['driver' => 'session', 'provider' => 'users'];
        }

        return $entries;
    }

    /**
     * The provider a guard's config names: null for none, written as null or left out, and
     * false for one that cannot be read.
     */
    private function guardProvider(Node\Expr $guard): string|false|null
    {
        $keys = $this->configKeys($guard);
        if ($keys === null) {
            return false;
        }

        if (! in_array('provider', $keys, true)) {
            return null;
        }

        $provider = $this->configItem($guard, 'provider');

        if ($provider instanceof Node\Expr\ConstFetch && $provider->name->toLowerString() === 'null') {
            return null;
        }

        return $this->configString($provider) ?? false;
    }

    /**
     * The model an eloquent user provider in config/auth.php names. Laravel 11 and later merge
     * the framework's `users` provider, on App\Models\User, in when the file leaves it out,
     * or leaves out the providers key altogether.
     *
     * @param  array{Node\Expr\Array_|null, array<Node>}  $config
     */
    private function providerModel(string $provider, array $config): ?string
    {
        $keys = $this->configKeys($config[0]);
        if ($keys === null) {
            return null;
        }

        $providers = $this->configItem($config[0], 'providers');

        // Laravel 11 and later merge the framework's providers in, key and all.
        $declared = in_array('providers', $keys, true)
            ? $this->configKeys($providers)
            : ($this->isLaravel11OrNewer() ? [] : null);

        if ($declared === null) {
            return null;
        }

        if (! in_array($provider, $declared, true)) {
            return $provider === 'users' && $this->isLaravel11OrNewer() ? self::DEFAULT_AUTH_MODEL : null;
        }

        $providerConfig = $this->configItem($providers, $provider);

        if ($this->configString($this->configItem($providerConfig, 'driver')) !== 'eloquent') {
            return null;
        }

        return $this->configClass($this->configItem($providerConfig, 'model'), $config[1]);
    }

    /**
     * config/auth.php's returned array and its AST, or false when the app has not published
     * the file.
     *
     * @return array{Node\Expr\Array_|null, array<Node>}|false
     */
    private function authConfig(): array|false
    {
        if ($this->authConfig !== null) {
            return $this->authConfig;
        }

        $configPath = ConfigFileHelper::getConfigPath(
            $this->getBasePath(),
            'auth.php',
            fn ($file) => function_exists('config_path') ? config_path($file) : null
        );

        if (! file_exists($configPath)) {
            return $this->authConfig = false;
        }

        $ast = $this->parser->parseFile($configPath);
        $config = null;

        foreach ($ast as $stmt) {
            if ($stmt instanceof Node\Stmt\Return_ && $stmt->expr instanceof Node\Expr\Array_) {
                $config = $stmt->expr;
            }
        }

        return $this->authConfig = [$config, $ast];
    }

    /**
     * The keys a config array literal declares, or null when it is not an array literal or has
     * an entry that could add a key unseen, a spread or a computed key.
     *
     * @return list<string>|null
     */
    private function configKeys(?Node\Expr $array): ?array
    {
        if (! $array instanceof Node\Expr\Array_) {
            return null;
        }

        $keys = [];

        foreach ($array->items as $item) {
            if (! $item instanceof Node\Expr\ArrayItem) {
                continue;
            }

            if ($item->unpack || ! $item->key instanceof Node\Scalar\String_) {
                return null;
            }

            $keys[] = $item->key->value;
        }

        return $keys;
    }

    /**
     * The value a config array literal gives a key. Null when the array has an entry that
     * could supply the key unseen, a spread or a computed key.
     */
    private function configItem(?Node\Expr $array, ?string $key): ?Node\Expr
    {
        if (! $array instanceof Node\Expr\Array_ || $key === null) {
            return null;
        }

        $value = null;

        foreach ($array->items as $item) {
            if (! $item instanceof Node\Expr\ArrayItem) {
                continue;
            }

            if ($item->unpack || ($item->key !== null && ! $item->key instanceof Node\Scalar\String_)) {
                return null;
            }

            if ($item->key !== null && $item->key->value === $key) {
                $value = $item->value;
            }
        }

        return $value;
    }

    /**
     * A config string written as a literal or as env() with a literal default.
     */
    private function configString(?Node\Expr $expr): ?string
    {
        if ($expr instanceof Node\Scalar\String_) {
            return $expr->value;
        }

        $default = $this->envDefault($expr);

        return $default instanceof Node\Scalar\String_ ? $default->value : null;
    }

    /**
     * A config class name written as `Foo::class`, a string, or env() with either as the
     * default.
     *
     * @param  array<Node>  $ast  AST of the config file
     */
    private function configClass(?Node\Expr $expr, array $ast): ?string
    {
        $expr = $this->envDefault($expr) ?? $expr;

        if ($expr instanceof Node\Scalar\String_) {
            return ltrim($expr->value, '\\');
        }

        if ($expr instanceof Node\Expr\ClassConstFetch
            && $expr->class instanceof Node\Name
            && $expr->name instanceof Node\Identifier
            && $expr->name->toLowerString() === 'class') {
            return $this->classModel($expr->class, $ast);
        }

        return null;
    }

    /**
     * The default of an `env('KEY', default)` call, or null for any other expression.
     */
    private function envDefault(?Node\Expr $expr): ?Node\Expr
    {
        if (! $expr instanceof Node\Expr\FuncCall || ! $this->isFunctionNamed($expr, 'env') || count($expr->args) !== 2) {
            return null;
        }

        $default = $expr->args[1] ?? null;

        return $default instanceof Node\Arg && ! $default->unpack ? $default->value : null;
    }

    /**
     * @param  array<Node>  $args  Raw argument list; only plain Args carry a value.
     * @param  array<string>  $hasherVars
     * @param  array<string>  $plaintextVars
     * @param  array<string>  $taintedVars
     * @param  array<Node>  $ast
     * @param  array<int, Issue>  $issues
     */
    private function checkArgsForPlaintextPassword(
        string $file,
        string $method,
        array $args,
        int $lineNumber,
        array $hasherVars,
        array $plaintextVars,
        array $taintedVars,
        array $ast,
        array &$issues,
    ): void {
        if ($method === 'setAttribute') {
            $key = $args[0] ?? null;
            $value = $args[1] ?? null;

            if ($key instanceof Node\Arg && ! $key->unpack
                && $key->value instanceof Node\Scalar\String_ && $key->value->value === 'password'
                && $value instanceof Node\Arg && ! $value->unpack
                && $this->isPlaintextPassword($value->value, $hasherVars, $taintedVars, $ast)) {
                $issues[] = $this->createIssueWithSnippet(
                    message: 'Potential plain-text password storage detected',
                    filePath: $file,
                    lineNumber: $lineNumber,
                    severity: Severity::Critical,
                    recommendation: 'Always hash passwords using Laravel\'s Hash facade or the bcrypt helper before storing them.',
                    metadata: ['issue_type' => 'plain_text_password']
                );
            }

            return;
        }

        $multiRow = in_array($method, self::MULTI_ROW_METHODS, true);

        foreach ($args as $arg) {
            if (! $arg instanceof Node\Arg) {
                continue;
            }

            // Check for indirect variable passing: User::create($data) where $data has plaintext password
            if ($arg->value instanceof Node\Expr\Variable
                && is_string($arg->value->name)
                && in_array($arg->value->name, $plaintextVars, true)) {
                $issues[] = $this->createIssueWithSnippet(
                    message: 'Potential plain-text password storage detected',
                    filePath: $file,
                    lineNumber: $lineNumber,
                    severity: Severity::Critical,
                    recommendation: 'Always hash passwords using Laravel\'s Hash facade or the bcrypt helper before storing them.',
                    metadata: ['issue_type' => 'plain_text_password']
                );

                continue;
            }

            if (! $arg->value instanceof Node\Expr\Array_) {
                continue;
            }

            $before = count($issues);

            foreach ($arg->value->items as $item) {
                if (! $item instanceof Node\Expr\ArrayItem) {
                    continue;
                }

                if (! $item->key instanceof Node\Scalar\String_ || $item->key->value !== 'password') {
                    continue;
                }

                if (! $this->isPlaintextPassword($item->value, $hasherVars, $taintedVars, $ast)) {
                    continue;
                }

                $issues[] = $this->createIssueWithSnippet(
                    message: 'Potential plain-text password storage detected',
                    filePath: $file,
                    lineNumber: $lineNumber,
                    severity: Severity::Critical,
                    recommendation: 'Always hash passwords using Laravel\'s Hash facade or the bcrypt helper before storing them.',
                    metadata: ['issue_type' => 'plain_text_password']
                );
            }

            // A list of rows is reported once, however many of its rows carry the password.
            if ($multiRow && count($issues) === $before && $this->rowsHoldPlaintextPassword($arg->value, $hasherVars, $taintedVars, $ast)) {
                $issues[] = $this->createIssueWithSnippet(
                    message: 'Potential plain-text password storage detected',
                    filePath: $file,
                    lineNumber: $lineNumber,
                    severity: Severity::Critical,
                    recommendation: 'Always hash passwords using Laravel\'s Hash facade or the bcrypt helper before storing them.',
                    metadata: ['issue_type' => 'plain_text_password']
                );
            }
        }
    }

    /**
     * Whether a list of rows, as insert(), insertOrIgnore() and upsert() take, holds a row
     * whose `password` is a raw password.
     *
     * @param  array<string>  $hasherVars
     * @param  array<string>  $taintedVars
     * @param  array<Node>  $ast
     */
    private function rowsHoldPlaintextPassword(Node\Expr\Array_ $rows, array $hasherVars, array $taintedVars, array $ast): bool
    {
        foreach ($rows->items as $row) {
            if (! $row instanceof Node\Expr\ArrayItem || $row->key !== null || ! $row->value instanceof Node\Expr\Array_) {
                continue;
            }

            foreach ($row->value->items as $item) {
                if ($item instanceof Node\Expr\ArrayItem
                    && $item->key instanceof Node\Scalar\String_
                    && $item->key->value === 'password'
                    && $this->isPlaintextPassword($item->value, $hasherVars, $taintedVars, $ast)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * A value that is a raw password, or a variable holding one, and is not hashed.
     *
     * @param  array<string>  $hasherVars
     * @param  array<string>  $taintedVars
     * @param  array<Node>  $ast
     */
    private function isPlaintextPassword(Node\Expr $value, array $hasherVars, array $taintedVars, array $ast): bool
    {
        return ! $this->isHashedValue($value, $hasherVars) && $this->holdsPlaintext($value, $taintedVars, $ast);
    }

    /**
     * Raw password input, or a variable the file assigns it to. The scoped proof that the
     * variable at this site only ever holds hashes wins over the file-wide list of variables
     * that hold raw input somewhere.
     *
     * @param  array<string>  $taintedVars
     * @param  array<Node>  $ast
     * @param  bool  $legacy  Read only the original request inputs, as isRawPasswordInput() does
     */
    private function holdsPlaintext(Node $value, array $taintedVars, array $ast, bool $legacy = false): bool
    {
        if ($this->isHashedPasswordVariable($value, $ast)) {
            return false;
        }

        return $this->isRawPasswordValue($value, $ast, $legacy) || $this->isTaintedVariable($value, $taintedVars);
    }

    /**
     * Raw password input, other than the password column of a row the function read from the
     * database, which already holds whatever was stored there.
     *
     * @param  array<Node>  $ast
     * @param  bool  $legacy  Read only the original request inputs, as isRawPasswordInput() does
     */
    private function isRawPasswordValue(Node $value, array $ast, bool $legacy = false): bool
    {
        return $this->isRawPasswordInput($value, $ast, $legacy)
            && ! $this->isStoredPasswordCopy($value, $ast)
            && ! $this->isHashedPasswordVariable($value, $ast);
    }

    /**
     * Whether a value is a variable its function only ever assigns hashed values: every
     * binding of it in the function, nested closures included, is a plain assignment of a
     * value hashed on every path, there is at least one, and the variable is neither a
     * parameter nor inherited from an enclosing function. A reference taken to it, or a
     * function that can bind variables unseen, proves nothing.
     *
     * @param  array<Node>  $ast
     */
    private function isHashedPasswordVariable(Node $value, array $ast): bool
    {
        if (! $value instanceof Node\Expr\Variable || ! is_string($value->name) || $value->name === 'this') {
            return false;
        }

        $name = $value->name;
        $scope = $this->enclosingFunction($value, $ast);

        if ($scope === null || $scope instanceof Node\Expr\ArrowFunction) {
            return false;
        }

        return $this->hashedVariables[spl_object_id($scope).':'.$name] ??= $this->assignsOnlyHashes($scope, $name);
    }

    private function assignsOnlyHashes(Node\FunctionLike $scope, string $name): bool
    {
        foreach ($scope->getParams() as $param) {
            if ($param->var instanceof Node\Expr\Variable && $param->var->name === $name) {
                return false;
            }
        }

        if ($scope instanceof Node\Expr\Closure) {
            foreach ($scope->uses as $use) {
                if ($use->var->name === $name) {
                    return false;
                }
            }
        }

        $index = $this->scopeIndex($scope);
        $bindings = $index['bindings'][$name] ?? [];

        if ($index['opaque'] || isset($index['touched'][$name]) || $bindings === []) {
            return false;
        }

        foreach ($bindings as $binding) {
            if (! $binding instanceof Node\Expr\Assign
                || ! $binding->var instanceof Node\Expr\Variable
                || ! $this->isAlwaysHashed($binding->expr)) {
                return false;
            }
        }

        return true;
    }

    /**
     * Whether a value is `$row->password` where $row provably holds a stored row: the foreach
     * value over a query's rows, a row-by-row or chunk callback's parameter on a query, or a
     * variable assigned once from a query's single row.
     *
     * @param  array<Node>  $ast
     */
    private function isStoredPasswordCopy(Node $value, array $ast): bool
    {
        if (! $value instanceof Node\Expr\PropertyFetch
            || ! $value->name instanceof Node\Identifier
            || $value->name->name !== 'password'
            || ! $value->var instanceof Node\Expr\Variable
            || ! is_string($value->var->name)
            || $value->var->name === 'this') {
            return false;
        }

        $name = $value->var->name;
        $scope = $this->enclosingFunction($value, $ast);

        if ($scope === null) {
            return false;
        }

        foreach ($scope->getParams() as $position => $param) {
            if ($param->var instanceof Node\Expr\Variable && $param->var->name === $name) {
                return $position === 0 && ! $param->variadic && ! $param->byRef
                    && ! $this->assignsVariable($scope, $name)
                    && $this->queryCallbackKind($scope, $ast) === 'row'
                    && $this->onlyReads($scope, $name);
            }
        }

        $binding = $this->soleBinding($scope, $name);

        if ($binding instanceof Node\Stmt\Foreach_) {
            return $this->holdsStoredRows($binding->expr, $scope, $ast) && $this->onlyReads($scope, $name);
        }

        return $binding !== null && $this->isStoredRecordFetch($binding->expr, $ast) && $this->onlyReads($scope, $name);
    }

    /**
     * Whether the function, nested closures included, only reads the variable besides binding
     * it: every mention is the target of a binding, an object whose property is read, or one
     * whose read-only model method is called, and nothing writes into it, takes a reference
     * to it or can bind variables unseen. Passing the variable on, capturing it, or calling
     * anything else on it might change what its password holds. A list of rows may also be
     * iterated by value.
     */
    private function onlyReads(Node\FunctionLike $scope, string $name, bool $iterated = false): bool
    {
        $key = spl_object_id($scope).':'.$name.':'.($iterated ? '1' : '0');

        return $this->onlyReadVariables[$key] ??= $this->readsOnly($scope, $name, $iterated);
    }

    private function readsOnly(Node\FunctionLike $scope, string $name, bool $iterated): bool
    {
        $index = $this->scopeIndex($scope);

        if ($index['opaque'] || $index['reflective'] || isset($index['touched'][$name])) {
            return false;
        }

        foreach ($index['mentions'][$name] ?? [] as $mention) {
            $id = spl_object_id($mention);

            if (! isset($index['reads'][$id]) && ! ($iterated && isset($index['iterations'][$id]))) {
                return false;
            }
        }

        return true;
    }

    /**
     * Whether a list of rows is only read: besides onlyReads(), every row a by-value foreach
     * binds from it is only read too, so no loop hands a row on to change it.
     */
    private function onlyReadsRows(Node\FunctionLike $scope, string $name): bool
    {
        return $this->onlyReadRowLists[spl_object_id($scope).':'.$name] ??= $this->readsRowsOnly($scope, $name);
    }

    private function readsRowsOnly(Node\FunctionLike $scope, string $name): bool
    {
        if (! $this->onlyReads($scope, $name, true)) {
            return false;
        }

        foreach ($this->scopeIndex($scope)['loops'][$name] ?? [] as $loop) {
            if (! $loop->valueVar instanceof Node\Expr\Variable
                || ! is_string($loop->valueVar->name)
                || ! $this->onlyReads($scope, $loop->valueVar->name)) {
                return false;
            }
        }

        return true;
    }

    /**
     * The variable whose property or offset an assignment target writes, through any chain of
     * property and offset fetches.
     */
    private function accessedVariableName(Node\Expr $target): ?string
    {
        while ($target instanceof Node\Expr\PropertyFetch
            || $target instanceof Node\Expr\NullsafePropertyFetch
            || $target instanceof Node\Expr\ArrayDimFetch) {
            $target = $target->var;
        }

        return $target instanceof Node\Expr\Variable && is_string($target->name) ? $target->name : null;
    }

    /**
     * Whether an expression is a query's list of rows, or a variable that holds one: a chunk
     * callback's parameter, or a variable assigned once from such a fetch.
     *
     * @param  array<Node>  $ast
     */
    private function holdsStoredRows(Node\Expr $expr, Node\FunctionLike $scope, array $ast): bool
    {
        if (! $expr instanceof Node\Expr\Variable) {
            return $this->isStoredRowsFetch($expr, $ast);
        }

        if (! is_string($expr->name)) {
            return false;
        }

        foreach ($scope->getParams() as $position => $param) {
            if ($param->var instanceof Node\Expr\Variable && $param->var->name === $expr->name) {
                return $position === 0 && ! $param->variadic && ! $param->byRef
                    && ! $this->assignsVariable($scope, $expr->name)
                    && $this->queryCallbackKind($scope, $ast) === 'rows'
                    && $this->onlyReadsRows($scope, $expr->name);
            }
        }

        $binding = $this->soleBinding($scope, $expr->name);

        return $binding instanceof Node\Expr\Assign
            && $this->isStoredRowsFetch($binding->expr, $ast)
            && $this->onlyReadsRows($scope, $expr->name);
    }

    /**
     * `->get()`, `->cursor()` or a `->lazy...()` at the end of a query, or `Model::all()`.
     *
     * @param  array<Node>  $ast
     */
    private function isStoredRowsFetch(Node\Expr $expr, array $ast): bool
    {
        if ($expr instanceof Node\Expr\MethodCall) {
            return $expr->name instanceof Node\Identifier
                && in_array($expr->name->name, self::STORED_ROWS_METHODS, true)
                && $this->fetchesColumnsByName($expr->name->name, $expr->args)
                && $this->isQueryBuilder($expr->var, $ast);
        }

        return $expr instanceof Node\Expr\StaticCall
            && $expr->name instanceof Node\Identifier
            && in_array($expr->name->name, ['all', ...self::STORED_ROWS_METHODS], true)
            && $this->fetchesColumnsByName($expr->name->name, $expr->args)
            && $expr->class instanceof Node\Name
            && $this->isStoredRowModel($expr->class, $ast);
    }

    /**
     * `->first()`, `->find()`, `->sole()` or a `...OrFail()` form at the end of a query, or
     * called statically on a model.
     *
     * @param  array<Node>  $ast
     */
    private function isStoredRecordFetch(Node\Expr $expr, array $ast): bool
    {
        if ($expr instanceof Node\Expr\MethodCall) {
            return $expr->name instanceof Node\Identifier
                && in_array($expr->name->name, self::STORED_RECORD_METHODS, true)
                && $this->fetchesColumnsByName($expr->name->name, $expr->args)
                && $this->isQueryBuilder($expr->var, $ast);
        }

        return $expr instanceof Node\Expr\StaticCall
            && $expr->name instanceof Node\Identifier
            && in_array($expr->name->name, self::STORED_RECORD_METHODS, true)
            && $this->fetchesColumnsByName($expr->name->name, $expr->args)
            && $expr->class instanceof Node\Name
            && $this->isStoredRowModel($expr->class, $ast);
    }

    /**
     * Whether a closure is the per-row callback (`each`, `eachById`) or the per-chunk callback
     * (`chunk`, `chunkById`, `chunkByIdDesc`) of a query, or the per-row callback of a query's
     * fetched rows.
     *
     * @param  array<Node>  $ast
     * @return 'row'|'rows'|null
     */
    private function queryCallbackKind(Node\FunctionLike $scope, array $ast): ?string
    {
        $site = $this->callbackCall($scope, $ast);

        if ($site === null) {
            return null;
        }

        [$call, $position] = $site;

        if (! ($call instanceof Node\Expr\MethodCall || $call instanceof Node\Expr\StaticCall)
            || ! $call->name instanceof Node\Identifier) {
            return null;
        }

        $onQuery = $call instanceof Node\Expr\MethodCall
            ? $this->isQueryBuilder($call->var, $ast)
            : $call->class instanceof Node\Name && $this->isStoredRowModel($call->class, $ast);
        $method = $call->name->name;

        if ($onQuery && $position === 1 && in_array($method, ['chunk', 'chunkById', 'chunkByIdDesc'], true)) {
            return 'rows';
        }

        $onRows = $onQuery || ($call instanceof Node\Expr\MethodCall && $this->isStoredRowsFetch($call->var, $ast));

        return $onRows && $position === 0 && in_array($method, ['each', 'eachById'], true) ? 'row' : null;
    }

    /**
     * A query that has not fetched yet: a static query entry on the DB facade (`table`,
     * `connection`, `query`) or on a project model (`query`, `where...`, `with`, `select`,
     * `latest` and the other builder calls isQueryLink() lists), followed only by such
     * builder calls.
     *
     * @param  array<Node>  $ast
     */
    private function isQueryBuilder(Node\Expr $expr, array $ast): bool
    {
        while ($expr instanceof Node\Expr\MethodCall) {
            if (! $expr->name instanceof Node\Identifier
                || ! $this->isQueryLink($expr->name->name)
                || ! $this->selectsColumnsByName($expr->name->name, $expr->args)) {
                return false;
            }

            $expr = $expr->var;
        }

        if (! $expr instanceof Node\Expr\StaticCall
            || ! $expr->name instanceof Node\Identifier
            || ! $expr->class instanceof Node\Name
            || ! $this->selectsColumnsByName($expr->name->name, $expr->args)) {
            return false;
        }

        if ($this->isDbFacade($expr->class, $ast)) {
            return in_array($expr->name->name, ['table', 'connection', 'query'], true);
        }

        return $this->isQueryLink($expr->name->name) && $this->isStoredRowModel($expr->class, $ast);
    }

    /**
     * Whether a select call names its columns with string literals, alone or in an array, so
     * no expression can stand in for a stored column. Any other call passes.
     *
     * @param  array<Node>  $args  Raw argument list; only plain Args carry a value.
     */
    private function selectsColumnsByName(string $method, array $args): bool
    {
        if (! str_starts_with(strtolower($method), 'select') && strtolower($method) !== 'addselect') {
            return true;
        }

        foreach ($args as $arg) {
            if (! $arg instanceof Node\Arg || $arg->unpack || $arg->name !== null) {
                return false;
            }

            $values = $arg->value instanceof Node\Expr\Array_ ? $arg->value->items : [$arg];

            foreach ($values as $value) {
                if (! ($value instanceof Node\Arg || $value instanceof Node\Expr\ArrayItem)
                    || ! $value->value instanceof Node\Scalar\String_
                    || ($value instanceof Node\Expr\ArrayItem && ($value->unpack || $value->key !== null))) {
                    return false;
                }
            }
        }

        return true;
    }

    /**
     * Whether a fetch call's columns argument, if it passes one, names its columns as
     * selectsColumnsByName() requires: the first argument of all(), get(), first(),
     * firstOrFail() and sole(), the second of find() and findOrFail().
     *
     * @param  array<Node>  $args  Raw argument list; only plain Args carry a value.
     */
    private function fetchesColumnsByName(string $method, array $args): bool
    {
        $position = match (strtolower($method)) {
            'all', 'get', 'first', 'firstorfail', 'sole' => 0,
            'find', 'findorfail' => 1,
            default => null,
        };

        foreach ($args as $index => $arg) {
            // A named argument may be the columns whatever its position.
            if (! $arg instanceof Node\Arg || $arg->unpack || $arg->name !== null) {
                return false;
            }

            if ($index === $position && ! $this->selectsColumnsByName('select', [$arg])) {
                return false;
            }
        }

        return true;
    }

    /**
     * A builder call that returns the query it is called on, narrowed or ordered.
     */
    private function isQueryLink(string $method): bool
    {
        // A raw expression can select bound values in place of the stored columns.
        if (str_ends_with($method, 'Raw')) {
            return false;
        }

        return $this->isModelQueryMethod($method)
            || in_array($method, self::QUERY_LINK_METHODS, true)
            || preg_match('/^(?:orderBy|(?:left|right|cross)?[jJ]oin|(?:orH|h)aving|groupBy|select)(?:[A-Z]|$)/', $method) === 1;
    }

    /**
     * @param  array<Node>  $ast
     */
    private function isDbFacade(Node\Name $class, array $ast): bool
    {
        return in_array($this->classModel($class, $ast), ['Illuminate\\Support\\Facades\\DB', 'DB'], true);
    }

    /**
     * A project class that provably extends an Eloquent model whose `password`, read off an
     * instance, is the value stored in its column: no cast and no get accessor transform it.
     *
     * @param  array<Node>  $ast
     */
    private function isStoredRowModel(Node\Name $class, array $ast): bool
    {
        $fqn = $this->classModel($class, $ast);

        return $fqn !== null
            && $this->modelDetector()?->provablyExtendsModel($fqn, $this->getBasePath()) === true
            && $this->castResolver()?->readsStoredValue($fqn, 'password', $this->getBasePath(), $this->isLaravel11OrNewer()) === true;
    }

    /**
     * @param  array<Node>  $ast
     * @param  bool  $legacy  Read only the inputs read before the request() helper, the Request
     *                        facade and the string(), str() and validated() accessors were
     *                        added, for a value assigned to a local rather than written
     */
    private function isPasswordRelatedArgument(Node $node, array $ast, bool $legacy = false): bool
    {
        if ($node instanceof Node\Expr\Variable && is_string($node->name) && $node->name === 'password') {
            return true;
        }

        if ($node instanceof Node\Expr\PropertyFetch
            && $node->name instanceof Node\Identifier
            && $node->name->name === 'password') {
            return true;
        }

        if ($node instanceof Node\Expr\MethodCall
            && $node->name instanceof Node\Identifier
            && in_array($node->name->name, $legacy ? self::LEGACY_REQUEST_INPUT_METHODS : self::REQUEST_INPUT_METHODS, true)
            && $this->firstArgumentIsPasswordKey($node->args)) {
            return true;
        }

        // The request() helper and the Request facade count only as written values.
        if (! $legacy
            && $node instanceof Node\Expr\FuncCall
            && $this->isRequestHelper($node, $ast)
            && $this->firstArgumentIsPasswordKey($node->args)) {
            return true;
        }

        if (! $legacy
            && $node instanceof Node\Expr\StaticCall
            && $node->name instanceof Node\Identifier
            && in_array($node->name->name, self::REQUEST_INPUT_METHODS, true)
            && $node->class instanceof Node\Name
            && in_array($this->classModel($node->class, $ast), ['Illuminate\\Support\\Facades\\Request', 'Request'], true)
            && $this->firstArgumentIsPasswordKey($node->args)) {
            return true;
        }

        if ($node instanceof Node\Expr\ArrayDimFetch
            && $node->dim instanceof Node\Scalar\String_
            && $node->dim->value === 'password') {
            return true;
        }

        if ($node instanceof Node\Expr\BinaryOp\Coalesce) {
            return $this->isPasswordRelatedArgument($node->left, $ast, $legacy) || $this->isPasswordRelatedArgument($node->right, $ast, $legacy);
        }

        return false;
    }

    /**
     * Whether a call named request() is Laravel's global helper: written fully qualified, or
     * unqualified with no `use function` import of another request() and no request() declared
     * in the file or loaded in the namespace it is called from, which PHP would call first.
     *
     * @param  array<Node>  $ast
     */
    private function isRequestHelper(Node\Expr\FuncCall $call, array $ast): bool
    {
        if (! $call->name instanceof Node\Name) {
            return false;
        }

        $imports = $this->importsFor($call->name, $ast);
        $resolved = $imports->getResolvedName($call->name, Node\Stmt\Use_::TYPE_FUNCTION);

        if ($resolved !== null) {
            return $resolved->toLowerString() === 'request';
        }

        if ($call->name->toLowerString() !== 'request') {
            return false;
        }

        $namespace = $imports->getNamespace();

        if ($namespace !== null && function_exists($namespace->toString().'\\request')) {
            return false;
        }

        return ! $this->declaresRequestFunction($ast);
    }

    /**
     * Whether the file declares a function named request(), read once per file.
     *
     * @param  array<Node>  $ast
     */
    private function declaresRequestFunction(array $ast): bool
    {
        $root = $ast[0] ?? null;
        if ($root === null) {
            return false;
        }

        $cache = $this->requestFunctions ??= new \WeakMap;

        if (! isset($cache[$root])) {
            $declared = false;

            foreach ($this->parser->findNodes($ast, Node\Stmt\Function_::class) as $function) {
                if ($function instanceof Node\Stmt\Function_ && $function->name->toLowerString() === 'request') {
                    $declared = true;
                }
            }

            $cache[$root] = $declared;
        }

        return $cache[$root];
    }

    /**
     * Whether a value is hashed on every path: both branches of a ternary and both sides of a
     * `??` hash, recursively, and no wrapper other than a cast may return something else.
     */
    private function isAlwaysHashed(Node\Expr $node): bool
    {
        if ($node instanceof Node\Expr\Ternary) {
            return $this->isAlwaysHashed($node->if ?? $node->cond) && $this->isAlwaysHashed($node->else);
        }

        if ($node instanceof Node\Expr\BinaryOp\Coalesce) {
            return $this->isAlwaysHashed($node->left) && $this->isAlwaysHashed($node->right);
        }

        if ($node instanceof Node\Expr\Cast) {
            return $this->isAlwaysHashed($node->expr);
        }

        if ($node instanceof Node\Expr\FuncCall
            && ! ($node->name instanceof Node\Name && in_array($node->name->toLowerString(), ['bcrypt', 'password_hash'], true))) {
            return false;
        }

        return $this->isHashedValue($node);
    }

    /**
     * @param  array<Node>  $args  Raw argument list; only plain Args carry a value.
     */
    private function firstArgumentIsPasswordKey(array $args): bool
    {
        $first = $args[0] ?? null;

        return $first instanceof Node\Arg
            && ! $first->unpack
            && $first->value instanceof Node\Scalar\String_
            && $first->value->value === 'password';
    }

    private function isPasswordAssignmentTarget(Node $node): bool
    {
        if ($node instanceof Node\Expr\Variable && is_string($node->name) && $node->name === 'password') {
            return true;
        }

        if ($node instanceof Node\Expr\PropertyFetch
            && $node->name instanceof Node\Identifier
            && $node->name->name === 'password') {
            return true;
        }

        if ($node instanceof Node\Expr\ArrayDimFetch
            && $node->dim instanceof Node\Scalar\String_
            && $node->dim->value === 'password') {
            return true;
        }

        return false;
    }

    /**
     * Whether a raw password written to a local variable (`$password = ...`) or to a local
     * array (`$data['password'] = ...`) is provably not stored by this assignment, so the
     * assignment line need not be reported.
     *
     * The variable must not be visible to anything that could store it: the scope must be
     * readable (no compact(), extract(), variable variables, include or eval), and every read
     * of the variable in its function must be one of
     * - a direct argument of a persistence call that the method-call check reports, so the
     *   report moves to that call rather than disappearing: `$data` itself for the array, or
     *   the value under `'password'` in an inline array literal for `$password`;
     * - an argument of a consumer that only hashes, verifies or measures it, or authenticates
     *   with it (Hash::make(), password_verify(), Auth::attempt(), Password::reset(), ...),
     *   directly or inside an inline array literal;
     * - an operand of a comparison.
     * Any other read (another call, a return, an alias, a closure `use`, an arrow function,
     * a by-reference or compound assignment) keeps the report. A local array must also be
     * provably a plain local array (see isProvenLocalArray()).
     *
     * @param  array<int, string>  $plaintextVars  Plaintext-password array names, matched across the file as the call check matches them
     */
    private function isLocalPasswordWriteNotStoredHere(Node\Expr\Assign $assign, FunctionScopeIndex $scopes, array $plaintextVars): bool
    {
        $target = $assign->var;

        if ($target instanceof Node\Expr\Variable && is_string($target->name)) {
            $name = $target->name;
            $arrayForm = false;
        } elseif ($target instanceof Node\Expr\ArrayDimFetch
            && $target->var instanceof Node\Expr\Variable
            && is_string($target->var->name)) {
            $name = $target->var->name;
            $arrayForm = true;
        } else {
            return false;
        }

        // An assignment used as an expression hands its value on to whatever contains it.
        if (! $scopes->parentOf($assign) instanceof Node\Stmt\Expression) {
            return false;
        }

        $scope = $scopes->scopeOf($assign);

        if ($scope === null || $scopes->functionOf($scope) === null) {
            return false;
        }

        if ($arrayForm && ! $this->isProvenLocalArray($name, $assign, $scope, $scopes)) {
            return false;
        }

        // Everything below depends only on the scope and the variable, so a method writing the
        // same variable many times scans its body once.
        $cacheKey = 'reads:'.$scope.':'.$name.':'.($arrayForm ? 'array' : 'bare');
        $verdict = $this->scopeScanCache[$cacheKey]
            ??= $this->scopeKeepsVariableLocal($name, $arrayForm, $scope, $scopes, $plaintextVars);

        return $verdict === true;
    }

    /**
     * The scope-wide half of isLocalPasswordWriteNotStoredHere().
     *
     * @param  array<int, string>  $plaintextVars  Plaintext-password array names, matched across the file as the call check matches them
     */
    private function scopeKeepsVariableLocal(string $name, bool $arrayForm, int $scope, FunctionScopeIndex $scopes, array $plaintextVars): bool
    {
        if ($this->isScopeOpaque($scope, $scopes)) {
            return false;
        }

        // A closure importing the variable by reference writes the enclosing scope's variable,
        // whose reads are out of sight here.
        if (count($this->scopesSharingVariable($scope, $name, $scopes)) > 1) {
            return false;
        }

        if ($this->isReadByArrowFunction($name, $scope, $scopes)) {
            return false;
        }

        foreach ($scopes->variablesNamed($scope, $name) as $variable) {
            if ($this->isVariableWrite($variable, $scopes)) {
                continue;
            }

            if (! $this->isReadThatKeepsPasswordLocal($variable, $name, $arrayForm, $scopes, $plaintextVars)) {
                return false;
            }
        }

        return true;
    }

    /**
     * Whether code in a scope can reach its local variables without naming them.
     */
    private function isScopeOpaque(int $scope, FunctionScopeIndex $scopes): bool
    {
        $opaque = $this->scopeScanCache['opaque:'.$scope] ??= $this->scanScopeOpaque($scope, $scopes);

        return $opaque === true;
    }

    private function scanScopeOpaque(int $scope, FunctionScopeIndex $scopes): bool
    {
        foreach ([$scope, ...$scopes->arrowFunctionScopesWithin($scope)] as $checked) {
            foreach ($scopes->nodesIn($checked) as $node) {
                if ($node instanceof Node\Expr\Variable && ! is_string($node->name)) {
                    return true;
                }

                if ($node instanceof Node\Expr\Include_ || $node instanceof Node\Expr\Eval_) {
                    return true;
                }

                if ($this->callsFunction($node, self::SCOPE_OPAQUE_FUNCTIONS, $scopes)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Whether a variable occurrence is written rather than read: `$var = ...` or
     * `$var[...] = ...`, at any depth of offsets.
     */
    private function isVariableWrite(Node\Expr\Variable $variable, FunctionScopeIndex $scopes): bool
    {
        $child = $variable;
        $parent = $scopes->parentOf($variable);

        while ($parent instanceof Node\Expr\ArrayDimFetch && $parent->var === $child) {
            $child = $parent;
            $parent = $scopes->parentOf($parent);
        }

        return $parent instanceof Node\Expr\Assign && $parent->var === $child;
    }

    /**
     * @param  array<int, string>  $plaintextVars  Plaintext-password array names, matched across the file as the call check matches them
     */
    private function isReadThatKeepsPasswordLocal(
        Node\Expr\Variable $read,
        string $name,
        bool $arrayForm,
        FunctionScopeIndex $scopes,
        array $plaintextVars,
    ): bool {
        if ($this->isPresenceCheckOrOtherKeyUnset($read, $scopes)) {
            return true;
        }

        $parent = $scopes->parentOf($read);

        // A comparison reads nothing out when the other side is provably not a stored value:
        // checking the plain password against what is stored means the store holds it raw.
        if ($parent instanceof Node\Expr\BinaryOp\Identical
            || $parent instanceof Node\Expr\BinaryOp\NotIdentical
            || $parent instanceof Node\Expr\BinaryOp\Equal
            || $parent instanceof Node\Expr\BinaryOp\NotEqual) {
            return $this->isUnstoredValue($parent->left === $read ? $parent->right : $parent->left, $scopes->scopeOf($read) ?? 0, $scopes, true);
        }

        $argument = $read;

        if ($parent instanceof Node\Expr\ArrayItem) {
            if ($parent->value !== $read || $parent->byRef || $parent->unpack) {
                return false;
            }

            $array = $scopes->parentOf($parent);

            if (! $array instanceof Node\Expr\Array_) {
                return false;
            }

            $argument = $array;
            $parent = $scopes->parentOf($array);
        }

        if (! $parent instanceof Node\Arg || $parent->value !== $argument || $parent->unpack || $parent->byRef) {
            return false;
        }

        $call = $scopes->parentOf($parent);

        if ($this->isPersistenceCall($call)) {
            // The method-call check reports `$data` itself when it holds a plaintext password,
            // an inline `'password' => $password`, and the value of
            // `setAttribute('password', $password)`, so the report moves to the call.
            if ($arrayForm) {
                return $argument === $read
                    && $call !== null
                    && in_array($name, $plaintextVars, true);
            }

            if ($argument === $read) {
                return $this->isPasswordSetAttributeValue($call, $parent);
            }

            return $this->passwordKeyHolds($read, $scopes);
        }

        return $this->isPasswordSafeConsumer($call, $scopes);
    }

    /**
     * Whether an expression is provably not a stored value: a literal; a request input such
     * as `$request->password_confirmation`, `$request->input('password_confirmation')` or
     * `request('password_confirmation')`, read from a provable request (see
     * isProvableRequest()) with no default or a literal one; or, when `$followLocal`, a local
     * assigned only from those and never handed to a call, which could fill it by reference.
     */
    private function isUnstoredValue(Node\Expr $expr, int $scope, FunctionScopeIndex $scopes, bool $followLocal): bool
    {
        if ($this->isLiteral($expr)) {
            return true;
        }

        if ($expr instanceof Node\Expr\PropertyFetch) {
            return $expr->name instanceof Node\Identifier && $this->isProvableRequest($expr->var, $scope, $scopes);
        }

        if ($expr instanceof Node\Expr\MethodCall) {
            return $expr->name instanceof Node\Identifier
                && in_array($expr->name->name, ['input', 'get', 'post', 'query', 'json'], true)
                && $this->hasNoStoredDefault($expr->args)
                && $this->isProvableRequest($expr->var, $scope, $scopes);
        }

        if ($expr instanceof Node\Expr\FuncCall) {
            return $expr->args !== []
                && $this->hasNoStoredDefault($expr->args)
                && $this->callsFunction($expr, ['request'], $scopes);
        }

        if (! $followLocal || ! $expr instanceof Node\Expr\Variable || ! is_string($expr->name)) {
            return false;
        }

        $name = $expr->name;
        $function = $scopes->functionOf($scope);

        if ($function === null
            || $this->isParameterOrCapture($name, $function)
            || isset($this->indirectlyWrittenNames($scope, $scopes)[$name])) {
            return false;
        }

        $assigned = false;

        foreach ($scopes->variablesNamed($scope, $name) as $variable) {
            $parent = $scopes->parentOf($variable);

            if ($parent instanceof Node\Arg) {
                return false;
            }

            if (! $parent instanceof Node\Expr\Assign || $parent->var !== $variable) {
                continue;
            }

            if (! $this->isUnstoredValue($parent->expr, $scope, $scopes, false)) {
                return false;
            }

            $assigned = true;
        }

        return $assigned;
    }

    private function isLiteral(Node\Expr $expr): bool
    {
        return $expr instanceof Node\Scalar\String_
            || $expr instanceof Node\Scalar\Int_
            || $expr instanceof Node\Scalar\Float_
            || $expr instanceof Node\Expr\ConstFetch;
    }

    /**
     * Whether a request read takes a key alone, or a key and a literal default.
     *
     * @param  array<Node>  $args  Raw argument list; a placeholder is not a plain read
     */
    private function hasNoStoredDefault(array $args): bool
    {
        if (count($args) === 1) {
            return $args[0] instanceof Node\Arg && ! $args[0]->unpack;
        }

        return count($args) === 2
            && $args[0] instanceof Node\Arg
            && $args[1] instanceof Node\Arg
            && $this->isLiteral($args[1]->value);
    }

    /**
     * Whether an expression is provably the current request: `request()`, `$this` in a class
     * provably extending Illuminate's Request or FormRequest, or a parameter typed as one of
     * those (or a provable FormRequest subclass) that the function never rebinds. A variable
     * that is merely named `$request` is not enough.
     */
    private function isProvableRequest(Node\Expr $expr, int $scope, FunctionScopeIndex $scopes): bool
    {
        if ($expr instanceof Node\Expr\FuncCall) {
            return $expr->args === [] && $this->callsFunction($expr, ['request'], $scopes);
        }

        if (! $expr instanceof Node\Expr\Variable || ! is_string($expr->name) || ! $this->parser instanceof AstParser) {
            return false;
        }

        if ($expr->name === 'this') {
            $class = $scopes->parentOf($expr);

            while ($class !== null && ! $class instanceof Node\Stmt\Class_) {
                $class = $scopes->parentOf($class);
            }

            $parent = $class?->extends === null ? null : $scopes->resolvedClassName($class->extends);

            return $parent !== null && $this->isRequestClass($this->parser, $parent, 0);
        }

        $function = $scopes->functionOf($scope);

        if ($function === null || isset($this->indirectlyWrittenNames($scope, $scopes)[$expr->name])) {
            return false;
        }

        foreach ($scopes->variablesNamed($scope, $expr->name) as $variable) {
            $assign = $scopes->parentOf($variable);

            if ($assign instanceof Node\Expr\Assign && $assign->var === $variable) {
                return false;
            }
        }

        foreach ($function->getParams() as $param) {
            if (! $param->var instanceof Node\Expr\Variable || $param->var->name !== $expr->name) {
                continue;
            }

            $type = $param->type instanceof Node\NullableType ? $param->type->type : $param->type;
            $fqn = $type instanceof Node\Name ? $scopes->resolvedClassName($type) : null;

            return $fqn !== null && $this->isRequestClass($this->parser, $fqn, 0);
        }

        return false;
    }

    /**
     * Whether a read takes nothing out of the variable: `isset(...)` or `empty(...)` of it or
     * of an offset of it, or `unset($var['key'])` of a key other than 'password'.
     */
    private function isPresenceCheckOrOtherKeyUnset(Node\Expr\Variable $read, FunctionScopeIndex $scopes): bool
    {
        $node = $read;
        $parent = $scopes->parentOf($read);

        while ($parent instanceof Node\Expr\ArrayDimFetch && $parent->var === $node) {
            $node = $parent;
            $parent = $scopes->parentOf($parent);
        }

        if ($parent instanceof Node\Expr\Isset_ || ($parent instanceof Node\Expr\Empty_ && $parent->expr === $node)) {
            return true;
        }

        if (! $parent instanceof Node\Stmt\Unset_ || ! $node instanceof Node\Expr\ArrayDimFetch) {
            return false;
        }

        $offset = $scopes->parentOf($read);

        return $offset instanceof Node\Expr\ArrayDimFetch
            && $offset->dim instanceof Node\Scalar\String_
            && $offset->dim->value !== 'password';
    }

    /**
     * Whether a class name, resolved through the file's namespace and imports, is `$fqn` or
     * the global alias of its short name (`\Hash`, or `Hash` in the global namespace).
     */
    private function namesClass(Node\Name $name, string $fqn, FunctionScopeIndex $scopes): bool
    {
        $resolved = $scopes->resolvedClassName($name);

        if ($resolved === null) {
            return false;
        }

        $resolved = strtolower($resolved);
        $shortName = substr($fqn, (int) strrpos($fqn, '\\') + 1);

        return $resolved === strtolower($fqn) || $resolved === strtolower($shortName);
    }

    /**
     * Whether an expression is a call to one of the global functions `$functions`, after
     * `use function` imports.
     *
     * @param  array<int, string>  $functions  Lowercase global function names
     */
    private function callsFunction(Node $expr, array $functions, FunctionScopeIndex $scopes): bool
    {
        return $expr instanceof Node\Expr\FuncCall
            && $expr->name instanceof Node\Name
            && in_array($scopes->resolvedFunctionName($expr->name), $functions, true);
    }

    /**
     * Whether an expression is a static call `$method` on the class `$fqn`.
     */
    private function isStaticCallOn(Node\Expr $expr, string $fqn, string $method, FunctionScopeIndex $scopes): bool
    {
        return $expr instanceof Node\Expr\StaticCall
            && $expr->class instanceof Node\Name
            && $expr->name instanceof Node\Identifier
            && $expr->name->name === $method
            && $this->namesClass($expr->class, $fqn, $scopes);
    }

    /**
     * Whether a variable is a scope's own result of Validator::make(): every assignment to it
     * is from Validator::make(), and it is not a parameter, a captured variable or written any
     * other way.
     */
    private function isLocalValidator(string $name, int $scope, FunctionScopeIndex $scopes): bool
    {
        $function = $scopes->functionOf($scope);

        if ($function === null || $this->isParameterOrCapture($name, $function)) {
            return false;
        }

        if (isset($this->indirectlyWrittenNames($scope, $scopes)[$name])) {
            return false;
        }

        $assigned = false;

        foreach ($scopes->variablesNamed($scope, $name) as $variable) {
            $assign = $scopes->parentOf($variable);

            if (! $assign instanceof Node\Expr\Assign || $assign->var !== $variable) {
                continue;
            }

            if (! $this->isStaticCallOn($assign->expr, self::VALIDATOR_FACADE, 'make', $scopes)) {
                return false;
            }

            $assigned = true;
        }

        return $assigned;
    }

    private function isParameterOrCapture(string $name, Node\FunctionLike $function): bool
    {
        foreach ($function->getParams() as $param) {
            if ($param->var instanceof Node\Expr\Variable && $param->var->name === $name) {
                return true;
            }
        }

        if ($function instanceof Node\Expr\Closure) {
            foreach ($function->uses as $use) {
                if ($use->var->name === $name) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * The scope a variable is written in, followed by each enclosing scope that shares it
     * because the closure in between imports it by reference.
     *
     * @return non-empty-list<int>
     */
    private function scopesSharingVariable(int $scope, string $name, FunctionScopeIndex $scopes): array
    {
        $shared = [$scope];

        while (($function = $scopes->functionOf($scope)) instanceof Node\Expr\Closure
            && ($outer = $scopes->outerOf($scope)) !== null) {
            $byReference = false;

            foreach ($function->uses as $use) {
                $byReference = $byReference || ($use->byRef && $use->var->name === $name);
            }

            if (! $byReference) {
                break;
            }

            $shared[] = $scope = $outer;
        }

        return $shared;
    }

    /**
     * Whether a variable is the value of a `'password' => ...` array item.
     */
    private function passwordKeyHolds(Node\Expr\Variable $read, FunctionScopeIndex $scopes): bool
    {
        $item = $scopes->parentOf($read);

        return $item instanceof Node\Expr\ArrayItem
            && $item->key instanceof Node\Scalar\String_
            && $item->key->value === 'password';
    }

    /**
     * Whether an argument is the value `setAttribute('password', ...)` writes.
     */
    private function isPasswordSetAttributeValue(?Node $call, Node\Arg $value): bool
    {
        if (! ($call instanceof Node\Expr\MethodCall || $call instanceof Node\Expr\StaticCall)
            || ! $call->name instanceof Node\Identifier
            || $call->name->name !== 'setAttribute') {
            return false;
        }

        $key = $call->args[0] ?? null;

        return ($call->args[1] ?? null) === $value
            && $key instanceof Node\Arg
            && $key->value instanceof Node\Scalar\String_
            && $key->value->value === 'password';
    }

    private function isPersistenceCall(?Node $call): bool
    {
        return ($call instanceof Node\Expr\MethodCall || $call instanceof Node\Expr\StaticCall)
            && $call->name instanceof Node\Identifier
            && in_array($call->name->name, self::PASSWORD_PERSISTENCE_METHODS, true);
    }

    /**
     * A call that hashes, verifies or measures a password, validates it without handing the
     * data back, or authenticates with it, without storing it.
     */
    private function isPasswordSafeConsumer(?Node $call, FunctionScopeIndex $scopes): bool
    {
        if ($call instanceof Node\Expr\FuncCall) {
            return $this->callsFunction($call, self::PASSWORD_SAFE_FUNCTIONS, $scopes);
        }

        if ($call instanceof Node\Expr\StaticCall) {
            if (! $call->class instanceof Node\Name || ! $call->name instanceof Node\Identifier) {
                return false;
            }

            $method = $call->name->name;

            if ($method === 'make' && $this->namesClass($call->class, self::VALIDATOR_FACADE, $scopes)) {
                return $this->validatorOnlyReportsOutcome($call, $scopes);
            }

            if (in_array($method, ['reset', 'sendResetLink'], true) && $this->namesClass($call->class, self::PASSWORD_FACADE, $scopes)) {
                return $method === 'sendResetLink' || $this->resetCallbackKeepsPasswordHashed($call, $scopes);
            }

            return (in_array($method, ['make', 'check'], true) && $this->namesClass($call->class, self::HASH_FACADE, $scopes))
                || (in_array($method, self::AUTH_GUARD_METHODS, true) && $this->namesClass($call->class, self::AUTH_FACADE, $scopes));
        }

        if (! $call instanceof Node\Expr\MethodCall || ! $call->name instanceof Node\Identifier) {
            return false;
        }

        if (in_array($call->name->name, self::AUTH_GUARD_METHODS, true)) {
            return $this->isAuthGuard($call->var, $scopes, true);
        }

        if (! $this->isStaticCallOn($call->var, self::PASSWORD_FACADE, 'broker', $scopes)) {
            return false;
        }

        return $call->name->name === 'sendResetLink'
            || ($call->name->name === 'reset' && $this->resetCallbackKeepsPasswordHashed($call, $scopes));
    }

    /**
     * Whether a Validator::make() call is used only for its verdict, directly or through a
     * local `$validator` assigned from it (see localValidatorOnlyReportsOutcome()).
     */
    private function validatorOnlyReportsOutcome(Node\Expr\StaticCall $make, FunctionScopeIndex $scopes): bool
    {
        $use = $scopes->parentOf($make);

        if ($use instanceof Node\Expr\Assign
            && $use->expr === $make
            && $use->var instanceof Node\Expr\Variable
            && is_string($use->var->name)
            && $scopes->parentOf($use) instanceof Node\Stmt\Expression) {
            return $this->localValidatorOnlyReportsOutcome($use->var->name, $make, $scopes);
        }

        return $use instanceof Node\Expr\MethodCall
            && $use->var === $make
            && $this->isValidatorOutcomeCall($use, $scopes);
    }

    /**
     * `->fails()`, `->passes()`, `->errors()`, `->messages()`, `->after(...)`,
     * `->sometimes(...)`, or a `->validate()` whose returned data is discarded.
     */
    private function isValidatorOutcomeCall(Node\Expr\MethodCall $call, FunctionScopeIndex $scopes): bool
    {
        if (! $call->name instanceof Node\Identifier) {
            return false;
        }

        return in_array($call->name->name, self::VALIDATOR_OUTCOME_METHODS, true)
            || ($call->name->name === 'validate' && $scopes->parentOf($call) instanceof Node\Stmt\Expression);
    }

    /**
     * Whether a local `$validator`, assigned once from `$make` and not otherwise written,
     * captured or reachable without its name, is used only through outcome calls or handed
     * to `->withErrors()`.
     */
    private function localValidatorOnlyReportsOutcome(string $name, Node\Expr\StaticCall $make, FunctionScopeIndex $scopes): bool
    {
        $scope = $scopes->scopeOf($make);

        if ($scope === null) {
            return false;
        }

        // Keyed without $make: a validator assigned from more than one call fails either way.
        $verdict = $this->scopeScanCache['validator:'.$scope.':'.$name]
            ??= $this->scanLocalValidator($name, $make, $scope, $scopes);

        return $verdict === true;
    }

    private function scanLocalValidator(string $name, Node\Expr\StaticCall $make, int $scope, FunctionScopeIndex $scopes): bool
    {
        $function = $scopes->functionOf($scope);

        if ($function === null
            || $this->isParameterOrCapture($name, $function)
            || $this->isScopeOpaque($scope, $scopes)
            || isset($this->indirectlyWrittenNames($scope, $scopes)[$name])
            || count($this->scopesSharingVariable($scope, $name, $scopes)) > 1
            || $this->isReadByArrowFunction($name, $scope, $scopes)) {
            return false;
        }

        foreach ($scopes->variablesNamed($scope, $name) as $node) {
            $parent = $scopes->parentOf($node);

            if ($parent instanceof Node\Expr\Assign && $parent->var === $node) {
                if ($parent->expr !== $make) {
                    return false;
                }

                continue;
            }

            if ($parent instanceof Node\Expr\MethodCall && $parent->var === $node && $this->isValidatorOutcomeCall($parent, $scopes)) {
                continue;
            }

            $call = $parent instanceof Node\Arg && $parent->value === $node ? $scopes->parentOf($parent) : null;

            if ($call instanceof Node\Expr\MethodCall
                && $call->name instanceof Node\Identifier
                && $call->name->name === 'withErrors') {
                continue;
            }

            return false;
        }

        return true;
    }

    /**
     * Whether a password reset's callback keeps the new password hashed: it is a closure
     * whose second parameter, the plain password, is read only as an argument of
     * Hash::make(), bcrypt() or password_hash(). A callback reading the credentials
     * variable itself captures it, which the caller already counts as a read that keeps
     * the report.
     */
    private function resetCallbackKeepsPasswordHashed(Node\Expr\StaticCall|Node\Expr\MethodCall $reset, FunctionScopeIndex $scopes): bool
    {
        $callbackArg = $reset->args[1] ?? null;
        $callback = $callbackArg instanceof Node\Arg ? $callbackArg->value : null;

        if (! $callback instanceof Node\Expr\Closure && ! $callback instanceof Node\Expr\ArrowFunction) {
            return false;
        }

        // compact(), func_get_args() and the like read the plain password without naming it.
        if ($this->isScopeOpaque(spl_object_id($callback), $scopes)) {
            return false;
        }

        // A variadic parameter receives the plain password without naming it.
        foreach ($callback->params as $param) {
            if ($param->variadic) {
                return false;
            }
        }

        $plain = $callback->params[1]->var ?? null;
        $plainName = $plain instanceof Node\Expr\Variable && is_string($plain->name) ? $plain->name : null;

        /** @var array<Node\Expr\Variable> $variables */
        $variables = $this->parser->findNodes([$callback], Node\Expr\Variable::class);

        foreach ($variables as $variable) {
            if (! $variable instanceof Node\Expr\Variable || $variable === $plain) {
                continue;
            }

            if ($plainName !== null && $variable->name === $plainName && ! $this->isHashingArgument($variable, $scopes)) {
                return false;
            }
        }

        return true;
    }

    /**
     * Whether an expression is passed directly to Hash::make(), bcrypt() or password_hash().
     */
    private function isHashingArgument(Node\Expr $expr, FunctionScopeIndex $scopes): bool
    {
        $arg = $scopes->parentOf($expr);

        if (! $arg instanceof Node\Arg || $arg->value !== $expr) {
            return false;
        }

        $call = $scopes->parentOf($arg);

        return $call instanceof Node\Expr
            && ($this->callsFunction($call, ['bcrypt', 'password_hash'], $scopes)
                || $this->isStaticCallOn($call, self::HASH_FACADE, 'make', $scopes));
    }

    /**
     * `auth()`, `Auth::guard(...)`, `auth()->guard(...)`, or, when `$allowOwnGuard`, a
     * `$this->guard()` that the enclosing class provably resolves to an auth guard.
     */
    private function isAuthGuard(Node\Expr $expr, FunctionScopeIndex $scopes, bool $allowOwnGuard): bool
    {
        if ($expr instanceof Node\Expr\FuncCall) {
            return $this->callsFunction($expr, ['auth'], $scopes);
        }

        if ($expr instanceof Node\Expr\StaticCall) {
            return $this->isStaticCallOn($expr, self::AUTH_FACADE, 'guard', $scopes);
        }

        if (! $expr instanceof Node\Expr\MethodCall
            || ! $expr->name instanceof Node\Identifier
            || $expr->name->name !== 'guard') {
            return false;
        }

        if ($expr->var instanceof Node\Expr\FuncCall) {
            return $this->callsFunction($expr->var, ['auth'], $scopes);
        }

        return $allowOwnGuard
            && $expr->var instanceof Node\Expr\Variable
            && $expr->var->name === 'this'
            && $this->classGuardIsAuthGuard($expr, $scopes);
    }

    /**
     * Whether the `$this->guard()` of the class around a call is an auth guard: the class
     * declares a guard() whose every return is one, or, declaring none, it takes Laravel's
     * AuthenticatesUsers guard() (see usesAuthenticatesUsersGuard()).
     */
    private function classGuardIsAuthGuard(Node $call, FunctionScopeIndex $scopes): bool
    {
        $class = $scopes->parentOf($call);

        while ($class !== null && ! $class instanceof Node\Stmt\Class_) {
            $class = $scopes->parentOf($class);
        }

        if ($class === null) {
            return false;
        }

        $guard = $class->getMethod('guard');

        if ($guard === null) {
            return $this->usesAuthenticatesUsersGuard($class, $scopes);
        }

        if ($guard->stmts === null) {
            return false;
        }

        /** @var array<Node\Stmt\Return_> $returns */
        $returns = $this->parser->findNodes($guard->stmts, Node\Stmt\Return_::class);

        if ($returns === []) {
            return false;
        }

        foreach ($returns as $return) {
            if (! $return instanceof Node\Stmt\Return_
                || $return->expr === null
                || ! $this->isAuthGuard($return->expr, $scopes, false)) {
                return false;
            }
        }

        return true;
    }

    /**
     * Whether a class without a guard() of its own gets AuthenticatesUsers' guard(): it uses
     * the trait and no `insteadof` or `as` adaptation names guard.
     *
     * A trait method overrides an inherited one, so a parent's guard() does not matter. Nor
     * does another trait declaring guard() without an adaptation: two traits supplying one
     * method is a fatal collision unless an adaptation resolves it, and that is rejected here.
     */
    private function usesAuthenticatesUsersGuard(Node\Stmt\Class_ $class, FunctionScopeIndex $scopes): bool
    {
        $uses = false;

        foreach ($class->getTraitUses() as $traitUse) {
            foreach ($traitUse->adaptations as $adaptation) {
                if ($adaptation->method->toLowerString() === 'guard') {
                    return false;
                }
            }

            foreach ($traitUse->traits as $trait) {
                $uses = $uses || $this->namesClass($trait, self::AUTHENTICATES_USERS, $scopes);
            }
        }

        return $uses;
    }

    /**
     * Whether `$name`, written to at `$write`, is provably a plain local array there.
     *
     * Within the enclosing function it must not be a parameter or a captured variable, every
     * assignment to it must produce an array (a literal, a request or validator method that
     * returns one, or an array-returning function), at least one such assignment must precede
     * the write, and nothing else may write to it (by reference, compound assignment,
     * destructuring, foreach or global).
     */
    private function isProvenLocalArray(string $name, Node\Expr\Assign $write, int $scope, FunctionScopeIndex $scopes): bool
    {
        $first = $this->scopeScanCache['array:'.$scope.':'.$name]
            ??= ($this->firstLocalArrayAssignment($name, $scope, $scopes) ?? false);

        return $first instanceof Node\Expr\Assign && $this->startsBefore($first, $write);
    }

    /**
     * The first assignment making `$name` a plain local array in a scope, or null when it is
     * not provably one there (see isProvenLocalArray()).
     */
    private function firstLocalArrayAssignment(string $name, int $scope, FunctionScopeIndex $scopes): ?Node\Expr\Assign
    {
        $function = $scopes->functionOf($scope);

        if ($function === null
            || in_array($name, self::SUPERGLOBALS, true)
            || $this->isParameterOrCapture($name, $function)) {
            return null;
        }

        if (isset($this->indirectlyWrittenNames($scope, $scopes)[$name])) {
            return null;
        }

        $first = null;

        foreach ($scopes->variablesNamed($scope, $name) as $variable) {
            $assign = $scopes->parentOf($variable);

            if (! $assign instanceof Node\Expr\Assign || $assign->var !== $variable) {
                continue;
            }

            if (! $this->isLocalArrayExpression($assign->expr, $scope, $scopes)) {
                return null;
            }

            if ($first === null || $this->startsBefore($assign, $first)) {
                $first = $assign;
            }
        }

        return $first;
    }

    /**
     * The names a scope writes other than through a plain `$var = expr` (see
     * variablesWrittenIndirectly()), memoised per scope.
     *
     * @return array<string, true>
     */
    private function indirectlyWrittenNames(int $scope, FunctionScopeIndex $scopes): array
    {
        if (isset($this->indirectlyWrittenCache[$scope])) {
            return $this->indirectlyWrittenCache[$scope];
        }

        $names = [];

        foreach ($scopes->nodesIn($scope) as $node) {
            foreach ($this->variablesWrittenIndirectly($node) as $name) {
                $names[$name] = true;
            }
        }

        return $this->indirectlyWrittenCache[$scope] = $names;
    }

    /**
     * Whether `$name` occurs in an arrow function nested in a scope, which captures it.
     */
    private function isReadByArrowFunction(string $name, int $scope, FunctionScopeIndex $scopes): bool
    {
        foreach ($scopes->arrowFunctionScopesWithin($scope) as $arrowScope) {
            if ($scopes->variablesNamed($arrowScope, $name) !== []) {
                return true;
            }
        }

        return false;
    }

    /**
     * Names of the variables a node writes other than through a plain `$var = expr`.
     *
     * @return array<int, string>
     */
    private function variablesWrittenIndirectly(Node $node): array
    {
        $targets = [];

        if ($node instanceof Node\Expr\AssignRef) {
            $targets = [$node->var, $node->expr];
        } elseif ($node instanceof Node\Expr\AssignOp) {
            $targets = [$node->var];
        } elseif ($node instanceof Node\Expr\Assign
            && ($node->var instanceof Node\Expr\List_ || $node->var instanceof Node\Expr\Array_)) {
            $targets = [$node->var];
        } elseif ($node instanceof Node\Stmt\Foreach_) {
            $targets = array_filter([$node->keyVar, $node->valueVar]);
        } elseif ($node instanceof Node\Stmt\Global_) {
            $targets = $node->vars;
        } elseif ($node instanceof Node\Expr\Closure) {
            foreach ($node->uses as $use) {
                if ($use->byRef) {
                    $targets[] = $use->var;
                }
            }
        }

        $names = [];

        foreach ($targets as $target) {
            if ($target instanceof Node\Expr\Variable && is_string($target->name)) {
                $names[] = $target->name;

                continue;
            }

            /** @var array<Node\Expr\Variable> $variables */
            $variables = $this->parser->findNodes([$target], Node\Expr\Variable::class);

            foreach ($variables as $variable) {
                if ($variable instanceof Node\Expr\Variable && is_string($variable->name)) {
                    $names[] = $variable->name;
                }
            }
        }

        return $names;
    }

    /**
     * Whether an expression always produces a plain array.
     */
    private function isLocalArrayExpression(Node\Expr $expr, int $scope, FunctionScopeIndex $scopes): bool
    {
        if ($expr instanceof Node\Expr\Array_) {
            return true;
        }

        if ($expr instanceof Node\Expr\FuncCall) {
            return $this->callsFunction($expr, self::ARRAY_RETURNING_FUNCTIONS, $scopes);
        }

        // Arr::only($input, [...]), Arr::except($input, [...])
        if ($expr instanceof Node\Expr\StaticCall) {
            return $this->isStaticCallOn($expr, self::ARR_CLASS, 'only', $scopes)
                || $this->isStaticCallOn($expr, self::ARR_CLASS, 'except', $scopes);
        }

        if (! $expr instanceof Node\Expr\MethodCall || ! $expr->name instanceof Node\Identifier) {
            return false;
        }

        $method = $expr->name->name;

        // $this->validate($request, [...]) in a controller using ValidatesRequests, or
        // $this->validate() in a Livewire or Volt component: both return the validated array
        if ($method === 'validate'
            && $expr->var instanceof Node\Expr\Variable
            && $expr->var->name === 'this') {
            return $this->thisValidateIsLaravels($expr, $scopes);
        }

        // Validator::make(...)->validate() or ->validated(), directly or through a local validator
        if (in_array($method, ['validate', 'validated'], true) && $expr->args === []) {
            if ($this->isStaticCallOn($expr->var, self::VALIDATOR_FACADE, 'make', $scopes)) {
                return true;
            }

            if ($expr->var instanceof Node\Expr\Variable
                && is_string($expr->var->name)
                && $this->isLocalValidator($expr->var->name, $scope, $scopes)) {
                return true;
            }
        }

        if (! $this->isRequestReceiver($expr->var, $scope, $scopes)) {
            return false;
        }

        if (in_array($method, self::REQUEST_ARRAY_METHODS, true)) {
            return true;
        }

        return in_array($method, self::REQUEST_ARRAY_METHODS_WITHOUT_KEY, true)
            && $expr->args === [];
    }

    /**
     * Whether `$this->validate()` at `$call` is Laravel's: the enclosing class, or a project
     * parent, uses ValidatesRequests or extends a Livewire or Volt component, and neither it
     * nor a parent below that point declares a validate() of its own. Outside any class it is
     * accepted only in a file that calls a Volt function (a functional Volt component).
     */
    private function thisValidateIsLaravels(Node $call, FunctionScopeIndex $scopes): bool
    {
        $class = $scopes->parentOf($call);

        while ($class !== null && ! $class instanceof Node\Stmt\Class_) {
            $class = $scopes->parentOf($class);
        }

        if ($class === null) {
            return $scopes->callsImportedFunctionIn('livewire\\volt\\');
        }

        $resolve = static fn (Node\Name $name): ?string => $scopes->resolvedClassName($name);

        for ($depth = 0; $depth < 10; $depth++) {
            if ($class->getMethod('validate') !== null) {
                return false;
            }

            foreach ($class->getTraitUses() as $traitUse) {
                foreach ($traitUse->traits as $trait) {
                    if (in_array(strtolower(ltrim((string) $resolve($trait), '\\')), self::VALIDATE_PROVIDERS, true)) {
                        return true;
                    }
                }
            }

            $parent = $class->extends === null ? null : $resolve($class->extends);

            if ($parent === null) {
                return false;
            }

            if (in_array(strtolower(ltrim($parent, '\\')), self::VALIDATE_PROVIDERS, true)) {
                return true;
            }

            if (! $this->parser instanceof AstParser) {
                return false;
            }

            $this->modelDetector ??= new EloquentModelDetector($this->parser);
            $declaration = $this->modelDetector->findProjectClass($parent, $this->getBasePath());

            if ($declaration === null) {
                return false;
            }

            [$class, $fileAst] = $declaration;
            $parser = $this->parser;
            $resolve = static fn (Node\Name $name): ?string => $parser->resolveClassName($fileAst, $name);
        }

        return false;
    }

    /**
     * `$request`, a parameter typed as a request class, `request()`, or `->safe()` on any.
     */
    private function isRequestReceiver(Node\Expr $expr, int $scope, FunctionScopeIndex $scopes): bool
    {
        if ($expr instanceof Node\Expr\Variable) {
            return $expr->name === 'request' || $this->isRequestTypedParameter($expr, $scope, $scopes);
        }

        if ($expr instanceof Node\Expr\FuncCall) {
            return $this->callsFunction($expr, ['request'], $scopes) && $expr->args === [];
        }

        return $expr instanceof Node\Expr\MethodCall
            && $expr->name instanceof Node\Identifier
            && $expr->name->name === 'safe'
            && $expr->args === []
            && $this->isRequestReceiver($expr->var, $scope, $scopes);
    }

    /**
     * Whether a variable is a parameter of the enclosing function typed as a class whose name
     * ends in Request and that is, or provably extends, Illuminate's Request or FormRequest.
     */
    private function isRequestTypedParameter(Node\Expr\Variable $variable, int $scope, FunctionScopeIndex $scopes): bool
    {
        $function = $scopes->functionOf($scope);

        if ($function === null) {
            return false;
        }

        foreach ($function->getParams() as $param) {
            if (! $param->var instanceof Node\Expr\Variable || $param->var->name !== $variable->name) {
                continue;
            }

            $type = $param->type instanceof Node\NullableType ? $param->type->type : $param->type;

            if (! $type instanceof Node\Name || ! str_ends_with($type->getLast(), 'Request')) {
                return false;
            }

            $fqn = $scopes->resolvedClassName($type);

            return $fqn !== null && $this->parser instanceof AstParser && $this->isRequestClass($this->parser, $fqn, 0);
        }

        return false;
    }

    private function isRequestClass(AstParser $parser, string $fqn, int $depth): bool
    {
        $fqn = ltrim($fqn, '\\');
        $cacheKey = $this->getBasePath().'::'.strtolower($fqn);

        return $this->requestClassCache[$cacheKey] ??= $this->resolveRequestClass($parser, $fqn, $depth);
    }

    private function resolveRequestClass(AstParser $parser, string $fqn, int $depth): bool
    {
        if (in_array(strtolower($fqn), self::REQUEST_CLASSES, true)) {
            return true;
        }

        if ($depth >= 10) {
            return false;
        }

        $this->modelDetector ??= new EloquentModelDetector($parser);
        $declaration = $this->modelDetector->findProjectClass($fqn, $this->getBasePath());

        if ($declaration === null || $declaration[0]->extends === null) {
            return false;
        }

        $parent = $parser->resolveClassName($declaration[1], $declaration[0]->extends);

        return $parent !== null && $this->isRequestClass($parser, $parent, $depth + 1);
    }

    private function startsBefore(Node $first, Node $second): bool
    {
        $firstPos = $first->getStartFilePos();
        $secondPos = $second->getStartFilePos();

        if ($firstPos >= 0 && $secondPos >= 0) {
            return $firstPos < $secondPos;
        }

        return $first->getStartLine() < $second->getStartLine();
    }

    /**
     * @param  array<string>  $hasherVars
     */
    private function isHashedValue(Node $node, array $hasherVars = []): bool
    {
        if ($node instanceof Node\Expr\StaticCall
            && $node->class instanceof Node\Name
            && $node->class->toString() === 'Hash'
            && $node->name instanceof Node\Identifier
            && $node->name->name === 'make') {
            return true;
        }

        if ($node instanceof Node\Expr\FuncCall && $node->name instanceof Node\Name) {
            $name = $node->name->toString();
            if (in_array($name, ['bcrypt', 'password_hash'], true)) {
                return true;
            }
        }

        if ($node instanceof Node\Expr\MethodCall
            && $node->name instanceof Node\Identifier
            && $node->name->name === 'make'
            && $node->var instanceof Node\Expr\StaticCall
            && $node->var->class instanceof Node\Name
            && $node->var->class->toString() === 'Hash'
            && $node->var->name instanceof Node\Identifier
            && $node->var->name->name === 'driver') {
            return true;
        }

        // Pattern 4: $hasherVar->make(...) where $hasherVar was assigned from Hash::driver()
        if ($node instanceof Node\Expr\MethodCall
            && $node->name instanceof Node\Identifier
            && $node->name->name === 'make'
            && $node->var instanceof Node\Expr\Variable
            && is_string($node->var->name)
            && in_array($node->var->name, $hasherVars, true)) {
            return true;
        }

        // Pattern 5: FuncCall wrapping — e.g. trim(Hash::make($pw)), strtolower(trim(Hash::make($pw)))
        if ($node instanceof Node\Expr\FuncCall) {
            foreach ($node->args as $arg) {
                if ($arg instanceof Node\Arg && $this->isHashedValue($arg->value, $hasherVars)) {
                    return true;
                }
            }
        }

        // Pattern 6: Cast wrapping — e.g. (string) Hash::make($pw)
        if ($node instanceof Node\Expr\Cast) {
            return $this->isHashedValue($node->expr, $hasherVars);
        }

        // Pattern 7: Ternary — e.g. $condition ? Hash::make($pw) : ''
        if ($node instanceof Node\Expr\Ternary) {
            if ($node->if !== null && $this->isHashedValue($node->if, $hasherVars)) {
                return true;
            }

            return $this->isHashedValue($node->else, $hasherVars);
        }

        // Pattern 8: Null coalesce — e.g. Hash::make($pw) ?? $default
        if ($node instanceof Node\Expr\BinaryOp\Coalesce) {
            return $this->isHashedValue($node->left, $hasherVars) || $this->isHashedValue($node->right, $hasherVars);
        }

        return false;
    }

    /**
     * @param  array<Node\Expr\Assign>  $assignments
     * @return array<string>
     */
    private function findHasherVariables(array $assignments): array
    {
        $hasherVars = [];

        foreach ($assignments as $assign) {
            if (! $assign instanceof Node\Expr\Assign) {
                continue;
            }

            if (! $assign->var instanceof Node\Expr\Variable || ! is_string($assign->var->name)) {
                continue;
            }

            // $var = Hash::driver(...)
            if ($assign->expr instanceof Node\Expr\StaticCall
                && $assign->expr->class instanceof Node\Name
                && $assign->expr->class->toString() === 'Hash'
                && $assign->expr->name instanceof Node\Identifier
                && $assign->expr->name->name === 'driver') {
                $hasherVars[] = $assign->var->name;
            }
        }

        return $hasherVars;
    }

    /**
     * Find variables assigned arrays containing a plaintext 'password' key.
     *
     * @param  array<Node\Expr\Assign>  $assignments
     * @param  array<string>  $hasherVars
     * @param  array<Node>  $ast
     * @param  array<string>  $taintedVars
     * @return array<string>
     */
    private function findPlaintextPasswordArrayVariables(array $assignments, array $hasherVars, array $ast, array $taintedVars = []): array
    {
        $plaintextVars = [];

        foreach ($assignments as $assign) {
            if (! $assign instanceof Node\Expr\Assign) {
                continue;
            }

            // Path A: $data = ['password' => $request->password]
            if ($assign->var instanceof Node\Expr\Variable
                && is_string($assign->var->name)
                && $assign->expr instanceof Node\Expr\Array_) {
                foreach ($assign->expr->items as $item) {
                    if (! $item instanceof Node\Expr\ArrayItem) {
                        continue;
                    }

                    if (! $item->key instanceof Node\Scalar\String_ || $item->key->value !== 'password') {
                        continue;
                    }

                    if ($this->isHashedValue($item->value, $hasherVars)) {
                        continue;
                    }

                    if (! $this->holdsPlaintext($item->value, $taintedVars, $ast)) {
                        continue;
                    }

                    $plaintextVars[] = $assign->var->name;
                }
            }

            // Path B: $data['password'] = $request->password
            if ($assign->var instanceof Node\Expr\ArrayDimFetch
                && $assign->var->dim instanceof Node\Scalar\String_
                && $assign->var->dim->value === 'password'
                && $assign->var->var instanceof Node\Expr\Variable
                && is_string($assign->var->var->name)) {
                if (! $this->isHashedValue($assign->expr, $hasherVars)
                    && $this->holdsPlaintext($assign->expr, $taintedVars, $ast)) {
                    $plaintextVars[] = $assign->var->var->name;
                }
            }
        }

        return $plaintextVars;
    }

    /**
     * Find variables assigned directly from password-related expressions without hashing.
     *
     * Tracks taint through scalar assignments like: $pw = $request->password. With $legacy,
     * only the inputs isRawPasswordInput() reads in that mode count.
     *
     * @param  array<Node\Expr\Assign>  $assignments
     * @param  array<string>  $hasherVars
     * @param  array<Node>  $ast
     * @return array<string>
     */
    private function findTaintedPasswordVariables(array $assignments, array $hasherVars, array $ast, bool $legacy = false): array
    {
        $tainted = [];

        foreach ($assignments as $assign) {
            if (! $assign instanceof Node\Expr\Assign) {
                continue;
            }

            if (! $assign->var instanceof Node\Expr\Variable || ! is_string($assign->var->name)) {
                continue;
            }

            if ($this->isHashedValue($assign->expr, $hasherVars)) {
                continue;
            }

            if ($legacy ? $this->isRawPasswordInput($assign->expr, $ast, true) : $this->isRawPasswordValue($assign->expr, $ast)) {
                $tainted[] = $assign->var->name;
            }
        }

        return $tainted;
    }

    /**
     * Check if a node is a variable in the tainted set.
     *
     * @param  array<string>  $taintedVars
     */
    private function isTaintedVariable(Node $node, array $taintedVars): bool
    {
        return $node instanceof Node\Expr\Variable
            && is_string($node->name)
            && in_array($node->name, $taintedVars, true);
    }

    /**
     * @param  array<Node>  $ast
     * @param  bool  $legacy  Read only the inputs read before the request() helper, the Request
     *                        facade and the string(), str() and validated() accessors were
     *                        added, for a value assigned to a local rather than written
     */
    private function isRawPasswordInput(Node $node, array $ast, bool $legacy = false): bool
    {
        if ($this->isPasswordRelatedArgument($node, $ast, $legacy)) {
            return true;
        }

        // Check inside function call wrappers like trim($request->password)
        if ($node instanceof Node\Expr\FuncCall) {
            foreach ($node->args as $arg) {
                if ($arg instanceof Node\Arg && $this->isRawPasswordInput($arg->value, $ast, $legacy)) {
                    return true;
                }
            }
        }

        // Check inside cast wrappers like (string) $request->password
        if ($node instanceof Node\Expr\Cast) {
            return $this->isRawPasswordInput($node->expr, $ast, $legacy);
        }

        return false;
    }

    /**
     * @param  array<int, Issue>  $issues
     */
    private function checkPasswordPolicyDefaults(array &$issues): void
    {
        $serviceProviderPaths = $this->getPasswordPolicyPaths();
        $bootstrapApp = $this->buildPath('bootstrap', 'app.php');

        $anyProviderExists = false;
        $foundPasswordDefaults = false;

        /** @var array<int, array{uncompromised: bool, minLength: bool, mixedCase: bool}> $callResults */
        $callResults = [];

        foreach ($serviceProviderPaths as $providerPath) {
            if (! file_exists($providerPath)) {
                continue;
            }

            if ($providerPath !== $bootstrapApp) {
                $anyProviderExists = true;
            }

            $ast = $this->parser->parseFile($providerPath);
            if (empty($ast)) {
                continue;
            }

            /** @var array<Node\Expr\StaticCall> $defaultsCalls */
            $defaultsCalls = $this->parser->findStaticCalls($ast, 'Password', 'defaults');

            if (empty($defaultsCalls)) {
                continue;
            }

            $foundPasswordDefaults = true;
            $anyProviderExists = true;

            foreach ($defaultsCalls as $defaultsCall) {
                if (! $defaultsCall instanceof Node\Expr\StaticCall) {
                    continue;
                }

                if (empty($defaultsCall->args) || ! isset($defaultsCall->args[0]) || ! $defaultsCall->args[0] instanceof Node\Arg) {
                    continue;
                }

                $closureArg = $defaultsCall->args[0]->value;

                if (! $closureArg instanceof Node\Expr\Closure && ! $closureArg instanceof Node\Expr\ArrowFunction) {
                    continue;
                }

                $callUncompromised = false;
                $callMinLength = false;
                $callMixedCase = false;
                $this->analyzePasswordDefaultsBody($closureArg, $callUncompromised, $callMinLength, $callMixedCase);
                $callResults[] = ['uncompromised' => $callUncompromised, 'minLength' => $callMinLength, 'mixedCase' => $callMixedCase];
            }
        }

        if (! $anyProviderExists) {
            return;
        }

        if (! $foundPasswordDefaults) {
            if (! $this->projectUsesPasswords()) {
                return;
            }

            $issues[] = $this->createIssue(
                message: 'No Password::defaults() configured in service providers',
                location: new Location('app/Providers/AppServiceProvider.php'),
                severity: Severity::Medium,
                recommendation: "Define password validation defaults by calling Password::defaults() in a service provider's boot() method. Defaults should enforce a minimum length of at least 8 characters, mixed case, and rejection of known-breached passwords.",
                metadata: ['issue_type' => 'missing_password_defaults']
            );

            return;
        }

        // Laravel Password::defaults() calls overwrite previous ones.
        // Since static analysis cannot determine execution order,
        // ALL detected defaults() definitions must be secure.
        // If any are incomplete, the effective runtime configuration may be weak.
        $hasUncompromised = ! empty($callResults);
        $hasMinLength = ! empty($callResults);
        $hasMixedCase = ! empty($callResults);

        foreach ($callResults as $r) {
            if (! $r['uncompromised']) {
                $hasUncompromised = false;
            }
            if (! $r['minLength']) {
                $hasMinLength = false;
            }
            if (! $r['mixedCase']) {
                $hasMixedCase = false;
            }
        }

        if (! $hasMinLength) {
            $issues[] = $this->createIssue(
                message: 'Password::defaults() does not enforce minimum 8 character length',
                location: new Location('app/Providers/AppServiceProvider.php'),
                severity: Severity::Medium,
                recommendation: 'Set a minimum password length of at least 8 characters in your Password defaults configuration.',
                metadata: ['issue_type' => 'weak_password_min_length']
            );
        }

        if (! $hasMixedCase) {
            $issues[] = $this->createIssue(
                message: 'Password::defaults() does not require mixed case characters',
                location: new Location('app/Providers/AppServiceProvider.php'),
                severity: Severity::Low,
                recommendation: 'Add a mixed case requirement to your Password defaults to enforce both uppercase and lowercase characters.',
                metadata: ['issue_type' => 'no_mixed_case_requirement']
            );
        }

        if (! $hasUncompromised) {
            $issues[] = $this->createIssue(
                message: 'Password::defaults() does not check against breached password databases',
                location: new Location('app/Providers/AppServiceProvider.php'),
                severity: Severity::Low,
                recommendation: 'Add the uncompromised check to your Password defaults to reject passwords that have appeared in known data breaches.',
                metadata: ['issue_type' => 'no_breached_password_check']
            );
        }
    }

    private function analyzePasswordDefaultsBody(Node\Expr\Closure|Node\Expr\ArrowFunction $closureNode, bool &$hasUncompromised, bool &$hasMinLength, bool &$hasMixedCase): void
    {
        /** @var array<Node\Expr\MethodCall> $methodCalls */
        $methodCalls = $this->parser->findNodes([$closureNode], Node\Expr\MethodCall::class);

        foreach ($methodCalls as $methodCall) {
            if (! $methodCall instanceof Node\Expr\MethodCall || ! $methodCall->name instanceof Node\Identifier) {
                continue;
            }

            $methodName = $methodCall->name->name;

            if ($methodName === 'uncompromised') {
                $hasUncompromised = true;
            }

            if ($methodName === 'mixedCase') {
                $hasMixedCase = true;
            }
        }

        /** @var array<Node\Expr\StaticCall> $staticCalls */
        $staticCalls = $this->parser->findStaticCalls([$closureNode], 'Password', 'min');

        foreach ($staticCalls as $staticCall) {
            if (! $staticCall instanceof Node\Expr\StaticCall) {
                continue;
            }

            if (! empty($staticCall->args) && isset($staticCall->args[0]) && $staticCall->args[0] instanceof Node\Arg) {
                $argValue = $staticCall->args[0]->value;
                if ($argValue instanceof Node\Scalar\Int_ && $argValue->value >= 8) {
                    $hasMinLength = true;
                }
            }
        }
    }

    /**
     * @param  array<int, Issue>  $issues
     */
    private function checkPasswordValidationRules(array &$issues): void
    {
        foreach ($this->getPhpFiles() as $file) {
            if (! $this->isRequestOrControllerFile($file)) {
                continue;
            }

            if ($this->isVendorOrTestFile($file)) {
                continue;
            }

            $ast = $this->parser->parseFile($file);
            if (empty($ast)) {
                continue;
            }

            /** @var array<Node\Expr\ArrayItem> $arrayItems */
            $arrayItems = $this->parser->findNodes($ast, Node\Expr\ArrayItem::class);

            foreach ($arrayItems as $item) {
                if (! $item instanceof Node\Expr\ArrayItem) {
                    continue;
                }

                if (! $item->key instanceof Node\Scalar\String_ || $item->key->value !== 'password') {
                    continue;
                }

                $minLength = $this->extractPasswordMinLength($item->value);

                if ($minLength !== null && $minLength < 8) {
                    $issues[] = $this->createIssueWithSnippet(
                        message: sprintf('Password validation requires only %d characters (minimum recommended: 8)', $minLength),
                        filePath: $file,
                        lineNumber: $item->getStartLine(),
                        severity: Severity::Medium,
                        recommendation: 'Set a minimum password length of at least 8 characters in your validation rules using the Password rule object.',
                        metadata: ['min_length' => $minLength, 'issue_type' => 'weak_validation_min_length']
                    );
                }
            }
        }
    }

    private function extractPasswordMinLength(Node $value): ?int
    {
        if ($value instanceof Node\Scalar\String_) {
            if (preg_match('/\bmin:(\d+)/', $value->value, $matches)) {
                return (int) $matches[1];
            }

            return null;
        }

        if ($value instanceof Node\Expr\Array_) {
            foreach ($value->items as $arrayItem) {
                if ($arrayItem === null) {
                    continue;
                }

                if ($arrayItem->value instanceof Node\Scalar\String_) {
                    if (preg_match('/\bmin:(\d+)/', $arrayItem->value->value, $matches)) {
                        return (int) $matches[1];
                    }
                }

                $minFromCall = $this->extractMinFromNode($arrayItem->value);
                if ($minFromCall !== null) {
                    return $minFromCall;
                }
            }

            return null;
        }

        return $this->extractMinFromNode($value);
    }

    private function extractMinFromNode(Node $node): ?int
    {
        if ($node instanceof Node\Expr\StaticCall) {
            return $this->extractMinFromPasswordCall($node);
        }

        if ($node instanceof Node\Expr\MethodCall) {
            return $this->extractMinFromMethodChain($node);
        }

        return null;
    }

    private function extractMinFromPasswordCall(Node\Expr\StaticCall $call): ?int
    {
        if (! $call->class instanceof Node\Name || $call->class->toString() !== 'Password') {
            return null;
        }

        if (! $call->name instanceof Node\Identifier || $call->name->name !== 'min') {
            return null;
        }

        if (! empty($call->args) && isset($call->args[0]) && $call->args[0] instanceof Node\Arg) {
            $argValue = $call->args[0]->value;
            if ($argValue instanceof Node\Scalar\Int_) {
                return $argValue->value;
            }
        }

        return null;
    }

    private function extractMinFromMethodChain(Node\Expr\MethodCall $call): ?int
    {
        $current = $call;
        /** @var array<Node\Expr\MethodCall> $methodCalls */
        $methodCalls = [];

        while ($current instanceof Node\Expr\MethodCall) {
            $methodCalls[] = $current;

            if ($current->var instanceof Node\Expr\StaticCall) {
                // Password::min(N)->letters()...
                $min = $this->extractMinFromPasswordCall($current->var);
                if ($min !== null) {
                    return $min;
                }

                // Rule::password()->min(N)->letters()...
                if ($this->isRulePasswordCall($current->var)) {
                    return $this->extractMinFromChainMethods($methodCalls);
                }

                break;
            }
            $current = $current->var;
        }

        return null;
    }

    private function isRulePasswordCall(Node\Expr\StaticCall $call): bool
    {
        return $call->class instanceof Node\Name
            && $call->class->toString() === 'Rule'
            && $call->name instanceof Node\Identifier
            && $call->name->name === 'password';
    }

    /**
     * @param  array<Node\Expr\MethodCall>  $methodCalls
     */
    private function extractMinFromChainMethods(array $methodCalls): ?int
    {
        foreach ($methodCalls as $call) {
            if ($call->name instanceof Node\Identifier
                && $call->name->name === 'min'
                && ! empty($call->args)
                && isset($call->args[0])
                && $call->args[0] instanceof Node\Arg
                && $call->args[0]->value instanceof Node\Scalar\Int_) {
                return $call->args[0]->value->value;
            }
        }

        return null;
    }

    /**
     * @param  array<int, Issue>  $issues
     */
    private function checkPasswordConfirmationTimeout(array &$issues): void
    {
        $authConfig = ConfigFileHelper::getConfigPath(
            $this->getBasePath(),
            'auth.php',
            fn ($file) => function_exists('config_path') ? config_path($file) : null
        );

        if (! file_exists($authConfig)) {
            return;
        }

        $content = FileParser::readFile($authConfig);
        if ($content === null) {
            return;
        }

        $config = $this->getConfiguration();
        $maxTimeout = $config['password_confirmation_max_timeout'];

        if (preg_match("/['\"]password_timeout['\"]\\s*=>\\s*(\\d+)/", $content, $matches)) {
            $timeout = (int) $matches[1];

            if ($timeout > $maxTimeout) {
                $lineMap = $this->mapConfigKeyLines($authConfig);

                $issues[] = $this->createIssueWithSnippet(
                    message: sprintf('Password confirmation timeout is %d seconds (%s) - consider reducing', $timeout, $this->formatDuration($timeout)),
                    filePath: $authConfig,
                    lineNumber: $lineMap['password_timeout'] ?? 1,
                    severity: Severity::Low,
                    recommendation: sprintf('Reduce password confirmation timeout to %d seconds (%s) or less for better security', $maxTimeout, $this->formatDuration($maxTimeout)),
                    metadata: [
                        'timeout_seconds' => $timeout,
                        'issue_type' => 'long_password_confirmation_timeout',
                    ]
                );
            }
        }
    }

    private function formatDuration(int $seconds): string
    {
        $hours = intdiv($seconds, 3600);
        $minutes = intdiv($seconds % 3600, 60);

        if ($hours > 0 && $minutes > 0) {
            return sprintf('%dh %dm', $hours, $minutes);
        }

        if ($hours > 0) {
            return sprintf('%dh', $hours);
        }

        return sprintf('%dm', $minutes);
    }

    /**
     * @param  array<int, string>  $allowedPatterns
     */
    private function isAllowedWeakHashPattern(string $line, array $allowedPatterns): bool
    {
        foreach ($allowedPatterns as $pattern) {
            if (is_string($pattern) && stripos($line, $pattern) !== false) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return array{
     *    bcrypt_min_rounds: int,
     *    argon2_min_memory: int,
     *    argon2_min_time: int,
     *    argon2_min_threads: int,
     *    ignored_paths: array<int, string>,
     *    allowed_weak_hash_patterns: array<int, string>,
     *    password_confirmation_max_timeout: int
     * }
     * */
    private function getConfiguration(): array
    {
        /** @var array{
         *    bcrypt_min_rounds?: int,
         *    argon2_min_memory?: int,
         *    argon2_min_time?: int,
         *    argon2_min_threads?: int,
         *    ignored_paths?: array<int, string>,
         *    allowed_weak_hash_patterns?: array<int, string>,
         *    password_confirmation_max_timeout?: int
         * } $config
         */
        $config = config('shieldci.analyzers.security.password-security', []);

        return [
            'bcrypt_min_rounds' => ($config['bcrypt_min_rounds'] ?? 12),
            'argon2_min_memory' => ($config['argon2_min_memory'] ?? 65536),
            'argon2_min_time' => ($config['argon2_min_time'] ?? 2),
            'argon2_min_threads' => ($config['argon2_min_threads'] ?? 2),
            'ignored_paths' => is_array($config['ignored_paths'] ?? null)
                ? $config['ignored_paths']
                : [],
            'allowed_weak_hash_patterns' => is_array($config['allowed_weak_hash_patterns'] ?? null)
                ? $config['allowed_weak_hash_patterns']
                : [
                    'cache',
                    'fingerprint',
                    'checksum',
                    'etag',
                ],
            'password_confirmation_max_timeout' => ($config['password_confirmation_max_timeout'] ?? 10800),
        ];
    }

    /**
     * @return array<string, mixed>|null
     */
    private function loadHashingConfigArray(string $path): ?array
    {
        try {
            $config = require $path;

            if (! is_array($config)) {
                return null;
            }

            /** @var array<string, mixed> $config */
            return $config;
        } catch (\Throwable) {
            return null;
        }
    }

    /**
     * @return array<string, int>
     */
    private function mapConfigKeyLines(string $file): array
    {
        $lines = FileParser::getLines($file);
        $map = [];

        foreach ($lines as $lineNumber => $line) {
            if (! is_string($line)) {
                continue;
            }

            if (preg_match('/[\'"]([\w]+)[\'"]\s*=>/', $line, $matches)) {
                $key = $matches[1];
                $map[$key] ??= $lineNumber + 1;
            }
        }

        return $map;
    }

    /**
     * Detect whether this project genuinely uses password-based authentication.
     *
     * Scans for concrete password indicators to avoid false positives on projects
     * that use SSO, OAuth, or other passwordless authentication methods.
     */
    private function projectUsesPasswords(): bool
    {
        if ($this->projectUsesPasswordsCache !== null) {
            return $this->projectUsesPasswordsCache;
        }

        // Check service providers for Password::defaults() or Password::min()
        foreach ($this->getPasswordPolicyPaths() as $providerPath) {
            if (! file_exists($providerPath)) {
                continue;
            }

            $ast = $this->parser->parseFile($providerPath);
            if (empty($ast)) {
                continue;
            }

            if (! empty($this->parser->findStaticCalls($ast, 'Password', 'defaults'))
                || ! empty($this->parser->findStaticCalls($ast, 'Password', 'min'))) {
                return $this->projectUsesPasswordsCache = true;
            }
        }

        foreach ($this->getPhpFiles() as $file) {
            if ($this->isVendorOrTestFile($file)) {
                continue;
            }

            $ast = $this->parser->parseFile($file);
            if (empty($ast)) {
                continue;
            }

            // Auth::attempt() is the only Auth method that implies password comparison
            if (! empty($this->parser->findStaticCalls($ast, 'Auth', 'attempt'))) {
                return $this->projectUsesPasswordsCache = true;
            }

            if ($this->hasAuthHelperAttempt($ast)) {
                return $this->projectUsesPasswordsCache = true;
            }

            // Check for password in validation rules (in Requests/ or Controllers/)
            if ($this->isRequestOrControllerFile($file)) {
                /** @var array<Node\Expr\ArrayItem> $arrayItems */
                $arrayItems = $this->parser->findNodes($ast, Node\Expr\ArrayItem::class);

                foreach ($arrayItems as $item) {
                    if ($item instanceof Node\Expr\ArrayItem
                        && $item->key instanceof Node\Scalar\String_
                        && $item->key->value === 'password') {
                        return $this->projectUsesPasswordsCache = true;
                    }
                }
            }

            // Check for Hash::make()/bcrypt()/password_hash() with password-related args
            if ($this->hasPasswordHashingCall($ast)) {
                return $this->projectUsesPasswordsCache = true;
            }
        }

        return $this->projectUsesPasswordsCache = false;
    }

    /**
     * Check if AST contains Hash::make()/bcrypt()/password_hash() with password-related arguments.
     *
     * @param  array<Node>  $ast
     */
    private function hasPasswordHashingCall(array $ast): bool
    {
        /** @var array<Node\Expr\StaticCall> $hashMakeCalls */
        $hashMakeCalls = $this->parser->findStaticCalls($ast, 'Hash', 'make');

        foreach ($hashMakeCalls as $call) {
            if ($call instanceof Node\Expr\StaticCall
                && ! empty($call->args)
                && isset($call->args[0])
                && $call->args[0] instanceof Node\Arg
                && $this->isPasswordRelatedArgument($call->args[0]->value, $ast)) {
                return true;
            }
        }

        /** @var array<Node\Expr\FuncCall> $funcCalls */
        $funcCalls = $this->parser->findNodes($ast, Node\Expr\FuncCall::class);

        foreach ($funcCalls as $call) {
            if (! $call instanceof Node\Expr\FuncCall || ! $call->name instanceof Node\Name) {
                continue;
            }

            $func = $call->name->toString();
            if (! in_array($func, ['bcrypt', 'password_hash'], true)) {
                continue;
            }

            if (! empty($call->args)
                && isset($call->args[0])
                && $call->args[0] instanceof Node\Arg
                && $this->isPasswordRelatedArgument($call->args[0]->value, $ast)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return array<int, string>
     */
    private function getPasswordPolicyPaths(): array
    {
        $paths = [
            $this->buildPath('app', 'Providers', 'AppServiceProvider.php'),
            $this->buildPath('app', 'Providers', 'AuthServiceProvider.php'),
            $this->buildPath('bootstrap', 'app.php'),
        ];

        foreach ($this->phpFilesIn($this->buildPath('app', 'Providers')) as $file) {
            if (! in_array($file, $paths, true)) {
                $paths[] = $file;
            }
        }

        return $paths;
    }

    /**
     * The .php files directly inside a directory, sorted as glob() sorts them.
     *
     * Listed rather than globbed: the directory sits under the base path, and a base path
     * holding glob metacharacters such as brackets would make a pattern match nothing.
     *
     * @return array<int, string>
     */
    private function phpFilesIn(string $directory): array
    {
        $names = is_dir($directory) ? @scandir($directory) : false;

        if ($names === false) {
            return [];
        }

        $files = [];
        foreach ($names as $name) {
            $path = $directory.'/'.$name;

            // glob('*.php') skips dot files, so this does too.
            if (! str_starts_with($name, '.') && str_ends_with($name, '.php') && is_file($path)) {
                $files[] = $path;
            }
        }

        return $files;
    }

    /**
     * Returns true if the AST contains a class that extends a Filament resource-page base.
     *
     * @param  array<Node>  $ast
     */
    private function isFilamentResourcePage(array $ast): bool
    {
        $filamentPageBases = ['CreateRecord', 'EditRecord', 'UpdateRecord', 'ViewRecord', 'ListRecords'];

        /** @var array<Node\Stmt\Class_> $classes */
        $classes = $this->parser->findNodes($ast, Node\Stmt\Class_::class);

        foreach ($classes as $class) {
            if (! $class instanceof Node\Stmt\Class_ || $class->extends === null) {
                continue;
            }

            $parts = explode('\\', $class->extends->toString());
            $shortName = (string) end($parts);

            if (in_array($shortName, $filamentPageBases, true)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Returns true if any sibling file in the same directory contains a
     * dehydrateStateUsing() call whose closure hashes the password argument.
     *
     * Used for Filament resource pages where CreateX.php has no form() definition
     * but the co-located EditX.php defines the dehydrateStateUsing hashing.
     */
    private function hasSiblingWithPasswordDehydration(string $file): bool
    {
        foreach ($this->phpFilesIn(dirname($file)) as $sibling) {
            if ($sibling === $file) {
                continue;
            }

            $siblingAst = $this->parser->parseFile($sibling);
            if (empty($siblingAst)) {
                continue;
            }

            if ($this->astHasPasswordDehydration($siblingAst)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Returns true if the AST contains a dehydrateStateUsing() call whose closure
     * body applies Hash::make(), bcrypt(), or password_hash() to its argument.
     *
     * @param  array<Node>  $ast
     */
    private function astHasPasswordDehydration(array $ast): bool
    {
        /** @var array<Node\Expr\MethodCall> $methodCalls */
        $methodCalls = $this->parser->findNodes($ast, Node\Expr\MethodCall::class);

        foreach ($methodCalls as $call) {
            if (! $call instanceof Node\Expr\MethodCall) {
                continue;
            }

            if (! $call->name instanceof Node\Identifier || $call->name->name !== 'dehydrateStateUsing') {
                continue;
            }

            if (empty($call->args) || ! isset($call->args[0]) || ! $call->args[0] instanceof Node\Arg) {
                continue;
            }

            $closure = $call->args[0]->value;

            if (! $closure instanceof Node\Expr\Closure && ! $closure instanceof Node\Expr\ArrowFunction) {
                continue;
            }

            /** @var array<Node\Expr\StaticCall> $staticCalls */
            $staticCalls = $this->parser->findNodes([$closure], Node\Expr\StaticCall::class);

            foreach ($staticCalls as $inner) {
                if ($inner instanceof Node\Expr\StaticCall
                    && $inner->class instanceof Node\Name
                    && $inner->class->toString() === 'Hash'
                    && $inner->name instanceof Node\Identifier
                    && $inner->name->name === 'make') {
                    return true;
                }
            }

            /** @var array<Node\Expr\FuncCall> $funcCalls */
            $funcCalls = $this->parser->findNodes([$closure], Node\Expr\FuncCall::class);

            foreach ($funcCalls as $func) {
                if ($func instanceof Node\Expr\FuncCall
                    && $func->name instanceof Node\Name
                    && in_array($func->name->toString(), ['bcrypt', 'password_hash'], true)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * @param  array{bcrypt_min_rounds: int, argon2_min_memory: int, argon2_min_time: int, argon2_min_threads: int, ignored_paths: array<int, string>, allowed_weak_hash_patterns: array<int, string>, password_confirmation_max_timeout: int}  $config
     */
    private function shouldSkipFileForCodeScan(string $file, array $config): bool
    {
        $projectPath = $this->projectPath($file);

        if ($this->isVendorOrTestFile($file) ||
            str_contains($projectPath, '/database/seeders/') ||
            str_contains($projectPath, '/database/factories/')) {
            return true;
        }

        $relativePath = $this->getRelativePath($file);
        foreach ($config['ignored_paths'] as $ignoredPath) {
            if (is_string($ignoredPath) && str_contains($relativePath, $ignoredPath)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Does the file sit in the project's vendor or tests directory? Matched against the
     * path inside the project, so a checkout below such a directory is still scanned.
     */
    private function isVendorOrTestFile(string $file): bool
    {
        $projectPath = $this->projectPath($file);

        return str_contains($projectPath, '/vendor/')
            || str_contains($projectPath, '/tests/')
            || str_contains($projectPath, '/Tests/');
    }

    /**
     * Does the file sit in one of the project's Requests or Controllers directories?
     */
    private function isRequestOrControllerFile(string $file): bool
    {
        $projectPath = $this->projectPath($file);

        return str_contains($projectPath, '/Requests/') || str_contains($projectPath, '/Controllers/');
    }

    private function getLineContent(string $file, int $lineNumber): ?string
    {
        $lines = FileParser::getLines($file);
        $index = $lineNumber - 1;

        if (! isset($lines[$index]) || ! is_string($lines[$index])) {
            return null;
        }

        return $lines[$index];
    }

    /**
     * @param  array<int, Issue>  $issues
     */
    private function checkPasswordRehashUsage(array &$issues): void
    {
        $hashingConfigPath = ConfigFileHelper::getConfigPath(
            $this->getBasePath(),
            'hashing.php',
            fn ($file) => function_exists('config_path') ? config_path($file) : null
        );

        $rehashOnLogin = null;
        if (file_exists($hashingConfigPath)) {
            $configArray = $this->loadHashingConfigArray($hashingConfigPath);
            if (is_array($configArray) && array_key_exists('rehash_on_login', $configArray)) {
                $rehashOnLogin = (bool) $configArray['rehash_on_login'];
            }
        }

        // On Laravel 11+, rehash_on_login defaults to true and Auth::attempt() rehashes the
        // stored password automatically via EloquentUserProvider::rehashPasswordIfRequired().
        // So an unset/unpublished config (null) means rehashing is already active there.
        $rehashEffectivelyEnabled = $rehashOnLogin === true
            || ($rehashOnLogin === null && $this->isLaravel11OrNewer());

        if ($rehashEffectivelyEnabled) {
            return;
        }

        $hasLoginFlow = false;
        $loginFlowFile = '';
        $hasRehash = false;

        foreach ($this->getPhpFiles() as $file) {
            if ($this->isVendorOrTestFile($file)) {
                continue;
            }

            $ast = $this->parser->parseFile($file);
            if (empty($ast)) {
                continue;
            }

            if (! $hasLoginFlow) {
                if (! empty($this->parser->findStaticCalls($ast, 'Auth', 'attempt'))) {
                    $hasLoginFlow = true;
                    $loginFlowFile = $file;
                }
                if (! $hasLoginFlow && ! empty($this->parser->findStaticCalls($ast, 'Fortify', 'authenticateUsing'))) {
                    $hasLoginFlow = true;
                    $loginFlowFile = $file;
                }
                if (! $hasLoginFlow && $this->hasAuthHelperAttempt($ast)) {
                    $hasLoginFlow = true;
                    $loginFlowFile = $file;
                }
            }

            if (! $hasRehash) {
                if (! empty($this->parser->findStaticCalls($ast, 'Hash', 'needsRehash'))) {
                    $hasRehash = true;
                }
                if (! $hasRehash && $this->hasRehashCall($ast)) {
                    $hasRehash = true;
                }
            }

            if ($hasLoginFlow && $hasRehash) {
                return;
            }
        }

        if (! $hasLoginFlow) {
            return;
        }

        if ($rehashOnLogin === false) {
            $lineNumber = 1;
            if (file_exists($hashingConfigPath)) {
                $lineMap = $this->mapConfigKeyLines($hashingConfigPath);
                $lineNumber = $lineMap['rehash_on_login'] ?? 1;
            }
            $issues[] = $this->createIssueWithSnippet(
                message: 'Password rehashing on login is disabled (rehash_on_login is false)',
                filePath: $hashingConfigPath,
                lineNumber: $lineNumber,
                severity: Severity::Medium,
                recommendation: 'Enable the rehash_on_login option in config/hashing.php so passwords are automatically rehashed when algorithm parameters change.',
                metadata: ['issue_type' => 'rehash_on_login_disabled']
            );

            return;
        }

        if (! $hasRehash) {
            $issues[] = $this->createIssue(
                message: 'Login flow detected but never rehashes passwords when hash parameters change',
                location: new Location(
                    $this->getRelativePath($loginFlowFile)
                ),
                severity: Severity::Medium,
                recommendation: 'Check whether the stored password hash needs rehashing after a successful authentication and update it if so.',
                metadata: ['issue_type' => 'missing_password_rehash']
            );
        }
    }

    /**
     * @param  array<Node>  $ast
     */
    private function hasAuthHelperAttempt(array $ast): bool
    {
        /** @var array<Node\Expr\MethodCall> $methodCalls */
        $methodCalls = $this->parser->findNodes($ast, Node\Expr\MethodCall::class);

        foreach ($methodCalls as $call) {
            if (! $call instanceof Node\Expr\MethodCall) {
                continue;
            }
            if (! $call->name instanceof Node\Identifier || $call->name->name !== 'attempt') {
                continue;
            }
            if ($call->var instanceof Node\Expr\FuncCall
                && $call->var->name instanceof Node\Name
                && $call->var->name->toString() === 'auth') {
                return true;
            }
        }

        return false;
    }

    /**
     * @param  array<Node>  $ast
     */
    private function hasRehashCall(array $ast): bool
    {
        /** @var array<Node\Expr\FuncCall> $funcCalls */
        $funcCalls = $this->parser->findNodes($ast, Node\Expr\FuncCall::class);

        foreach ($funcCalls as $call) {
            if ($call instanceof Node\Expr\FuncCall
                && $call->name instanceof Node\Name
                && $call->name->toString() === 'password_needs_rehash') {
                return true;
            }
        }

        /** @var array<Node\Expr\MethodCall> $methodCalls */
        $methodCalls = $this->parser->findNodes($ast, Node\Expr\MethodCall::class);

        foreach ($methodCalls as $call) {
            if ($call instanceof Node\Expr\MethodCall
                && $call->name instanceof Node\Identifier
                && $call->name->name === 'needsRehash'
                && $call->var instanceof Node\Expr\Variable
                && is_string($call->var->name)
                && preg_match('/^(hash|hasher|hashManager|hashing)$/i', $call->var->name) === 1) {
                return true;
            }
        }

        return false;
    }
}
