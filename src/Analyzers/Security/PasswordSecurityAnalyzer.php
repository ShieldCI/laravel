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
use ShieldCI\Concerns\TracksImportedNames;
use ShieldCI\Support\ClassHierarchyIndex;
use ShieldCI\Support\EloquentModelDetector;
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
    use DetectsLaravelVersion, TracksImportedNames;

    /**
     * Hashing configuration is environment-specific, not applicable in CI.
     */
    public static bool $runInCI = false;

    /** @var array<int, string> */
    private const PASSWORD_PERSISTENCE_METHODS = [
        'insert', 'create', 'update', 'fill', 'forceCreate',
        'updateOrCreate', 'upsert', 'firstOrCreate', 'firstOrNew',
    ];

    /**
     * Persistence methods that build a model instance, so the model's casts apply, whether
     * they are called on the model class, a query builder for it or a model instance.
     *
     * @var array<int, string>
     */
    private const MODEL_BUILDING_METHODS = [
        'create', 'forceCreate', 'updateOrCreate', 'firstOrCreate', 'firstOrNew',
    ];

    /**
     * Persistence methods that apply the model's casts only on a model instance. On a query
     * builder, update() writes the values to the table as given.
     *
     * @var array<int, string>
     */
    private const MODEL_INSTANCE_METHODS = ['update', 'fill'];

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

    /** @var array<string, bool> "spl_object_id(function):name" => whether the function rebinds the variable */
    private array $rebindings = [];

    /** @var array<int, Node\FunctionLike> spl_object_id(node) => innermost enclosing function */
    private array $enclosingFunctions = [];

    private ?Node $enclosingFunctionsRoot = null;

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
        $this->searchedNames = [];
        $this->discoveryIncomplete = false;
        $this->usesSanctum = null;
        $this->hashedPasswordModels = [];
        $this->authModels = [];
        $this->authConfig = null;
        $this->importScopes = null;
        $this->rebindings = [];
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

            $this->detectPlainTextPasswordStorage($file, $ast, $issues);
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

                if (! $this->isPasswordRelatedArgument($call->args[0]->value)) {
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

                if (! $this->isPasswordRelatedArgument($call->args[1]->value)) {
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

            if ($passwordArg === null || ! $this->isPasswordRelatedArgument($passwordArg)) {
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
     * @param  array<int, Issue>  $issues
     */
    private function detectPlainTextPasswordStorage(string $file, array $ast, array &$issues): void
    {
        /** @var array<Node\Expr\Assign> $assignments */
        $assignments = $this->parser->findNodes($ast, Node\Expr\Assign::class);

        $hasherVars = $this->findHasherVariables($assignments);
        $taintedVars = $this->findTaintedPasswordVariables($assignments, $hasherVars);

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

            if (! $this->isRawPasswordInput($assign->expr) && ! $this->isTaintedVariable($assign->expr, $taintedVars)) {
                continue;
            }

            if ($assign->var instanceof Node\Expr\PropertyFetch
                && $this->modelsHashPassword($this->instanceModels($assign->var->var, $ast))) {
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
        $taintedVars = $this->findTaintedPasswordVariables($assignments, $hasherVars);
        $plaintextVars = $this->findPlaintextPasswordArrayVariables($assignments, $hasherVars, $taintedVars);

        /** @var array<Node\Expr\MethodCall> $methodCalls */
        $methodCalls = $this->parser->findNodes($ast, Node\Expr\MethodCall::class);

        foreach ($methodCalls as $call) {
            if (! $call instanceof Node\Expr\MethodCall) {
                continue;
            }

            if (! $call->name instanceof Node\Identifier
                || ! in_array($call->name->name, self::PASSWORD_PERSISTENCE_METHODS, true)) {
                continue;
            }

            $before = count($issues);
            $this->checkArgsForPlaintextPassword($file, $call->args, $call->getStartLine(), $hasherVars, $plaintextVars, $taintedVars, $issues);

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
            $this->checkArgsForPlaintextPassword($file, $call->args, $call->getStartLine(), $hasherVars, $plaintextVars, $taintedVars, $issues);

            if (count($issues) > $before
                && in_array($call->name->name, self::MODEL_BUILDING_METHODS, true)
                && $call->class instanceof Node\Name
                && $this->modelsHashPassword($this->listOf($this->classModel($call->class, $ast)))) {
                array_splice($issues, $before);
            }
        }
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
     * Whether a password written to $modelFqn is hashed by the model itself: the class is a
     * project model whose casts provably map `password` to `hashed`, so Eloquent hashes the
     * value in setAttribute() before it is stored, and neither it nor a project parent declares
     * a set mutator for `password`, which setAttribute() runs instead of the cast.
     *
     * Laravel added the hashed cast in 10.10.0. Before it, `hashed` is an unknown cast type and
     * the value is stored as given.
     */
    private function modelHashesPassword(string $modelFqn): bool
    {
        if (version_compare(app()->version(), '10.10.0', '<')) {
            return false;
        }

        $key = strtolower($modelFqn);

        if (! array_key_exists($key, $this->hashedPasswordModels)) {
            $resolver = $this->castResolver();
            $cast = $resolver?->castFor($modelFqn, 'password', $this->getBasePath(), $this->isLaravel11OrNewer());
            $this->hashedPasswordModels[$key] = $cast !== null && strtolower(trim($cast)) === 'hashed'
                && $resolver?->declaresSetMutator($modelFqn, 'password', $this->getBasePath()) === false;
        }

        return $this->hashedPasswordModels[$key];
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

        while ($pending !== []) {
            $names = [];
            foreach ($pending as $name) {
                $folded = strtolower($name);
                if ($name !== '' && ! isset($this->searchedNames[$folded])) {
                    $this->searchedNames[$folded] = true;
                    $names[] = preg_quote($name, '/');
                }
            }

            if ($names === []) {
                break;
            }

            $mentions = '/\b(?:'.implode('|', $names).')\b/i';
            $pending = [];

            foreach ($files as $file) {
                if (isset($this->indexedFiles[$file])) {
                    continue;
                }

                $content = FileParser::readFile($file);
                if ($content === null) {
                    $this->discoveryIncomplete = true;

                    return null;
                }

                if (preg_match($mentions, $content) !== 1) {
                    continue;
                }

                $this->indexedFiles[$file] = true;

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
    private function methodCallModels(Node\Expr\MethodCall $call, string $method, array $ast): ?array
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

        $imports = $this->importsAt($name, $ast);

        if ($imports === null) {
            $this->startTrackingImports();
            $this->trackImportsUntil($ast, $name);
            $imports = $this->importedNames;
        }

        return ltrim($imports->getResolvedClassName($name)->toString(), '\\');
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
        if ($expr instanceof Node\Expr\Variable) {
            $type = $this->parameterTypeFqn($expr, $ast);

            return $type === null ? null : $this->typedModels($type);
        }

        return $this->authenticatedUserModels($expr, $ast);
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
        $name = $variable->name;
        if (! is_string($name)) {
            return null;
        }

        $scope = $this->enclosingFunction($variable, $ast);

        while ($scope !== null) {
            foreach ($scope->getParams() as $param) {
                if (! $param->var instanceof Node\Expr\Variable || $param->var->name !== $name) {
                    continue;
                }

                $type = $param->type instanceof Node\NullableType ? $param->type->type : $param->type;

                if ($param->variadic || $param->byRef || ! $type instanceof Node\Name || $this->assignsVariable($scope, $name)) {
                    return null;
                }

                return $this->classModel($type, $ast);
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
        $key = spl_object_id($scope).':'.$name;

        return $this->rebindings[$key] ??= $this->findsRebinding($scope, $name);
    }

    private function findsRebinding(Node\FunctionLike $scope, string $name): bool
    {
        $writes = (new NodeFinder)->findFirst($scope->getStmts() ?? [], function (Node $node) use ($name): bool {
            if ($node instanceof Node\Expr\Assign || $node instanceof Node\Expr\AssignRef || $node instanceof Node\Expr\AssignOp) {
                return $this->bindsVariable($node->var, $name);
            }

            if ($node instanceof Node\Stmt\Foreach_) {
                return $this->bindsVariable($node->valueVar, $name)
                    || ($node->keyVar !== null && $this->bindsVariable($node->keyVar, $name));
            }

            if ($node instanceof Node\Stmt\Catch_) {
                return $node->var !== null && $node->var->name === $name;
            }

            if ($node instanceof Node\ClosureUse) {
                return $node->byRef && $node->var->name === $name;
            }

            if ($node instanceof Node\Stmt\Global_) {
                foreach ($node->vars as $var) {
                    if ($this->bindsVariable($var, $name)) {
                        return true;
                    }
                }
            }

            if ($node instanceof Node\StaticVar) {
                return $node->var->name === $name;
            }

            return false;
        });

        return $writes !== null;
    }

    /**
     * Whether an assignment target binds the variable itself, directly or as an element of a
     * destructuring list. Writing to its property or offset leaves the variable bound to the
     * same value.
     */
    private function bindsVariable(Node $target, string $name): bool
    {
        if ($target instanceof Node\Expr\Variable) {
            return $target->name === $name;
        }

        if ($target instanceof Node\Expr\List_ || $target instanceof Node\Expr\Array_) {
            foreach ($target->items as $item) {
                if ($item instanceof Node\Expr\ArrayItem && $this->bindsVariable($item->value, $name)) {
                    return true;
                }
            }
        }

        return false;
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
            $this->rebindings = [];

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
     * @param  array<int, Issue>  $issues
     */
    private function checkArgsForPlaintextPassword(
        string $file,
        array $args,
        int $lineNumber,
        array $hasherVars,
        array $plaintextVars,
        array $taintedVars,
        array &$issues,
    ): void {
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

            foreach ($arg->value->items as $item) {
                if (! $item instanceof Node\Expr\ArrayItem) {
                    continue;
                }

                if (! $item->key instanceof Node\Scalar\String_ || $item->key->value !== 'password') {
                    continue;
                }

                if ($this->isHashedValue($item->value, $hasherVars)) {
                    continue;
                }

                if (! $this->isRawPasswordInput($item->value) && ! $this->isTaintedVariable($item->value, $taintedVars)) {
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
        }
    }

    private function isPasswordRelatedArgument(Node $node): bool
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
            && in_array($node->name->name, ['input', 'get', 'post', 'query', 'json'], true)
            && ! empty($node->args)
            && isset($node->args[0])
            && $node->args[0] instanceof Node\Arg
            && $node->args[0]->value instanceof Node\Scalar\String_
            && $node->args[0]->value->value === 'password') {
            return true;
        }

        if ($node instanceof Node\Expr\ArrayDimFetch
            && $node->dim instanceof Node\Scalar\String_
            && $node->dim->value === 'password') {
            return true;
        }

        if ($node instanceof Node\Expr\BinaryOp\Coalesce) {
            return $this->isPasswordRelatedArgument($node->left) || $this->isPasswordRelatedArgument($node->right);
        }

        return false;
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
     * @param  array<string>  $taintedVars
     * @return array<string>
     */
    private function findPlaintextPasswordArrayVariables(array $assignments, array $hasherVars, array $taintedVars = []): array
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

                    if (! $this->isRawPasswordInput($item->value) && ! $this->isTaintedVariable($item->value, $taintedVars)) {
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
                    && ($this->isRawPasswordInput($assign->expr) || $this->isTaintedVariable($assign->expr, $taintedVars))) {
                    $plaintextVars[] = $assign->var->var->name;
                }
            }
        }

        return $plaintextVars;
    }

    /**
     * Find variables assigned directly from password-related expressions without hashing.
     *
     * Tracks taint through scalar assignments like: $pw = $request->password
     *
     * @param  array<Node\Expr\Assign>  $assignments
     * @param  array<string>  $hasherVars
     * @return array<string>
     */
    private function findTaintedPasswordVariables(array $assignments, array $hasherVars): array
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

            if ($this->isRawPasswordInput($assign->expr)) {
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

    private function isRawPasswordInput(Node $node): bool
    {
        if ($this->isPasswordRelatedArgument($node)) {
            return true;
        }

        // Check inside function call wrappers like trim($request->password)
        if ($node instanceof Node\Expr\FuncCall) {
            foreach ($node->args as $arg) {
                if ($arg instanceof Node\Arg && $this->isRawPasswordInput($arg->value)) {
                    return true;
                }
            }
        }

        // Check inside cast wrappers like (string) $request->password
        if ($node instanceof Node\Expr\Cast) {
            return $this->isRawPasswordInput($node->expr);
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
            if (! str_contains($file, '/Requests/') && ! str_contains($file, '/Controllers/')) {
                continue;
            }

            if (str_contains($file, '/vendor/') || str_contains($file, '/tests/') || str_contains($file, '/Tests/')) {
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
            if (str_contains($file, '/vendor/') || str_contains($file, '/tests/') || str_contains($file, '/Tests/')) {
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
            if (str_contains($file, '/Requests/') || str_contains($file, '/Controllers/')) {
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
                && $this->isPasswordRelatedArgument($call->args[0]->value)) {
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
                && $this->isPasswordRelatedArgument($call->args[0]->value)) {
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

        $providersDir = $this->buildPath('app', 'Providers');
        if (is_dir($providersDir)) {
            $files = glob($providersDir.'/*.php');
            if (is_array($files)) {
                foreach ($files as $file) {
                    if (! in_array($file, $paths, true)) {
                        $paths[] = $file;
                    }
                }
            }
        }

        return $paths;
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
        $siblings = glob(dirname($file).'/*.php') ?: [];

        foreach ($siblings as $sibling) {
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
        if (str_contains($file, '/vendor/') ||
            str_contains($file, '/tests/') ||
            str_contains($file, '/Tests/') ||
            str_contains($file, '/database/seeders/') ||
            str_contains($file, '/database/factories/')) {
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
            if (str_contains($file, '/vendor/') || str_contains($file, '/tests/') || str_contains($file, '/Tests/')) {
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
