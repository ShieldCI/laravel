<?php

declare(strict_types=1);

namespace ShieldCI\Analyzers\BestPractices;

use Illuminate\Contracts\Config\Repository as Config;
use PhpParser\Error as PhpParserError;
use PhpParser\Node;
use PhpParser\NodeTraverser;
use PhpParser\NodeVisitor\ParentConnectingVisitor;
use PhpParser\NodeVisitorAbstract;
use ShieldCI\AnalyzersCore\Abstracts\AbstractFileAnalyzer;
use ShieldCI\AnalyzersCore\Contracts\ParserInterface;
use ShieldCI\AnalyzersCore\Contracts\ResultInterface;
use ShieldCI\AnalyzersCore\Enums\Category;
use ShieldCI\AnalyzersCore\Enums\Severity;
use ShieldCI\AnalyzersCore\ValueObjects\AnalyzerMetadata;

/**
 * Detects configuration values hardcoded in code.
 */
class ConfigOutsideConfigAnalyzer extends AbstractFileAnalyzer
{
    /** @var array<string> Paths to exclude from analysis */
    private const EXCLUDE_PATHS = [
        '/config/',
        '/tests/',
        '/database/seeders/',
        '/database/factories/',
        '/vendor/',
    ];

    /** @var array<string> User-configured excluded domains */
    private array $excludedDomains = [];

    /** @var bool Whether to use strict URL detection (flag all non-excluded URLs) */
    private bool $strictUrlDetection = false;

    public function __construct(
        private ParserInterface $parser,
        private Config $config
    ) {}

    protected function metadata(): AnalyzerMetadata
    {
        return new AnalyzerMetadata(
            id: 'config-outside-config',
            name: 'Hardcoded Configuration Analyzer',
            description: 'Detects configuration values hardcoded in code instead of config files',
            category: Category::BestPractices,
            severity: Severity::High,
            tags: ['laravel', 'configuration', 'maintainability', 'testability'],
            timeToFix: 10
        );
    }

    protected function runAnalysis(): ResultInterface
    {
        $this->loadConfiguration();

        $issues = [];
        $phpFiles = $this->getPhpFiles();

        foreach ($phpFiles as $file) {
            // Skip excluded directories (normalize path separators for cross-platform compatibility)
            if ($this->shouldSkipFile($file)) {
                continue;
            }

            try {
                $ast = $this->parser->parseFile($file);
                if (empty($ast)) {
                    continue;
                }

                $visitor = new ConfigHardcodeVisitor($this->excludedDomains, $this->strictUrlDetection);
                $traverser = new NodeTraverser;
                // ParentConnectingVisitor MUST be added first to enable parent node tracking
                $traverser->addVisitor(new ParentConnectingVisitor);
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
            } catch (PhpParserError $e) {
                continue;
            }
        }

        if (empty($issues)) {
            return $this->passed('Configuration is properly externalized');
        }

        return $this->resultBySeverity(
            sprintf('Found %d hardcoded configuration value(s)', count($issues)),
            $issues
        );
    }

    /**
     * Check if a file should be skipped based on its path.
     */
    private function shouldSkipFile(string $file): bool
    {
        // Match against the project-relative path, so directories above the base path
        // (a checkout under ~/tests/ or /srv/config/) do not exclude the whole project
        $normalizedPath = '/'.ltrim(strtolower(str_replace('\\', '/', $this->getRelativePath($file))), '/');

        foreach (self::EXCLUDE_PATHS as $excludePath) {
            if (str_contains($normalizedPath, $excludePath)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Normalize a domain entry to the bare lowercase host it names.
     */
    private function normalizeDomain(string $domain): string
    {
        $domain = strtolower(trim($domain));

        // An entry may be written as a URL (https://acme.io/v2) or scheme-relative (//acme.io);
        // keep only the part after the scheme
        if (preg_match('#^(?:[a-z][a-z0-9+.-]*:)?//#', $domain, $matches) === 1) {
            $domain = substr($domain, strlen($matches[0]));
        }

        // Drop any path, query or fragment, then any userinfo (deploy@acme.io)
        $domain = substr($domain, 0, strcspn($domain, '/?#'));
        $at = strrpos($domain, '@');
        if ($at !== false) {
            $domain = substr($domain, $at + 1);
        }

        // An entry names a host, so a port does not narrow it: acme.io:8443 also covers
        // https://acme.io/. A bracketed IPv6 address ([fd00::1] or [fd00::1]:8443) loses its
        // brackets and port; a bare IPv6 address is kept whole, as its colons are not a port
        if (preg_match('/^\[([^\]]*)\](?::\d*)?$/', $domain, $matches) === 1
            && filter_var($matches[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            $domain = ConfigHardcodeVisitor::canonicalIpv6($matches[1]);
        } elseif (filter_var($domain, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            $domain = ConfigHardcodeVisitor::canonicalIpv6($domain);
        } elseif (preg_match('/^([^:]*):\d*$/', $domain, $matches) === 1) {
            $domain = $matches[1];
        }

        // A wildcard or leading-dot entry (*.acme.io, .acme.io, *..acme.io) names the domain and
        // its subdomains, which is what a plain entry already covers
        while (str_starts_with($domain, '*.') || str_starts_with($domain, '.')) {
            $domain = substr($domain, str_starts_with($domain, '*.') ? 2 : 1);
        }

        // A fully qualified entry may end in one dot (github.com.); hosts are matched without it
        return str_ends_with($domain, '.') ? substr($domain, 0, -1) : $domain;
    }

    /**
     * Split one excluded_domains string into its entries. A line break always separates two
     * entries, and so does a comma or semicolon, except inside a URL's query or fragment
     * (https://acme.io/search?tags=php,io). There one separates entries only when the next entry
     * starts with a scheme or // (https://acme.io/?a=1,https://partner.io).
     *
     * @return array<int, string>
     */
    private function splitDomainEntry(string $domain): array
    {
        $entries = [];
        foreach (preg_split('/[\r\n]+/', $domain) ?: [] as $line) {
            $current = '';
            $inQueryOrFragment = false;
            $length = strlen($line);

            for ($i = 0; $i < $length; $i++) {
                $char = $line[$i];

                if (($char === ',' || $char === ';')
                    && (! $inQueryOrFragment || preg_match('#^\s*(?:[a-z][a-z0-9+.-]*://|//)#i', substr($line, $i + 1)) === 1)) {
                    $entries[] = $current;
                    $current = '';
                    $inQueryOrFragment = false;

                    continue;
                }

                if ($char === '?' || $char === '#') {
                    $inQueryOrFragment = true;
                }

                $current .= $char;
            }

            $entries[] = $current;
        }

        return $entries;
    }

    /**
     * Normalize a domain entry the way it was read before entries were reduced to their host.
     */
    private function legacyNormalizeDomain(string $domain): string
    {
        $domain = trim($domain);

        // Extract host if user provided a full URL
        if (preg_match('/^https?:\/\//', $domain)) {
            $host = parse_url($domain, PHP_URL_HOST);
            $domain = $host !== null && $host !== false ? $host : $domain;
        }

        $domain = strtolower($domain);

        // A wildcard or leading-dot entry (*.acme.io, .acme.io) names the domain and its
        // subdomains, which is what a plain entry already covers
        if (str_starts_with($domain, '*.')) {
            $domain = substr($domain, 2);
        } elseif (str_starts_with($domain, '.')) {
            $domain = substr($domain, 1);
        }

        // A fully qualified entry may end in one dot (github.com.); hosts are matched without it
        return str_ends_with($domain, '.') ? substr($domain, 0, -1) : $domain;
    }

    /**
     * Load user-configured excluded domains and strict mode setting.
     */
    private function loadConfiguration(): void
    {
        $analyzerConfig = $this->config->get('shieldci.analyzers.best-practices.config-outside-config', []);
        $analyzerConfig = is_array($analyzerConfig) ? $analyzerConfig : [];

        // A single string (such as an env() value) is read like a one-entry list
        $userExcludedDomains = $analyzerConfig['excluded_domains'] ?? [];
        $isList = is_array($userExcludedDomains);
        if (is_string($userExcludedDomains) || $userExcludedDomains instanceof \Stringable) {
            $userExcludedDomains = [$userExcludedDomains];
        }
        $userExcludedDomains = is_array($userExcludedDomains) ? $userExcludedDomains : [];

        // Normalize user domains only (visitor handles defaults internally). Skip entries that
        // are not strings or Stringable, such as the null an unset env() leaves
        $normalizedDomains = [];
        foreach ($userExcludedDomains as $domain) {
            if (! is_string($domain) && ! $domain instanceof \Stringable) {
                continue;
            }

            $domain = (string) $domain;

            // Keep each list entry in the form it was always read in as well. The visitor still
            // compares every host that way and only adds matches on top, so an entry never stops
            // covering a host it covered before
            if ($isList) {
                $normalizedDomains[] = $this->legacyNormalizeDomain($domain);
            }

            foreach ($this->splitDomainEntry($domain) as $entry) {
                $host = $this->normalizeDomain($entry);

                // A host holding whitespace (acme .io, acme.io # note) or a stray bracket (7]) is
                // not one, and nor is a run of digits and dots that is not an address (the 2 of
                // acme.io,2)
                if (preg_match('/[\s\[\]]/', $host) === 1
                    || (preg_match('/^[\d.]+$/', $host) === 1 && filter_var($host, FILTER_VALIDATE_IP) === false)) {
                    continue;
                }

                $normalizedDomains[] = $host;
            }
        }

        $this->excludedDomains = array_values(array_unique(array_filter($normalizedDomains)));

        // Load strict URL detection mode (default: false - heuristics-based)
        $this->strictUrlDetection = $this->readStrictUrlDetection($analyzerConfig['strict_url_detection'] ?? false);
    }

    /**
     * Read strict_url_detection as a boolean, so a string from env() such as "false" or "off"
     * leaves strict mode off. A value that is not a recognised boolean string keeps the plain
     * boolean cast.
     */
    private function readStrictUrlDetection(mixed $value): bool
    {
        if (is_bool($value)) {
            return $value;
        }

        if ($value instanceof \Stringable) {
            $value = (string) $value;
        }

        if (is_int($value) || is_string($value)) {
            $recognised = filter_var(trim((string) $value), FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);
            if ($recognised !== null) {
                return $recognised;
            }
        }

        return (bool) $value;
    }
}

class ConfigHardcodeVisitor extends NodeVisitorAbstract
{
    /** @var array<int, array{message: string, line: int, severity: Severity, recommendation: string, code: string|null}> */
    private array $issues = [];

    /** @var int Minimum length for API key detection */
    private const MIN_API_KEY_PATTERN_LENGTH = 20;

    /** @var int Minimum total length for API key detection */
    private const MIN_API_KEY_TOTAL_LENGTH = 30;

    /** @var string Common API key prefixes (sk_, pk_, api_, token_, ...) */
    private const API_KEY_PREFIX_PATTERN = '/^(sk|pk|live|test|key|api|secret|token|bearer|auth)_[a-zA-Z0-9_-]+$/';

    /** @var int Digits in one snake_case segment that read as key material rather than a word */
    private const MIN_KEY_SEGMENT_DIGITS = 3;

    /** @var int Digits in an all-digit segment that still read as a number (a year, a version) rather than key material */
    private const MAX_NUMBER_SEGMENT_DIGITS = 4;

    /** @var int Longest kebab-case segment that may mix letters and digits (v2, h264); a longer one reads as key material */
    private const MAX_MIXED_SLUG_SEGMENT_LENGTH = 4;

    /** @var string Character sets for the identifier checks */
    private const LOWERCASE = 'abcdefghijklmnopqrstuvwxyz';

    private const UPPERCASE = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';

    private const DIGITS = '0123456789';

    /** @var int Base64 length of a sha384 digest, which never pads */
    private const SRI_SHA384_DIGEST_LENGTH = 64;

    /** @var int Maximum characters to display in URL messages */
    private const URL_DISPLAY_LENGTH = 50;

    /** @var array<string> Environment marker names (matched with boundary-aware logic) */
    private const ENV_MARKERS = ['dev', 'staging', 'test', 'local', 'qa'];

    /** @var array<string> Reserved TLDs that never resolve publicly: .test and .localhost (RFC 6761), .local (mDNS, RFC 6762) */
    private const RESERVED_DEV_TLDS = ['test', 'localhost', 'local'];

    /** @var array<string> Path markers indicating environment-specific URLs */
    private const ENV_PATH_MARKERS = ['/dev/', '/staging/', '/test/', '/local/', '/sandbox/'];

    /** @var array<int> Standard HTTP ports (non-standard ports suggest dev/test environments) */
    private const STANDARD_PORTS = [80, 443];

    /** @var array<string> Default domains to exclude from URL detection */
    public const DEFAULT_EXCLUDED_DOMAINS = [
        // Documentation sites
        'laravel.com',
        'github.com',
        'stackoverflow.com',
        'example.com',
        'php.net',
        'packagist.org',
        'readthedocs.io',
        'docs.microsoft.com',
        'developer.mozilla.org',
        'wikipedia.org',

        // Schema/namespace URLs (identifiers, not fetched)
        'w3.org',
        'schema.org',
        'json-schema.org',
        'swagger.io',
        'openapis.org',
        'xmlns.com',
        'purl.org',

        // CDN/asset URLs (typically static, version-pinned)
        'fonts.googleapis.com',
        'fonts.gstatic.com',
        'cdnjs.cloudflare.com',
        'jsdelivr.net',
        'unpkg.com',
        'bootstrapcdn.com',

        // Placeholder/testing services
        'placehold.co',
        'placeholder.com',
        'placekitten.com',
        'gravatar.com',
        'via.placeholder.com',
        'picsum.photos',
    ];

    /** @var array<string> Merged excluded domains */
    private array $excludedDomains;

    /** @var bool Whether to use strict URL detection mode */
    private bool $strictMode;

    /**
     * @param  array<string>  $additionalExcludedDomains  Extra domains to exclude (merged with defaults)
     * @param  bool  $strictMode  When true, flags all non-excluded URLs; when false (default), only flags URLs with environment markers
     */
    public function __construct(array $additionalExcludedDomains = [], bool $strictMode = false)
    {
        $this->excludedDomains = array_merge(
            self::DEFAULT_EXCLUDED_DOMAINS,
            $additionalExcludedDomains
        );
        $this->strictMode = $strictMode;
    }

    public function enterNode(Node $node): ?Node
    {
        if ($node instanceof Node\Scalar\String_) {
            // Skip strings used as identifiers (array keys, compact() arguments) rather than
            // values. These are never credentials, so applying the secret/URL heuristics to
            // them produces false positives (e.g. long descriptive camelCase array keys).
            if ($this->isIdentifierContext($node)) {
                return null;
            }

            $value = $node->value;

            // Check for hardcoded URLs (including localhost and IP addresses)
            if ($this->isHardcodedUrl($value)) {
                $this->issues[] = [
                    'message' => sprintf(
                        'Hardcoded URL: "%s%s"',
                        mb_substr($value, 0, self::URL_DISPLAY_LENGTH),
                        mb_strlen($value) > self::URL_DISPLAY_LENGTH ? '...' : ''
                    ),
                    'line' => $node->getLine(),
                    'severity' => Severity::Medium,
                    'recommendation' => 'Move this URL to a config file such as config/services.php and reference it via the config helper using a dot-notation key.',
                    'code' => null,
                ];
            }

            // Check for API keys pattern (long alphanumeric strings, excluding known hash formats)
            if ($this->looksLikeApiKey($value)) {
                $this->issues[] = [
                    'message' => 'Possible hardcoded API key or secret detected',
                    'line' => $node->getLine(),
                    'severity' => Severity::High,
                    'recommendation' => 'Never hardcode API keys in source code. Store them as environment variables and reference them through a config file using the config helper with a dot-notation key.',
                    'code' => null,
                ];
            }
        }

        return null;
    }

    /**
     * Check if a string node is used as an identifier rather than a value.
     *
     * Identifier positions (array keys, array-access keys, compact() arguments) name things;
     * they can never hold a credential or configurable URL, so they must not be flagged.
     */
    private function isIdentifierContext(Node $node): bool
    {
        $parent = $node->getAttribute('parent');

        if (! $parent instanceof Node) {
            return false;
        }

        // Array-access key: $metrics['someKey']
        if ($parent instanceof Node\Expr\ArrayDimFetch && $parent->dim === $node) {
            return true;
        }

        // Array-literal key: ['someKey' => $value] (only the key, never the value)
        if ($parent instanceof Node\Expr\ArrayItem && $parent->key === $node) {
            return true;
        }

        // compact('someVar', 'otherVar'): arguments name variables, not values
        if ($parent instanceof Node\Arg) {
            $grandparent = $parent->getAttribute('parent');

            if ($grandparent instanceof Node\Expr\FuncCall
                && $grandparent->name instanceof Node\Name
                && strtolower($grandparent->name->toString()) === 'compact') {
                return true;
            }
        }

        return false;
    }

    /**
     * Check if a string is a hardcoded URL that should be in config.
     */
    private function isHardcodedUrl(string $value): bool
    {
        // Must start with http:// or https://
        if (! preg_match('/^https?:\/\//', $value)) {
            return false;
        }

        // Exclude allowed domains (documentation, CDNs, schemas, placeholders, and user-configured)
        // Parse the URL host to avoid substring collisions (e.g., "w3.org" matching "notw3.org.evil.com")
        $host = parse_url($value, PHP_URL_HOST);
        if (! is_string($host) || $host === '') {
            return false;
        }
        $host = strtolower($host);

        // A fully qualified host may end in one dot (github.com.), which names the same host
        $excludableHost = str_ends_with($host, '.') ? substr($host, 0, -1) : $host;

        // An IPv6 host keeps its brackets ([fd00::1]); entries name it without them, in
        // canonical form, so it is also compared as an address rather than as text
        $ipv6Host = null;
        if (str_starts_with($excludableHost, '[') && str_ends_with($excludableHost, ']')
            && filter_var(substr($excludableHost, 1, -1), FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            $ipv6Host = self::canonicalIpv6(substr($excludableHost, 1, -1));
        }

        foreach ($this->excludedDomains as $domain) {
            $domain = strtolower(trim($domain));

            // Exact match or subdomain match (host ends with ".domain")
            if ($excludableHost === $domain || str_ends_with($excludableHost, '.'.$domain)) {
                return false;
            }

            // An IPv6 address has no subdomains, so it only matches exactly: 0.4.7 does not
            // cover [::ffff:10.0.4.7]
            if ($ipv6Host !== null && $ipv6Host === $domain) {
                return false;
            }
        }

        // Compare the whole host from here on, so a public host that merely starts with a
        // loopback name or private address (localhost.run, 10.20.30.40.cdn.example) is not one.
        $bareHost = rtrim($host, '.');

        // Detect localhost URLs (should always be configured)
        if (in_array($bareHost, ['localhost', '127.0.0.1'], true)) {
            return true;
        }

        // Detect private IPv4 addresses: for IPv4, FILTER_FLAG_NO_PRIV_RANGE rejects exactly
        // 10.0.0.0/8, 172.16.0.0/12 and 192.168.0.0/16
        if (filter_var($bareHost, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false
            && filter_var($bareHost, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE) === false) {
            return true;
        }

        // In strict mode, flag all remaining URLs
        if ($this->strictMode) {
            return true;
        }

        // In non-strict mode (default), only flag URLs with environment-specific markers
        return $this->hasEnvironmentMarkers($value, $host);
    }

    /**
     * Write a valid IPv6 address in its canonical form (fd00::4:7 for fd00:0:0:0:0:0:4:7), so two
     * spellings of one address compare equal. Anything else is returned unchanged.
     */
    public static function canonicalIpv6(string $address): string
    {
        if (filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false) {
            return $address;
        }

        $packed = inet_pton($address);
        $canonical = $packed === false ? false : inet_ntop($packed);

        return $canonical === false ? $address : $canonical;
    }

    /**
     * Check if a URL has environment-specific markers (non-strict mode heuristics).
     */
    private function hasEnvironmentMarkers(string $url, string $host): bool
    {
        // Check for non-standard port (suggests dev/test environment)
        $port = parse_url($url, PHP_URL_PORT);
        if ($port !== null && ! in_array($port, self::STANDARD_PORTS, true)) {
            return true;
        }

        // A fully qualified host may end in a dot (dev.to.), which would leave an empty last label
        $labels = explode('.', rtrim($host, '.'));

        // A reserved TLD (e.g. a Valet myapp.test site) can only be a local environment
        if (in_array(end($labels), self::RESERVED_DEV_TLDS, true)) {
            return true;
        }

        // Count a marker only in a subdomain label: the last two labels are the site's own
        // domain and TLD, so dev.to or test.io name a public site, not an environment.
        // Matches: dev.example.com, api.dev.example.com, api-dev.example.com
        // Avoids false positives like: dev.to, my-dev.to, devon.example.com, devops.example.com
        foreach (array_slice($labels, 0, -2) as $label) {
            foreach (self::ENV_MARKERS as $marker) {
                if ($label === $marker || str_ends_with($label, '-'.$marker)) {
                    return true;
                }
            }
        }

        // Check for environment markers in path (e.g., /api/staging/users)
        $path = parse_url($url, PHP_URL_PATH);
        if (is_string($path)) {
            $lowerPath = strtolower($path);
            foreach (self::ENV_PATH_MARKERS as $marker) {
                if (str_contains($lowerPath, $marker)) {
                    return true;
                }
            }
        }

        // No environment markers found - likely a stable third-party API
        return false;
    }

    /** @var array<string> Common CSS/UI keywords that indicate non-secrets */
    private const CSS_KEYWORDS = [
        'container', 'wrapper', 'button', 'input', 'flex', 'grid', 'layout',
        'content', 'header', 'footer', 'sidebar', 'modal', 'card', 'form',
        'table', 'list', 'item', 'row', 'col', 'nav', 'menu', 'text', 'icon',
        'image', 'link', 'title', 'label', 'field', 'section', 'panel', 'view',
    ];

    /**
     * Check if a string looks like an API key (excluding common false positives).
     */
    private function looksLikeApiKey(string $value): bool
    {
        $length = strlen($value);

        // Must be long enough
        if ($length <= self::MIN_API_KEY_TOTAL_LENGTH) {
            return false;
        }

        // Must be mostly alphanumeric (allow underscores and dashes)
        if (! preg_match('/^[a-zA-Z0-9_-]{'.self::MIN_API_KEY_PATTERN_LENGTH.',}$/', $value)) {
            return false;
        }

        $hasKeyPrefix = preg_match(self::API_KEY_PREFIX_PATTERN, $value) === 1;

        // The identifier checks below use character spans and segment checks rather than a
        // repeated regex group, which hits the JIT stack limit on long input and then reads
        // as a non-match. They and the hash checks ignore one trailing newline, as the regex
        // $ anchor above does
        $identifier = str_ends_with($value, "\n") ? substr($value, 0, -1) : $value;

        // Exclude snake_case identifiers (method names, constants, etc.)
        // Pattern: three or more lowercase words separated by underscores. Prefixed strings are graded below
        if (! $hasKeyPrefix && $this->isSeparatedWords($identifier, self::LOWERCASE, '_')) {
            return false;
        }

        // Exclude SCREAMING_SNAKE_CASE constants
        if ($this->isSeparatedWords($identifier, self::UPPERCASE, '_')) {
            return false;
        }

        // Exclude kebab-case slugs (cache keys, file and route names)
        if ($this->isSeparatedWords($identifier, self::LOWERCASE, '-', self::MAX_MIXED_SLUG_SEGMENT_LENGTH)) {
            return false;
        }

        // Exclude camelCase identifiers (require lowercase after each capital)
        if ($this->isCamelCase($identifier)) {
            return false;
        }

        // A common API key prefix makes it a key, unless the rest reads as lowercase words
        // (api_response_cache_for_dashboard, auth_2fa_challenge, a concatenated api_cache_ key
        // prefix) with no digit-heavy segment such as the abc123def456 in test_key_abc123def456...
        // The prefix guarantees the leading word and underscore, so a character span suffices
        if ($hasKeyPrefix) {
            $isLowercaseWords = strspn($identifier, self::LOWERCASE.self::DIGITS.'_') === strlen($identifier);

            return ! $isLowercaseWords || $this->hasDigitHeavySegment($identifier);
        }

        // Exclude CSS class combinations (only check if contains dashes, which are typical in CSS)
        if (str_contains($value, '-')) {
            $lowerValue = strtolower($value);
            foreach (self::CSS_KEYWORDS as $keyword) {
                if (str_contains($lowerValue, $keyword)) {
                    return false;
                }
            }
        }

        // Exclude known hash and identifier formats
        if ($this->isKnownHashFormat($identifier, strlen($identifier))
            || $this->isSubresourceIntegrity($identifier)
            || $this->isCanonicalUuid($identifier)) {
            return false;
        }

        // For remaining strings, require both letters AND digits (entropy indicator)
        // Pure letter or pure digit strings are more likely to be identifiers
        $hasLetter = preg_match('/[a-zA-Z]/', $value);
        $hasDigit = preg_match('/\d/', $value);

        if (! $hasLetter || ! $hasDigit) {
            return false;
        }

        // Likely an API key if it passes all filters
        return true;
    }

    /**
     * Check if a string is three or more $separator-separated words, each holding only letters
     * from $letters and digits. Each starts with a letter or is a bare number such as a year,
     * a date part or a migration timestamp. With $maxMixedLength, a letter-led word longer than
     * that must hold letters only.
     *
     * @param  non-empty-string  $separator
     */
    private function isSeparatedWords(string $value, string $letters, string $separator, ?int $maxMixedLength = null): bool
    {
        if (strspn($value, $letters.self::DIGITS.$separator) !== strlen($value)) {
            return false;
        }

        $segments = explode($separator, $value);

        if (count($segments) < 3) {
            return false;
        }

        foreach ($segments as $segment) {
            if (strspn($segment, $letters, 0, 1) === 1) {
                // A long word mixing in digits (q7x2k9m4) reads like a random key, not a slug word
                if ($maxMixedLength !== null && strlen($segment) > $maxMixedLength && strspn($segment, $letters) !== strlen($segment)) {
                    return false;
                }

                continue;
            }

            // A digit-led word such as 2fa is not excused: it reads like key material
            if ($segment === '' || strspn($segment, self::DIGITS) !== strlen($segment)) {
                return false;
            }
        }

        return true;
    }

    /**
     * Check if a string is a camelCase identifier: a lowercase start, then two or more humps
     * of one capital followed by at least one lowercase letter or digit.
     */
    private function isCamelCase(string $value): bool
    {
        return strspn($value, self::LOWERCASE.self::UPPERCASE.self::DIGITS) === strlen($value)
            && strspn($value, self::LOWERCASE, 0, 1) === 1
            && preg_match_all('/[A-Z]/', $value) >= 2
            && preg_match('/[A-Z](?![a-z0-9])/', $value) === 0;
    }

    /**
     * Check if any underscore-separated segment holds enough digits to read as key material.
     * A short bare number (a year, a version) is not; a longer digit run is.
     */
    private function hasDigitHeavySegment(string $value): bool
    {
        foreach (explode('_', $value) as $segment) {
            $length = strlen($segment);

            if ($length <= self::MAX_NUMBER_SEGMENT_DIGITS && strspn($segment, self::DIGITS) === $length) {
                continue;
            }

            if (preg_match_all('/\d/', $segment) >= self::MIN_KEY_SEGMENT_DIGITS) {
                return true;
            }
        }

        return false;
    }

    /**
     * Check if a string matches known hash formats.
     */
    private function isKnownHashFormat(string $value, int $length): bool
    {
        // MD5 hashes (32 hex characters)
        if ($length === 32 && ctype_xdigit($value)) {
            return true;
        }

        // SHA1 hashes (40 hex characters)
        if ($length === 40 && ctype_xdigit($value)) {
            return true;
        }

        // SHA224 hashes (56 hex characters)
        if ($length === 56 && ctype_xdigit($value)) {
            return true;
        }

        // SHA256 hashes (64 hex characters)
        if ($length === 64 && ctype_xdigit($value)) {
            return true;
        }

        // SHA384 hashes (96 hex characters)
        if ($length === 96 && ctype_xdigit($value)) {
            return true;
        }

        // SHA512 hashes (128 hex characters)
        if ($length === 128 && ctype_xdigit($value)) {
            return true;
        }

        return false;
    }

    /**
     * Check if a string is a sha384 Subresource Integrity value, as a script or link integrity
     * attribute carries. Only sha384 is checked: sha256 and sha512 digests always end in =
     * padding, which never passes the character gate above. With no padding, + and / cannot
     * reach here either, so the digest is 64 letters and digits.
     */
    private function isSubresourceIntegrity(string $value): bool
    {
        if (! str_starts_with($value, 'sha384-')) {
            return false;
        }

        $digest = substr($value, strlen('sha384-'));

        return strlen($digest) === self::SRI_SHA384_DIGEST_LENGTH && ctype_alnum($digest);
    }

    /**
     * Check if a string is a canonical UUID (8-4-4-4-12 hex digits, either case): an identifier, like a hash.
     */
    private function isCanonicalUuid(string $value): bool
    {
        return preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i', $value) === 1;
    }

    /**
     * @return array<int, array{message: string, line: int, severity: Severity, recommendation: string, code: string|null}>
     */
    public function getIssues(): array
    {
        return $this->issues;
    }
}
