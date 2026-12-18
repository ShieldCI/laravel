<?php

declare(strict_types=1);

namespace ShieldCI\Tests\Unit\Analyzers\Security;

use Illuminate\Contracts\Http\Kernel;
use Illuminate\Routing\Router;
use PHPUnit\Framework\Attributes\DataProvider;
use ReflectionProperty;
use ShieldCI\Analyzers\Security\CookieSecurityAnalyzer;
use ShieldCI\AnalyzersCore\Contracts\AnalyzerInterface;
use ShieldCI\AnalyzersCore\Contracts\ResultInterface;
use ShieldCI\AnalyzersCore\ValueObjects\Issue;
use ShieldCI\Tests\AnalyzerTestCase;

class CookieSecurityAnalyzerTest extends AnalyzerTestCase
{
    protected function createAnalyzer(): AnalyzerInterface
    {
        return new CookieSecurityAnalyzer;
    }

    // ==================== BASIC PASS CASES ====================

    public function test_passes_with_secure_cookie_configuration(): void
    {
        $sessionConfig = <<<'PHP'
<?php

return [
    'http_only' => true,
    'secure' => true,
    'same_site' => 'lax',
];
PHP;

        $kernelFile = <<<'PHP'
<?php

namespace App\Http;

class Kernel
{
    protected $middleware = [
        \App\Http\Middleware\EncryptCookies::class,
    ];
}
PHP;

        $tempDir = $this->createTempDirectory([
            'config/session.php' => $sessionConfig,
            'app/Http/Kernel.php' => $kernelFile,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_strict_same_site(): void
    {
        $sessionConfig = <<<'PHP'
<?php

return [
    'http_only' => true,
    'secure' => true,
    'same_site' => 'strict',
];
PHP;

        $tempDir = $this->createTempDirectory(['config/session.php' => $sessionConfig]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    // ==================== HTTP_ONLY TESTS ====================

    public function test_fails_when_http_only_disabled(): void
    {
        $sessionConfig = <<<'PHP'
<?php

return [
    'http_only' => false,
    'secure' => true,
];
PHP;

        $tempDir = $this->createTempDirectory(['config/session.php' => $sessionConfig]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('HttpOnly', $result);
    }

    public function test_fails_when_http_only_is_integer_zero(): void
    {
        $sessionConfig = <<<'PHP'
<?php

return [
    'http_only' => 0,
    'secure' => true,
];
PHP;

        $tempDir = $this->createTempDirectory(['config/session.php' => $sessionConfig]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('HttpOnly', $result);
    }

    // ==================== SECURE FLAG TESTS ====================

    public function test_warns_about_secure_flag_disabled(): void
    {
        $sessionConfig = <<<'PHP'
<?php

return [
    'http_only' => true,
    'secure' => false,
];
PHP;

        $tempDir = $this->createTempDirectory(['config/session.php' => $sessionConfig]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('secure', $result);
    }

    public function test_warns_when_secure_is_integer_zero(): void
    {
        $sessionConfig = <<<'PHP'
<?php

return [
    'http_only' => true,
    'secure' => 0,
];
PHP;

        $tempDir = $this->createTempDirectory(['config/session.php' => $sessionConfig]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('secure', $result);
    }

    // ==================== SAME_SITE TESTS ====================

    public function test_warns_when_same_site_is_null(): void
    {
        $sessionConfig = <<<'PHP'
<?php

return [
    'http_only' => true,
    'secure' => true,
    'same_site' => null,
];
PHP;

        $tempDir = $this->createTempDirectory(['config/session.php' => $sessionConfig]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Medium severity should result in warning
        $this->assertFalse($result->isSuccess());
        $this->assertHasIssueContaining('SameSite', $result);
    }

    public function test_warns_when_same_site_is_string_null(): void
    {
        $sessionConfig = <<<'PHP'
<?php

return [
    'http_only' => true,
    'secure' => true,
    'same_site' => 'null',
];
PHP;

        $tempDir = $this->createTempDirectory(['config/session.php' => $sessionConfig]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFalse($result->isSuccess());
        $this->assertHasIssueContaining('SameSite', $result);
    }

    public function test_warns_when_same_site_is_none(): void
    {
        $sessionConfig = <<<'PHP'
<?php

return [
    'http_only' => true,
    'secure' => true,
    'same_site' => 'none',
];
PHP;

        $tempDir = $this->createTempDirectory(['config/session.php' => $sessionConfig]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFalse($result->isSuccess());
        $this->assertHasIssueContaining('SameSite', $result);
    }

    public function test_warns_when_same_site_is_none_uppercase(): void
    {
        $sessionConfig = <<<'PHP'
<?php

return [
    'http_only' => true,
    'secure' => true,
    'same_site' => 'None',
];
PHP;

        $tempDir = $this->createTempDirectory(['config/session.php' => $sessionConfig]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFalse($result->isSuccess());
        $this->assertHasIssueContaining('SameSite', $result);
    }

    public function test_passes_when_same_site_is_lax(): void
    {
        $sessionConfig = <<<'PHP'
<?php

return [
    'http_only' => true,
    'secure' => true,
    'same_site' => 'lax',
];
PHP;

        $tempDir = $this->createTempDirectory(['config/session.php' => $sessionConfig]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_when_same_site_is_strict(): void
    {
        $sessionConfig = <<<'PHP'
<?php

return [
    'http_only' => true,
    'secure' => true,
    'same_site' => 'strict',
];
PHP;

        $tempDir = $this->createTempDirectory(['config/session.php' => $sessionConfig]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    // ==================== ENV() CALL TESTS ====================

    public function test_passes_when_same_site_uses_env_with_lax_default(): void
    {
        $sessionConfig = <<<'PHP'
<?php

return [
    'http_only' => true,
    'secure' => true,
    'same_site' => env('SESSION_SAME_SITE', 'lax'),
];
PHP;

        $tempDir = $this->createTempDirectory(['config/session.php' => $sessionConfig]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_when_same_site_uses_env_with_strict_default(): void
    {
        $sessionConfig = <<<'PHP'
<?php

return [
    'http_only' => true,
    'secure' => true,
    'same_site' => env('SESSION_SAME_SITE', 'strict'),
];
PHP;

        $tempDir = $this->createTempDirectory(['config/session.php' => $sessionConfig]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_fails_when_same_site_uses_env_with_null_default(): void
    {
        $sessionConfig = <<<'PHP'
<?php

return [
    'http_only' => true,
    'secure' => true,
    'same_site' => env('SESSION_SAME_SITE', null),
];
PHP;

        $tempDir = $this->createTempDirectory(['config/session.php' => $sessionConfig]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFalse($result->isSuccess());
        $this->assertHasIssueContaining('SameSite', $result);
    }

    public function test_fails_when_same_site_uses_env_with_none_default(): void
    {
        $sessionConfig = <<<'PHP'
<?php

return [
    'http_only' => true,
    'secure' => true,
    'same_site' => env('SESSION_SAME_SITE', 'none'),
];
PHP;

        $tempDir = $this->createTempDirectory(['config/session.php' => $sessionConfig]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFalse($result->isSuccess());
        $this->assertHasIssueContaining('SameSite', $result);
    }

    public function test_passes_when_same_site_uses_env_without_default(): void
    {
        $sessionConfig = <<<'PHP'
<?php

return [
    'http_only' => true,
    'secure' => true,
    'same_site' => env('SESSION_SAME_SITE'),
];
PHP;

        $tempDir = $this->createTempDirectory(['config/session.php' => $sessionConfig]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Indeterminate — should not flag (conservative)
        $this->assertPassed($result);
    }

    /** @dataProvider unreadSameSiteValueProvider */
    #[DataProvider('unreadSameSiteValueProvider')]
    public function test_passes_when_same_site_is_an_expression_the_parser_cannot_read(string $imports, string $sameSite): void
    {
        $sessionConfig = "<?php\n\n{$imports}return [\n    'http_only' => true,\n    'secure' => true,\n    'same_site' => {$sameSite},\n];\n";

        $tempDir = $this->createTempDirectory(['config/session.php' => $sessionConfig]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    /**
     * @return array<string, array{0: string, 1: string}>
     */
    public static function unreadSameSiteValueProvider(): array
    {
        return [
            'fully qualified class constant' => ['', '\Symfony\Component\HttpFoundation\Cookie::SAMESITE_LAX'],
            'imported class constant' => ["use Symfony\\Component\\HttpFoundation\\Cookie;\n\n", 'Cookie::SAMESITE_STRICT'],
            'ternary on the environment' => ['', "env('APP_ENV') === 'local' ? 'lax' : 'strict'"],
            'short ternary fallback' => ['', "env('SESSION_SAME_SITE') ?: 'lax'"],
            'env() with a class constant default' => ['', "env('SESSION_SAME_SITE', \\Symfony\\Component\\HttpFoundation\\Cookie::SAMESITE_LAX)"],
            'helper call' => ['', 'cookie_policy_same_site()'],
        ];
    }

    public function test_passes_when_http_only_uses_env_with_true_default(): void
    {
        $sessionConfig = <<<'PHP'
<?php

return [
    'http_only' => env('SESSION_HTTP_ONLY', true),
    'secure' => true,
];
PHP;

        $tempDir = $this->createTempDirectory(['config/session.php' => $sessionConfig]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_fails_when_http_only_uses_env_with_false_default(): void
    {
        $sessionConfig = <<<'PHP'
<?php

return [
    'http_only' => env('SESSION_HTTP_ONLY', false),
    'secure' => true,
];
PHP;

        $tempDir = $this->createTempDirectory(['config/session.php' => $sessionConfig]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('HttpOnly', $result);
    }

    public function test_passes_when_secure_uses_env_with_true_default(): void
    {
        $sessionConfig = <<<'PHP'
<?php

return [
    'http_only' => true,
    'secure' => env('SESSION_SECURE_COOKIE', true),
];
PHP;

        $tempDir = $this->createTempDirectory(['config/session.php' => $sessionConfig]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_fails_when_secure_uses_env_with_false_default(): void
    {
        $sessionConfig = <<<'PHP'
<?php

return [
    'http_only' => true,
    'secure' => env('SESSION_SECURE_COOKIE', false),
];
PHP;

        $tempDir = $this->createTempDirectory(['config/session.php' => $sessionConfig]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('secure', $result);
    }

    // ==================== ENCRYPT_COOKIES MIDDLEWARE TESTS ====================

    public function test_fails_when_encrypt_cookies_middleware_missing(): void
    {
        $kernelFile = <<<'PHP'
<?php

namespace App\Http;

class Kernel
{
    protected $middleware = [
        \App\Http\Middleware\TrustProxies::class,
    ];
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Kernel.php' => $kernelFile]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('EncryptCookies middleware is not registered', $result);
    }

    public function test_fails_when_encrypt_cookies_middleware_commented_out(): void
    {
        $kernelFile = <<<'PHP'
<?php

namespace App\Http;

class Kernel
{
    protected $middleware = [
        // \App\Http\Middleware\EncryptCookies::class,
        \App\Http\Middleware\TrustProxies::class,
    ];
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Kernel.php' => $kernelFile]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('EncryptCookies middleware is commented out', $result);
    }

    public function test_passes_when_encrypt_cookies_middleware_present(): void
    {
        $kernelFile = <<<'PHP'
<?php

namespace App\Http;

class Kernel
{
    protected $middleware = [
        \App\Http\Middleware\EncryptCookies::class,
        \App\Http\Middleware\TrustProxies::class,
    ];
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Kernel.php' => $kernelFile]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_encrypt_cookies_using_string_reference(): void
    {
        $kernelFile = <<<'PHP'
<?php

namespace App\Http;

use Illuminate\Foundation\Http\Middleware\EncryptCookies;

class Kernel
{
    protected $middleware = [
        EncryptCookies::class,
    ];
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Kernel.php' => $kernelFile]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    // ==================== LARAVEL 11+ BOOTSTRAP/APP.PHP TESTS ====================

    public function test_passes_with_laravel_11_encrypt_cookies_capitalized(): void
    {
        $bootstrapApp = <<<'PHP'
<?php

use Illuminate\Foundation\Application;

return Application::configure(basePath: dirname(__DIR__))
    ->withMiddleware(function (Middleware $middleware) {
        $middleware->EncryptCookies();
    })
    ->create();
PHP;

        $tempDir = $this->createTempDirectory(['bootstrap/app.php' => $bootstrapApp]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_laravel_11_encrypt_cookies_lowercase(): void
    {
        $bootstrapApp = <<<'PHP'
<?php

use Illuminate\Foundation\Application;

return Application::configure(basePath: dirname(__DIR__))
    ->withMiddleware(function (Middleware $middleware) {
        $middleware->encryptCookies();
    })
    ->create();
PHP;

        $tempDir = $this->createTempDirectory(['bootstrap/app.php' => $bootstrapApp]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_when_laravel_11_bootstrap_app_omits_encrypt_cookies(): void
    {
        // A standard Laravel 11+ app never references EncryptCookies in bootstrap/app.php:
        // it ships in the framework-default `web` middleware group. Absence of a static
        // reference is the normal, secure state, not a missing-middleware problem.
        $bootstrapApp = <<<'PHP'
<?php

use Illuminate\Foundation\Application;

return Application::configure(basePath: dirname(__DIR__))
    ->withMiddleware(function (Middleware $middleware) {
        // No encrypt cookies
    })
    ->create();
PHP;

        $tempDir = $this->createTempDirectory(['bootstrap/app.php' => $bootstrapApp]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_at_runtime_when_encrypt_cookies_is_in_web_group_only(): void
    {
        // Regression: Laravel 11+ registers EncryptCookies in the framework-default
        // `web` middleware group, not the global stack. Pointing the analyzer at the
        // real booted app (base paths match, so the runtime check actually runs) must
        // NOT report "not registered" — group registration counts as registered.
        $app = $this->app;
        $this->assertNotNull($app);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($app->basePath());

        $result = $analyzer->analyze();

        // The runtime check finds EncryptCookies in the `web` group, so no
        // cookie-encryption issue is raised.
        $this->assertPassed($result);
        foreach ($result->getIssues() as $issue) {
            $this->assertStringNotContainsString('EncryptCookies', $issue->message);
        }
    }

    // ==================== EDGE CASES ====================

    public function test_passes_when_no_session_config_exists(): void
    {
        $kernelFile = <<<'PHP'
<?php

namespace App\Http;

class Kernel
{
    protected $middleware = [
        \App\Http\Middleware\EncryptCookies::class,
    ];
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Kernel.php' => $kernelFile]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Should pass - no session config means no session config issues
        $this->assertPassed($result);
    }

    public function test_fails_when_kernel_only_has_encrypt_cookies_in_comment(): void
    {
        $kernelFile = <<<'PHP'
<?php
// EncryptCookies is mentioned here in a comment only
// Not actually registered
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Kernel.php' => $kernelFile]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Should fail - commented reference doesn't count as registered
        $this->assertFailed($result);
        $this->assertHasIssueContaining('EncryptCookies middleware is commented out', $result);
    }

    /**
     * @dataProvider commentedMentionAboveLiveRegistrationProvider
     */
    #[DataProvider('commentedMentionAboveLiveRegistrationProvider')]
    public function test_passes_when_a_comment_mentions_encrypt_cookies_beside_a_live_registration(string $comment): void
    {
        $kernel = "<?php\n\nnamespace App\\Http;\n\nclass Kernel\n{\n    protected \$middlewareGroups = [\n        'web' => [\n"
            ."            {$comment}\n"
            ."            \\Illuminate\\Cookie\\Middleware\\EncryptCookies::class,\n        ],\n    ];\n}\n";

        $tempDir = $this->createTempDirectory([
            'config/session.php' => "<?php return ['http_only' => true, 'secure' => true, 'same_site' => 'lax'];",
            'app/Http/Kernel.php' => $kernel,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $this->assertPassed($analyzer->analyze());
    }

    /**
     * @return array<string, array{string}>
     */
    public static function commentedMentionAboveLiveRegistrationProvider(): array
    {
        return [
            'commented-out registration' => ['// \\App\\Http\\Middleware\\EncryptCookies::class,'],
            'explanatory line comment' => ['// EncryptCookies runs first so later middleware read decrypted values'],
            // Regression guards: the commented-line scan never matched these, on master either
            'block comment (regression guard)' => ['/* \\App\\Http\\Middleware\\EncryptCookies::class, */'],
            'hash comment (regression guard)' => ['# \\App\\Http\\Middleware\\EncryptCookies::class,'],
        ];
    }

    /**
     * @dataProvider liveRegistrationSpellingProvider
     */
    #[DataProvider('liveRegistrationSpellingProvider')]
    public function test_passes_when_the_live_registration_is_spelled_another_way(string $imports, string $entry): void
    {
        $kernel = "<?php\n\nnamespace App\\Http;\n\n{$imports}\nclass Kernel\n{\n    protected \$middlewareGroups = [\n        'web' => [\n"
            ."            // \\App\\Http\\Middleware\\EncryptCookies::class,\n        ],\n"
            ."        'api' => [\n            {$entry}\n        ],\n    ];\n}\n";

        $tempDir = $this->createTempDirectory([
            'config/session.php' => "<?php return ['http_only' => true, 'secure' => true, 'same_site' => 'lax'];",
            'app/Http/Kernel.php' => $kernel,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $this->assertPassed($analyzer->analyze());
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function liveRegistrationSpellingProvider(): array
    {
        return [
            'aliased import' => ['use Illuminate\\Cookie\\Middleware\\EncryptCookies as CookieEncrypter;', 'CookieEncrypter::class,'],
            'string reference' => ['', "'Illuminate\\Cookie\\Middleware\\EncryptCookies',"],
            'lowercase class reference' => ['', '\\Illuminate\\Cookie\\Middleware\\encryptcookies::class,'],
            'lowercase string reference' => ['', "'Illuminate\\Cookie\\Middleware\\encryptcookies',"],
        ];
    }

    public function test_reports_commented_registration_when_only_a_use_import_survives(): void
    {
        $kernel = "<?php\n\nnamespace App\\Http;\n\nuse App\\Http\\Middleware\\EncryptCookies;\n\nclass Kernel\n{\n    protected \$middleware = [\n        // EncryptCookies::class,\n    ];\n}\n";

        $tempDir = $this->createTempDirectory([
            'config/session.php' => "<?php return ['http_only' => true, 'secure' => true, 'same_site' => 'lax'];",
            'app/Http/Kernel.php' => $kernel,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('EncryptCookies middleware is commented out', $result);
    }

    /**
     * @dataProvider mentionOutsideTheMiddlewareStacksProvider
     */
    #[DataProvider('mentionOutsideTheMiddlewareStacksProvider')]
    public function test_reports_commented_registration_when_the_only_live_mention_registers_nothing(string $stack, string $extra): void
    {
        $commented = '// \\App\\Http\\Middleware\\EncryptCookies::class,';
        $property = $stack === 'web'
            ? "    protected \$middlewareGroups = [\n        'web' => [\n            {$commented}\n        ],\n    ];\n"
            : "    protected \$middleware = [\n        {$commented}\n    ];\n";
        $kernel = "<?php\n\nnamespace App\\Http;\n\nclass Kernel\n{\n{$property}\n    {$extra}\n}\n";

        $tempDir = $this->createTempDirectory([
            'config/session.php' => "<?php return ['http_only' => true, 'secure' => true, 'same_site' => 'lax'];",
            'app/Http/Kernel.php' => $kernel,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('EncryptCookies middleware is commented out', $result);
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function mentionOutsideTheMiddlewareStacksProvider(): array
    {
        $extras = [
            'string literal' => "protected \$why = 'EncryptCookies disabled for SSO';",
            'alias map' => "protected \$middlewareAliases = ['encrypt' => \\App\\Http\\Middleware\\EncryptCookies::class];",
            'priority list' => 'protected $middlewarePriority = [\\App\\Http\\Middleware\\EncryptCookies::class];',
            'unrelated property' => 'protected $skip = [\\App\\Http\\Middleware\\EncryptCookies::class];',
        ];

        $cases = [];
        foreach (['global' => 'middleware', 'web' => 'web'] as $label => $stack) {
            foreach ($extras as $name => $extra) {
                $cases["{$name} beside a commented {$label} entry"] = [$stack, $extra];
            }
        }

        // A live class whose name only starts with EncryptCookies, in the other stack
        $cases['similarly named class beside a commented global entry'] = [
            'middleware',
            "protected \$middlewareGroups = ['api' => [\\App\\Http\\Middleware\\EncryptCookiesLegacy::class]];",
        ];
        $cases['similarly named class beside a commented web entry'] = [
            'web',
            'protected $middleware = [\\App\\Http\\Middleware\\EncryptCookiesLegacy::class];',
        ];

        return $cases;
    }

    public function test_reports_commented_registration_when_the_kernel_does_not_parse(): void
    {
        $kernel = "<?php\n\nnamespace App\\Http;\n\nclass Kernel\n{\n    protected \$middleware = [\n"
            ."        // \\App\\Http\\Middleware\\EncryptCookies::class,\n"
            ."        \\Illuminate\\Cookie\\Middleware\\EncryptCookies::class,\n    ];\n\n    public function broken(\n}\n";

        $tempDir = $this->createTempDirectory([
            'config/session.php' => "<?php return ['http_only' => true, 'secure' => true, 'same_site' => 'lax'];",
            'app/Http/Kernel.php' => $kernel,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        // Unreadable structure credits no registration, so master's line scan still decides
        $this->assertFailed($result);
        $this->assertHasIssueContaining('EncryptCookies middleware is commented out', $result);
    }

    /**
     * @dataProvider registrationOutsideTheKernelClassProvider
     */
    #[DataProvider('registrationOutsideTheKernelClassProvider')]
    public function test_reports_commented_registration_when_the_live_entry_is_outside_the_kernel_class(string $kernelBody, string $trailer): void
    {
        $kernel = "<?php\n\nnamespace App\\Http;\n\nclass Kernel\n{\n    protected \$middlewareGroups = [\n        'web' => [\n"
            ."            // \\App\\Http\\Middleware\\EncryptCookies::class,\n        ],\n    ];\n{$kernelBody}}\n{$trailer}";

        $tempDir = $this->createTempDirectory([
            'config/session.php' => "<?php return ['http_only' => true, 'secure' => true, 'same_site' => 'lax'];",
            'app/Http/Kernel.php' => $kernel,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('EncryptCookies middleware is commented out', $result);
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function registrationOutsideTheKernelClassProvider(): array
    {
        $stack = 'protected $middleware = [\\Illuminate\\Cookie\\Middleware\\EncryptCookies::class];';

        return [
            'second class in the file' => ['', "\nclass Unused\n{\n    {$stack}\n}\n"],
            'trait in the file' => ['', "\ntrait Dead\n{\n    {$stack}\n}\n"],
            'anonymous class in a kernel method' => ["\n    public function make(): object\n    {\n        return new class\n        {\n            {$stack}\n        };\n    }\n", ''],
        ];
    }

    public function test_handles_multiple_issues_in_session_config(): void
    {
        $sessionConfig = <<<'PHP'
<?php

return [
    'http_only' => false,
    'secure' => false,
    'same_site' => null,
];
PHP;

        $tempDir = $this->createTempDirectory(['config/session.php' => $sessionConfig]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $issues = $result->getIssues();
        $this->assertCount(3, $issues);
    }

    public function test_handles_session_config_with_comments(): void
    {
        $sessionConfig = <<<'PHP'
<?php

return [
    // 'http_only' => false,  // Commented out
    'http_only' => true,
    'secure' => true,
];
PHP;

        $kernelFile = <<<'PHP'
<?php

class Kernel
{
    protected $middleware = [
        \App\Http\Middleware\EncryptCookies::class,
    ];
}
PHP;

        $tempDir = $this->createTempDirectory([
            'config/session.php' => $sessionConfig,
            'app/Http/Kernel.php' => $kernelFile,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_handles_empty_kernel_file(): void
    {
        $kernelFile = '';

        $tempDir = $this->createTempDirectory(['app/Http/Kernel.php' => $kernelFile]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('EncryptCookies middleware is not registered', $result);
    }

    // ==================== SHOULD RUN TESTS ====================

    public function test_should_run_when_session_config_exists(): void
    {
        $sessionConfig = <<<'PHP'
<?php

return ['http_only' => true];
PHP;

        $tempDir = $this->createTempDirectory(['config/session.php' => $sessionConfig]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $this->assertTrue($analyzer->shouldRun());
    }

    public function test_should_run_when_kernel_exists(): void
    {
        $kernelFile = <<<'PHP'
<?php

class Kernel {}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Kernel.php' => $kernelFile]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $this->assertTrue($analyzer->shouldRun());
    }

    public function test_should_run_when_bootstrap_app_exists(): void
    {
        $bootstrapApp = <<<'PHP'
<?php

return app();
PHP;

        $tempDir = $this->createTempDirectory(['bootstrap/app.php' => $bootstrapApp]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $this->assertTrue($analyzer->shouldRun());
    }

    public function test_should_not_run_when_no_files_exist(): void
    {
        $tempDir = $this->createTempDirectory([]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $this->assertFalse($analyzer->shouldRun());
    }

    public function test_get_skip_reason(): void
    {
        $tempDir = $this->createTempDirectory([]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $this->assertSame(
            'No session configuration or middleware files found to analyze',
            $analyzer->getSkipReason()
        );
    }

    public function test_skips_when_no_files_exist(): void
    {
        $tempDir = $this->createTempDirectory([]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertSkipped($result);
        $this->assertSame('No session configuration or middleware files found to analyze', $result->getMessage());
    }

    // ==================== METADATA TESTS ====================

    public function test_includes_metadata_for_http_only_issue(): void
    {
        $sessionConfig = <<<'PHP'
<?php

return ['http_only' => false];
PHP;

        $tempDir = $this->createTempDirectory(['config/session.php' => $sessionConfig]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $issues = $result->getIssues();
        $this->assertNotEmpty($issues);
        $issue = $issues[0];
        $this->assertArrayHasKey('file', $issue->metadata);
        $this->assertArrayHasKey('config_key', $issue->metadata);
        $this->assertSame('session.php', $issue->metadata['file']);
        $this->assertSame('http_only', $issue->metadata['config_key']);
    }

    public function test_includes_metadata_for_encrypt_cookies_missing(): void
    {
        $kernelFile = <<<'PHP'
<?php

class Kernel { protected $middleware = []; }
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Kernel.php' => $kernelFile]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $issues = $result->getIssues();
        $this->assertNotEmpty($issues);
        $issue = $issues[0];
        $this->assertArrayHasKey('file', $issue->metadata);
        $this->assertArrayHasKey('middleware', $issue->metadata);
        $this->assertArrayHasKey('status', $issue->metadata);
        $this->assertSame('EncryptCookies', $issue->metadata['middleware']);
        $this->assertSame('missing', $issue->metadata['status']);
    }

    // ==================== CODE SNIPPET TESTS ====================

    public function test_code_snippets_are_attached_to_issues(): void
    {
        $sessionConfig = <<<'PHP'
<?php

return [
    'driver' => 'file',
    'http_only' => false,
    'secure' => false,
    'same_site' => null,
];
PHP;

        $tempDir = $this->createTempDirectory(['config/session.php' => $sessionConfig]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        // Enable code snippets in config
        config(['shieldci.report.show_code_snippets' => true]);
        config(['shieldci.report.snippet_context_lines' => 5]);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $issues = $result->getIssues();
        $this->assertGreaterThan(0, count($issues));

        // Check that at least one issue has a code snippet
        $hasSnippet = false;
        foreach ($issues as $issue) {
            if ($issue->codeSnippet !== null) {
                $hasSnippet = true;
                $this->assertGreaterThan(0, count($issue->codeSnippet->getLines()));
                $this->assertGreaterThan(0, $issue->codeSnippet->getTargetLine());
                break;
            }
        }

        $this->assertTrue($hasSnippet, 'At least one issue should have a code snippet attached');
    }

    // ==================== ISSUE LOCATION ====================

    public function test_omits_the_location_when_the_project_has_no_middleware_file(): void
    {
        $result = $this->analyzeProjectWithoutEncryptCookies([]);

        $issue = $this->issueContaining('EncryptCookies middleware is not registered', $result);
        $this->assertNull($issue->location);
        $this->assertArrayNotHasKey('file', $issue->metadata);
    }

    public function test_reports_the_bootstrap_app_when_that_is_the_only_middleware_file(): void
    {
        $result = $this->analyzeProjectWithoutEncryptCookies([
            'bootstrap/app.php' => "<?php\n\nreturn Application::configure(basePath: dirname(__DIR__))->create();\n",
        ]);

        $issue = $this->issueContaining('EncryptCookies middleware is not registered', $result);
        $location = $issue->location;
        $this->assertNotNull($location);
        $this->assertSame('bootstrap/app.php', $location->file);
        $this->assertSame('bootstrap/app.php', $issue->metadata['file']);
    }

    /**
     * Analyse a project that has a secure session config but no EncryptCookies
     * registration, so the only finding is the one whose location is under test.
     *
     * The runtime branch that raises it only engages when the application's base path
     * matches the analyzer's, so both levers are pulled.
     *
     * @param  array<string, string>  $files
     */
    private function analyzeProjectWithoutEncryptCookies(array $files): ResultInterface
    {
        $dir = $this->createTempDirectory($files + [
            'config/session.php' => "<?php\n\nreturn [\n    'http_only' => true,\n    'secure' => true,\n    'same_site' => 'lax',\n];\n",
        ]);

        // Testbench registers EncryptCookies in the default `web` group; clear the groups
        // so the runtime check reaches the "not registered" branch under test.
        // EncryptCookies ships in the framework-default `web` group, which the analyzer
        // reads from the kernel and the router both. An application that genuinely does
        // not register it has neither, so clear both to reach that branch.
        //
        // The kernel is resolved first on purpose: its constructor syncs $middlewareGroups
        // onto the router, so clearing the router before that would simply be undone.
        $kernel = app(Kernel::class);
        (new ReflectionProperty($kernel, 'middlewareGroups'))->setValue($kernel, []);

        $router = app(Router::class);
        foreach (array_keys($router->getMiddlewareGroups()) as $group) {
            $router->middlewareGroup((string) $group, []);
        }

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($dir);

        return $this->withBasePath($dir, fn () => $analyzer->analyze());
    }

    private function issueContaining(string $text, ResultInterface $result): Issue
    {
        foreach ($result->getIssues() as $issue) {
            if (str_contains($issue->message, $text)) {
                return $issue;
            }
        }

        $this->fail(sprintf('No issue containing "%s". Got: %s', $text, implode(' | ', array_map(
            fn (Issue $issue) => $issue->message,
            $result->getIssues()
        ))));
    }
}
