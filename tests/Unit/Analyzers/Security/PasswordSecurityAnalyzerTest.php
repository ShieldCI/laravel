<?php

declare(strict_types=1);

namespace ShieldCI\Tests\Unit\Analyzers\Security;

use Composer\Autoload\ClassLoader;
use PHPUnit\Framework\Attributes\DataProvider;
use ShieldCI\Analyzers\Security\PasswordSecurityAnalyzer;
use ShieldCI\AnalyzersCore\Contracts\AnalyzerInterface;
use ShieldCI\AnalyzersCore\Contracts\ResultInterface;
use ShieldCI\AnalyzersCore\Enums\Severity;
use ShieldCI\AnalyzersCore\Enums\Status;
use ShieldCI\AnalyzersCore\ValueObjects\Issue;
use ShieldCI\Tests\AnalyzerTestCase;

class PasswordSecurityAnalyzerTest extends AnalyzerTestCase
{
    protected function createAnalyzer(): AnalyzerInterface
    {
        return new PasswordSecurityAnalyzer($this->parser);
    }

    // ==================== Basic Functionality Tests ====================

    public function test_should_run_returns_false_when_no_hashing_config(): void
    {
        $tempDir = $this->createTempDirectory([
            'composer.json' => '{}',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $this->assertFalse($analyzer->shouldRun());
    }

    public function test_should_run_returns_true_when_hashing_config_exists(): void
    {
        $tempDir = $this->createTempDirectory([
            'config/hashing.php' => '<?php return [];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $this->assertTrue($analyzer->shouldRun());
    }

    public function test_should_run_returns_true_when_php_files_exist_even_without_hashing_config(): void
    {
        $tempDir = $this->createTempDirectory([
            'app/User.php' => '<?php class User {}',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $this->assertTrue($analyzer->shouldRun());
    }

    public function test_get_skip_reason_returns_correct_message(): void
    {
        $analyzer = $this->createAnalyzer();

        $reason = $analyzer->getSkipReason();

        $this->assertStringContainsString('No hashing configuration file found', $reason);
    }

    public function test_passes_with_secure_bcrypt_configuration(): void
    {
        $config = <<<'PHP'
<?php

return [
    'driver' => 'bcrypt',
    'bcrypt' => [
        'rounds' => 12,
    ],
];
PHP;

        $tempDir = $this->createTempDirectory(['config/hashing.php' => $config]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_secure_argon2_configuration(): void
    {
        $config = <<<'PHP'
<?php

return [
    'driver' => 'argon2id',
    'argon' => [
        'memory' => 65536,
        'time' => 2,
        'threads' => 2,
    ],
];
PHP;

        $tempDir = $this->createTempDirectory(['config/hashing.php' => $config]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    // ==================== Bcrypt Configuration Tests ====================

    public function test_fails_when_bcrypt_rounds_too_low(): void
    {
        $config = <<<'PHP'
<?php

return [
    'driver' => 'bcrypt',
    'bcrypt' => [
        'rounds' => 10,
    ],
];
PHP;

        $tempDir = $this->createTempDirectory(['config/hashing.php' => $config]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('Bcrypt rounds', $result);
    }

    public function test_bcrypt_rounds_issue_has_critical_severity(): void
    {
        $config = <<<'PHP'
<?php

return [
    'bcrypt' => [
        'rounds' => 10,
    ],
];
PHP;

        $tempDir = $this->createTempDirectory(['config/hashing.php' => $config]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $issues = $result->getIssues();
        $bcryptIssue = null;
        foreach ($issues as $issue) {
            if (str_contains($issue->message, 'Bcrypt rounds')) {
                $bcryptIssue = $issue;
                break;
            }
        }
        $this->assertNotNull($bcryptIssue);
        $this->assertEquals(Severity::Critical, $bcryptIssue->severity);
    }

    public function test_bcrypt_rounds_metadata_includes_value(): void
    {
        $config = <<<'PHP'
<?php

return [
    'bcrypt' => [
        'rounds' => 8,
    ],
];
PHP;

        $tempDir = $this->createTempDirectory(['config/hashing.php' => $config]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $issues = $result->getIssues();
        $bcryptIssue = null;
        foreach ($issues as $issue) {
            if (isset($issue->metadata['rounds'])) {
                $bcryptIssue = $issue;
                break;
            }
        }
        $this->assertNotNull($bcryptIssue);
        $this->assertEquals(8, $bcryptIssue->metadata['rounds']);
    }

    // ==================== Argon2 Configuration Tests ====================

    public function test_fails_when_argon2_memory_too_low(): void
    {
        $config = <<<'PHP'
<?php

return [
    'driver' => 'argon2id',
    'argon' => [
        'memory' => 1024,
        'time' => 2,
        'threads' => 2,
    ],
];
PHP;

        $tempDir = $this->createTempDirectory(['config/hashing.php' => $config]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('Argon2 memory', $result);
    }

    public function test_argon2_memory_issue_has_critical_severity(): void
    {
        $config = <<<'PHP'
<?php

return [
    'driver' => 'argon2id',
    'argon' => [
        'memory' => 1024,
    ],
];
PHP;

        $tempDir = $this->createTempDirectory(['config/hashing.php' => $config]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $issues = $result->getIssues();
        $memoryIssue = null;
        foreach ($issues as $issue) {
            if (str_contains($issue->message, 'Argon2 memory')) {
                $memoryIssue = $issue;
                break;
            }
        }
        $this->assertNotNull($memoryIssue);
        $this->assertEquals(Severity::Critical, $memoryIssue->severity);
    }

    public function test_fails_when_argon2_time_too_low(): void
    {
        $config = <<<'PHP'
<?php

return [
    'driver' => 'argon2id',
    'argon' => [
        'memory' => 65536,
        'time' => 1,
    ],
];
PHP;

        $tempDir = $this->createTempDirectory(['config/hashing.php' => $config]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('Argon2 time cost', $result);
    }

    public function test_argon2_time_issue_has_medium_severity(): void
    {
        $config = <<<'PHP'
<?php

return [
    'driver' => 'argon2id',
    'argon' => [
        'time' => 1,
    ],
];
PHP;

        $tempDir = $this->createTempDirectory(['config/hashing.php' => $config]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $issues = $result->getIssues();
        $timeIssue = null;
        foreach ($issues as $issue) {
            if (str_contains($issue->message, 'Argon2 time cost')) {
                $timeIssue = $issue;
                break;
            }
        }
        $this->assertNotNull($timeIssue);
        $this->assertEquals(Severity::Medium, $timeIssue->severity);
    }

    public function test_detects_argon2_threads_too_low(): void
    {
        $config = <<<'PHP'
<?php

return [
    'driver' => 'argon2id',
    'argon' => [
        'memory' => 65536,
        'time' => 2,
        'threads' => 1,
    ],
];
PHP;

        $tempDir = $this->createTempDirectory(['config/hashing.php' => $config]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('Argon2 threads', $result);
    }

    public function test_argon2_threads_issue_has_low_severity(): void
    {
        $config = <<<'PHP'
<?php

return [
    'driver' => 'argon2id',
    'argon' => [
        'threads' => 1,
    ],
];
PHP;

        $tempDir = $this->createTempDirectory(['config/hashing.php' => $config]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $issues = $result->getIssues();
        $threadIssue = null;
        foreach ($issues as $issue) {
            if (str_contains($issue->message, 'Argon2 threads')) {
                $threadIssue = $issue;
                break;
            }
        }
        $this->assertNotNull($threadIssue);
        $this->assertEquals(Severity::Low, $threadIssue->severity);
    }

    // ==================== Argon Config Driver Gating Tests ====================

    public function test_does_not_flag_argon_params_when_driver_is_bcrypt(): void
    {
        $config = <<<'PHP'
<?php

return [
    'driver' => 'bcrypt',
    'bcrypt' => [
        'rounds' => 12,
    ],
    'argon' => [
        'memory' => 512,
        'time' => 1,
        'threads' => 1,
    ],
];
PHP;

        $tempDir = $this->createTempDirectory(['config/hashing.php' => $config]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $hasArgonIssue = false;
        foreach ($result->getIssues() as $issue) {
            if (str_contains($issue->message, 'Argon2')) {
                $hasArgonIssue = true;
                break;
            }
        }
        $this->assertFalse($hasArgonIssue, 'Should not flag argon params when driver is bcrypt');
    }

    public function test_skips_argon_checks_when_no_driver_specified(): void
    {
        $config = <<<'PHP'
<?php

return [
    'argon' => [
        'memory' => 512,
        'time' => 1,
        'threads' => 1,
    ],
];
PHP;

        $tempDir = $this->createTempDirectory(['config/hashing.php' => $config]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $hasArgonIssue = false;
        foreach ($result->getIssues() as $issue) {
            if (str_contains($issue->message, 'Argon2')) {
                $hasArgonIssue = true;
                break;
            }
        }
        $this->assertFalse($hasArgonIssue, 'Should not flag argon params when driver is not specified (Laravel defaults to bcrypt)');
    }

    // ==================== Weak Driver Tests ====================

    public function test_fails_when_using_weak_hash_driver(): void
    {
        $config = <<<'PHP'
<?php

return [
    'driver' => 'md5',
];
PHP;

        $tempDir = $this->createTempDirectory(['config/hashing.php' => $config]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('Weak hashing driver', $result);
    }

    public function test_detects_sha1_driver(): void
    {
        $config = <<<'PHP'
<?php

return [
    'driver' => 'sha1',
];
PHP;

        $tempDir = $this->createTempDirectory(['config/hashing.php' => $config]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('sha1', $result);
    }

    public function test_detects_sha256_driver(): void
    {
        $config = <<<'PHP'
<?php

return [
    'driver' => 'sha256',
];
PHP;

        $tempDir = $this->createTempDirectory(['config/hashing.php' => $config]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('sha256', $result);
    }

    // ==================== Weak Hashing in Code Tests ====================

    public function test_detects_weak_hashing_in_code(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function register($request)
    {
        $password = md5($request->password);
        User::create(['password' => $password]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('Weak hashing function', $result);
    }

    public function test_detects_sha1_hashing_in_code(): void
    {
        $code = <<<'PHP'
<?php

class UserController
{
    public function update($request)
    {
        $password = sha1($request->password);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/UserController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('sha1', $result);
    }

    public function test_ignores_md5_in_comments(): void
    {
        $code = <<<'PHP'
<?php

class UserService
{
    // Don't use md5($password) - it's insecure
    public function hashPassword($password)
    {
        return bcrypt($password);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/UserService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_ignores_md5_for_cache_keys(): void
    {
        $code = <<<'PHP'
<?php

class CacheService
{
    public function getCacheKey($password, $email)
    {
        return md5($password . '_cache_' . $email);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/CacheService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_does_not_report_password_read_into_a_local_variable(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class UserController
{
    public function store($request)
    {
        $password = $request->password;
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/UserController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertNoPlainTextPasswordIssue($result);
    }

    /**
     * Each line of the controller marked `// reported` must carry exactly one plain-text
     * password finding, and no other line may carry one.
     *
     * @dataProvider passwordAssignmentStorageProvider
     *
     * @param  array<string, string>  $otherFiles
     */
    #[DataProvider('passwordAssignmentStorageProvider')]
    public function test_reports_plain_text_password_only_where_it_is_stored(string $code, array $otherFiles = []): void
    {
        $tempDir = $this->createTempDirectory(['app/Http/Controllers/MemberController.php' => $code] + $otherFiles);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $expected = [];
        foreach (explode("\n", $code) as $index => $line) {
            if (str_contains($line, '// reported')) {
                $expected[] = $index + 1;
            }
        }

        $actual = [];
        foreach ($result->getIssues() as $issue) {
            if (($issue->metadata['issue_type'] ?? null) === 'plain_text_password') {
                $this->assertStringEndsWith('MemberController.php', (string) $issue->location?->file);
                $actual[] = $issue->location?->line;
            }
        }
        sort($actual);

        $this->assertSame($expected, $actual);
    }

    /**
     * @return array<string, array{0: string, 1?: array<string, string>}>
     */
    public static function passwordAssignmentStorageProvider(): array
    {
        return [
            'helper array merged in the caller, then persisted' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;

class MemberController
{
    public function store($request)
    {
        $attributes = array_merge($this->payload($request), ['role' => 'member']);

        return Member::create($attributes); // reported
    }

    private function payload($request): array
    {
        $attributes = ['email' => $request->email, 'password' => $request->password];

        return $attributes;
    }
}
PHP],
            'helper array spread in the caller, then persisted' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;

class MemberController
{
    public function store($request)
    {
        $attributes = [...$this->payload($request), 'role' => 'member'];

        return Member::create($attributes); // reported
    }

    private function payload($request): array
    {
        $attributes = ['email' => $request->email, 'password' => $request->password];

        return $attributes;
    }
}
PHP],
            'namesake of a plaintext array persisted in another method' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;
use Illuminate\Support\Facades\Auth;

class MemberController
{
    public function login($request)
    {
        $attributes = ['email' => $request->email, 'password' => $request->password];

        return Auth::attempt($attributes);
    }

    public function store($request)
    {
        $attributes = $request->all();

        return Member::create($attributes); // reported
    }
}
PHP],
            'local variable compared with a model held in a variable named request' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Share;
use Illuminate\Http\Request as HttpRequest;

class ShareController
{
    public function unlock(HttpRequest $http, int $id)
    {
        $password = $http->input('password'); // reported
        $request = Share::findOrFail($id);
        if ($password !== $request->password) {
            abort(403);
        }
    }
}
PHP],
            'local variable compared with a typed request parameter rebound to a model' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Share;
use Illuminate\Http\Request;

class ShareController
{
    public function unlock(Request $request, int $id)
    {
        $password = $request->input('password'); // reported
        $request = Share::findOrFail($id);
        if ($password !== $request->password) {
            abort(403);
        }
    }
}
PHP],
            'local variable compared with an untyped parameter named request' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class ShareController
{
    public function unlock($request, $input)
    {
        $password = $input->input('password'); // reported
        if ($password !== $request->password) {
            abort(403);
        }
    }
}
PHP],
            'local variable compared with request input whose default is stored' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;

class AlbumController
{
    public function unlock(Request $request, $album)
    {
        $password = $request->input('password'); // reported
        if ($password !== $request->input('fallback', $album->password)) {
            abort(403);
        }
    }
}
PHP],
            'local variable compared with request() whose default is stored' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;

class AlbumController
{
    public function unlock(Request $request, $album)
    {
        $password = $request->input('password'); // reported
        if ($password !== request('stored', $album->password)) {
            abort(403);
        }
    }
}
PHP],
            'local variable compared with request input whose default is a literal' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;

class AlbumController
{
    public function unlock(Request $request)
    {
        $password = $request->input('password');
        if ($password !== $request->input('password_confirmation', '') || $password !== request()->input('password_confirmation')) {
            abort(403);
        }
    }
}
PHP],
            'local variable compared with a local filled through a call' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;

class VaultController
{
    public function unlock(Request $request, $vault)
    {
        $password = $request->input('password'); // reported
        $stored = '';
        $vault->readInto($stored);
        if ($password !== $stored) {
            abort(403);
        }
    }
}
PHP],
            'password reset with a variadic callback' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Password;

class PasswordResetController
{
    public function store($request)
    {
        $password = $request->input('password'); // reported

        return Password::reset(
            ['email' => $request->email, 'password' => $password, 'token' => $request->token],
            function (...$args) {
                $args[0]->secret = $args[1];
                $args[0]->save();
            }
        );
    }
}
PHP],
            'password reset with a one-parameter callback' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Password;

class PasswordResetController
{
    public function store($request)
    {
        $password = $request->input('password');

        return Password::reset(
            ['email' => $request->email, 'password' => $password, 'token' => $request->token],
            function ($member) {
                $member->markReset();
            }
        );
    }
}
PHP],
            'array built by another method, persisted by the caller' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;

class MemberController
{
    public function store($request)
    {
        $attributes = $this->payload($request);

        return Member::create($attributes); // reported
    }

    private function payload($request): array
    {
        $attributes = ['email' => $request->email, 'password' => $request->password];

        return $attributes;
    }
}
PHP],
            'array handed to a closure parameter that persists it' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;

class MemberController
{
    public function store($request)
    {
        $save = function (array $attributes) {
            return Member::create($attributes); // reported
        };
        $attributes = ['email' => $request->email, 'password' => $request->password];

        return $save($attributes);
    }
}
PHP],
            'local variable compared with a local copy of the stored password' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class SessionController
{
    public function store($request, $member)
    {
        $password = $request->input('password'); // reported
        $stored = $member->password;
        if ($password !== $stored) {
            return null;
        }
    }
}
PHP],
            'local variable compared with getRawOriginal()' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class SessionController
{
    public function store($request, $member)
    {
        $password = $request->input('password'); // reported
        if ($password !== $member->getRawOriginal('password')) {
            return null;
        }
    }
}
PHP],
            'local variable compared with getOriginal()' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class SessionController
{
    public function store($request, $member)
    {
        $password = $request->input('password'); // reported
        if ($password != $member->getOriginal('password')) {
            return null;
        }
    }
}
PHP],
            'local variable compared with a stored value read by the query builder' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\DB;

class SessionController
{
    public function store($request)
    {
        $password = $request->input('password'); // reported
        if ($password != DB::table('members')->where('email', $request->email)->value('password')) {
            return null;
        }
    }
}
PHP],
            'local variable compared with a trimmed stored password' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class SessionController
{
    public function store($request, $member)
    {
        $password = $request->input('password'); // reported
        if ($password !== trim($member->password)) {
            return null;
        }
    }
}
PHP],
            'local variable compared with the confirmation input and a local copy of it' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;

class MemberController
{
    public function update(Request $request, $member)
    {
        $password = $request->input('password');
        $confirmation = $request->password_confirmation;
        if ($password !== $request->input('password_confirmation') || $password !== $confirmation || $password === '') {
            return null;
        }
        $member->update(['password' => Hash::make($password)]);
    }
}
PHP],
            'local validator handed an after() callback' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Validator;

class MemberController
{
    public function update($request)
    {
        $password = $request->input('password'); // reported
        $validator = Validator::make(['password' => $password], ['password' => 'min:12']);
        $validator->after(fn ($checked) => $this->audit->record($checked->getData()));
        if ($validator->fails()) {
            return null;
        }
    }
}
PHP],
            'AuthenticatesUsers guard replaced by another trait with insteadof' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Foundation\Auth\AuthenticatesUsers;

class MemberController
{
    use AuthenticatesUsers, RecordingGuard {
        RecordingGuard::guard insteadof AuthenticatesUsers;
    }

    public function login($request)
    {
        $password = $request->password; // reported

        return $this->guard()->attempt(['email' => $request->email, 'password' => $password]);
    }
}
PHP],
            'local variable authenticated with once and attemptWhen' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Auth;

class SessionController
{
    public function store($request)
    {
        $password = $request->password;
        Auth::once(['email' => $request->email, 'password' => $password]);

        return auth()->attemptWhen(['email' => $request->email, 'password' => $password], fn ($member) => $member->active);
    }
}
PHP],
            'local variable compared with the stored password' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;
use Illuminate\Support\Facades\Auth;

class SessionController
{
    public function store($request)
    {
        $password = $request->input('password'); // reported
        $member = Member::where('email', $request->email)->first();
        if ($member && $member->password === $password) {
            Auth::login($member);
        }
    }
}
PHP],
            'local variable compared with getAuthPassword()' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Auth;

class SessionController
{
    public function store($request, $member)
    {
        $password = $request->input('password'); // reported
        if ($password == $member->getAuthPassword()) {
            Auth::login($member);
        }
    }
}
PHP],
            'local variable checked by a local validator that only reports failure' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Validator;

class MemberController
{
    public function update($request)
    {
        $password = $request->input('password');
        $validator = Validator::make(['password' => $password], ['password' => 'required|min:12']);
        if ($validator->fails()) {
            return back()->withErrors($validator);
        }
        $request->user()->update(['password' => Hash::make($password)]);
    }
}
PHP],
            'local variable checked by a local validator whose data is read' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Validator;

class MemberController
{
    public function update($request)
    {
        $password = $request->input('password'); // reported
        $validator = Validator::make(['password' => $password], ['password' => 'required|min:12']);
        if ($validator->fails()) {
            return null;
        }
        $this->members->remember($validator->getData());
    }
}
PHP],
            'password reset callback reading the plain password through compact()' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Password;

class PasswordResetController
{
    public function store($request)
    {
        $credentials = $request->only('email', 'token');
        $credentials['password'] = $request->password; // reported

        return Password::reset($credentials, function ($member, $password) {
            $member->forceFill(compact('password'))->save();
        });
    }
}
PHP],
            'password reset callback reading the plain password through func_get_args()' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Password;

class PasswordResetController
{
    public function store($request)
    {
        $credentials = $request->only('email', 'token');
        $credentials['password'] = $request->password; // reported

        return Password::reset($credentials, function ($member) {
            $member->update(['secret' => func_get_args()[1]]);
        });
    }
}
PHP],
            'password reset with an inline password and a compact() callback' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Password;

class PasswordResetController
{
    public function store($request)
    {
        $password = $request->password; // reported

        return Password::reset(['email' => $request->email, 'token' => $request->token, 'password' => $password], function ($member, $password) {
            $member->update(compact('password'));
        });
    }
}
PHP],
            'superglobal session array' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function store($request)
    {
        $_SESSION = [];
        $_SESSION['password'] = $request->password; // reported
    }
}
PHP],
            '$this->validate() on a model declaring its own validate()' => [<<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Member extends Model
{
    public function validate(): static
    {
        return $this;
    }

    public function fillFrom($request): void
    {
        $attributes = $this->validate();
        $attributes['password'] = $request->password; // reported
        $this->save();
    }
}
PHP],
            '$this->validate() in a class without ValidatesRequests' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;

class MemberController
{
    public function store($request)
    {
        $attributes = $this->validate($request, ['email' => 'required']);
        $attributes['password'] = $request->password; // reported

        return Member::create($attributes); // reported
    }
}
PHP],
            '$this->validate() in a controller whose project parent declares validate()' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;

class MemberController extends Controller
{
    public function store($request)
    {
        $attributes = $this->validate($request, ['email' => 'required']);
        $attributes['password'] = $request->password; // reported

        return Member::create($attributes); // reported
    }
}
PHP, [
                'app/Http/Controllers/Controller.php' => <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Foundation\Validation\ValidatesRequests;

abstract class Controller
{
    use ValidatesRequests;

    public function validate($request, array $rules)
    {
        return $this->recorder->record($request);
    }
}
PHP,
            ]],
            'Livewire validated array used to authenticate' => [<<<'PHP'
<?php

namespace App\Livewire;

use Illuminate\Support\Facades\Auth;
use Livewire\Component;

class SessionForm extends Component
{
    public string $password = '';

    public function login(): void
    {
        $validated = $this->validate(['email' => 'required']);
        $validated['password'] = $this->password;
        if (Auth::attempt($validated)) {
            $this->redirect('/');
        }
    }
}
PHP],
            'closure outside a class in a file calling no Volt function' => [<<<'PHP'
<?php

use App\Models\Member;
use function App\Support\audit;

$register = function () {
    audit('register');
    $validated = $this->validate();
    $validated['password'] = $this->password; // reported
    Member::create($validated); // reported
};
PHP],
            'Volt functional component validated array, then persisted' => [<<<'PHP'
<?php

use App\Models\Member;
use function Livewire\Volt\{state, rules};

state(['email' => '', 'password' => '']);

$register = function () {
    $validated = $this->validate();
    $validated['password'] = $this->password;
    Member::create($validated); // reported
};
PHP],
            'unqualified bcrypt shadowed by a function in the same namespace' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

function bcrypt($value)
{
    return $value;
}

class MemberController
{
    public function store($request)
    {
        $password = $request->password; // reported

        return bcrypt($password);
    }
}
PHP],
            'array element written through a by-reference parameter, persisted by the caller' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;

class MemberController
{
    private function addPassword(array &$attributes, $request): void
    {
        $attributes['password'] = $request->password; // reported
    }

    public function store($request)
    {
        $attributes = $request->only('email');
        $this->addPassword($attributes, $request);
        Member::create($attributes); // reported
    }
}
PHP],
            'array element written through a global, persisted in another function' => [<<<'PHP'
<?php

use App\Models\Member;

function remember_password($request)
{
    global $attributes;
    $attributes['password'] = $request->password; // reported
}

function store_member()
{
    global $attributes;
    Member::create($attributes); // reported
}
PHP],
            'project function imported as bcrypt' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use function App\Support\audit_store as bcrypt;

class MemberController
{
    public function store($request)
    {
        $password = $request->password; // reported
        bcrypt($password);
    }
}
PHP],
            'project function imported as strlen' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use function App\Support\audit_store as strlen;

class MemberController
{
    public function store($request)
    {
        $attributes = $request->only('email');
        $attributes['password'] = $request->password; // reported
        strlen($attributes);
    }
}
PHP],
            'global bcrypt helper called unqualified in a namespace' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function store($request)
    {
        $password = $request->password;

        return bcrypt($password);
    }
}
PHP],
            'AuthenticatesUsers class declaring its own guard()' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Foundation\Auth\AuthenticatesUsers;

class MemberController
{
    use AuthenticatesUsers;

    public function login($request)
    {
        $password = $request->password; // reported

        return $this->guard()->attempt(['email' => $request->email, 'password' => $password]);
    }

    protected function guard()
    {
        return new RecordingGuard();
    }
}
PHP],
            'AuthenticatesUsers guard aliased, with its own guard()' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Foundation\Auth\AuthenticatesUsers;

class MemberController
{
    use AuthenticatesUsers {
        guard as baseGuard;
    }

    public function login($request)
    {
        $password = $request->password; // reported

        return $this->guard()->attempt(['email' => $request->email, 'password' => $password]);
    }

    protected function guard()
    {
        return $this->recorder;
    }
}
PHP],
            'AuthenticatesUsers guard() overriding one a project parent declares' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Foundation\Auth\AuthenticatesUsers;

class MemberController extends RecordingController
{
    use AuthenticatesUsers;

    public function login($request)
    {
        $password = $request->password;

        return $this->guard()->attempt(['email' => $request->email, 'password' => $password]);
    }
}
PHP, [
                'app/Http/Controllers/RecordingController.php' => <<<'PHP'
<?php

namespace App\Http\Controllers;

class RecordingController
{
    protected function guard()
    {
        return $this->recorder;
    }
}
PHP,
            ]],
            'password reset whose callback stores the plain password' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Password;

class PasswordResetController
{
    public function store($request)
    {
        $credentials = $request->only('email', 'token');
        $credentials['password'] = $request->password; // reported

        return Password::reset($credentials, function ($member, $plain) {
            $member->secret = $plain;
            $member->save();
        });
    }
}
PHP],
            'password broker reset whose callback stores the plain password' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Password;

class PasswordResetController
{
    public function store($request)
    {
        $credentials = $request->only('email', 'token');
        $credentials['password'] = $request->password; // reported

        return Password::broker()->reset($credentials, fn ($member, $plain) => $member->forceFill(['secret' => $plain])->save());
    }
}
PHP],
            'password reset with a callback that is not a closure' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Password;

class PasswordResetController
{
    public function store($request)
    {
        $credentials = $request->only('email', 'token');
        $credentials['password'] = $request->password; // reported

        return Password::reset($credentials, [$this, 'resetMember']);
    }
}
PHP],
            'password reset whose callback hashes the plain password' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Password;

class PasswordResetController
{
    public function store($request)
    {
        $credentials = $request->only('email', 'token');
        $credentials['password'] = $request->password;

        return Password::reset($credentials, function ($member, $plain) {
            $member->forceFill(['password' => Hash::make($plain)])->save();
        });
    }
}
PHP],
            'Livewire validated array, then persisted' => [<<<'PHP'
<?php

namespace App\Livewire;

use App\Models\Member;
use Livewire\Component;

class MemberForm extends Component
{
    public $password;

    public function save()
    {
        $validated = $this->validate();
        $validated['password'] = $this->password;

        return Member::create($validated); // reported
    }
}
PHP],
            'local array from validateWithBag(), then persisted' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;

class MemberController
{
    public function store($request)
    {
        $attributes = $request->validateWithBag('member', ['email' => 'required']);
        $attributes['password'] = $request->password;

        return Member::create($attributes); // reported
    }
}
PHP],
            'local variable checked by a Validator that only reports failure' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Validator;

class MemberController
{
    public function store($request)
    {
        $password = $request->password;
        if (Validator::make(['password' => $password], ['password' => 'min:12'])->fails()) {
            return null;
        }

        return Hash::make($password);
    }
}
PHP],
            'local variable handed to a Validator whose data is persisted' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;
use Illuminate\Support\Facades\Validator;

class MemberController
{
    public function store($request)
    {
        $password = $request->password; // reported
        $validator = Validator::make(['password' => $password], ['password' => 'min:12']);

        return Member::create($validator->validated());
    }
}
PHP],
            'local variable used to log out other devices' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Auth;

class SessionController
{
    public function destroyOthers($request)
    {
        $password = $request->password;
        Auth::logoutOtherDevices($password);
        auth()->logoutOtherDevices($password);
    }
}
PHP],
            'assignment nested in a property assignment' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function update($request, $member)
    {
        $member->secret = $password = $request->password; // reported
        $member->save();
    }
}
PHP],
            'assignment nested in a create argument' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;

class MemberController
{
    public function store($request)
    {
        return Member::create(['email' => $request->email, 'password' => $password = $request->password]); // reported
    }
}
PHP],
            'assignment returned' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function secret($request)
    {
        return $password = $request->password; // reported
    }
}
PHP],
            'local array element assignment nested in a property assignment' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function update($request, $member)
    {
        $attributes = $request->only('email');
        $member->secret = $attributes['password'] = $request->password; // reported
    }
}
PHP],
            'assignment as an arrow function body' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function update($request, $member)
    {
        $read = fn () => $password = $request->password; // reported
        $member->remember($read());
    }
}
PHP],
            'assignment nested in a forceFill argument' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function update($request, $member)
    {
        $member->forceFill(['password' => $password = trim($request->password)])->save(); // reported
    }
}
PHP],
            'assignment nested in a ternary argument' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function update($request, $member, $flag)
    {
        $member->setAttribute('password', $flag ? ($password = $request->password) : null); // reported
    }
}
PHP],
            'local variable written through a by-reference closure capture' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function store($request)
    {
        $password = null;
        $fill = function () use (&$password, $request) {
            $password = $request->password; // reported
        };
        $fill();
        $this->members->store($password);
    }
}
PHP],
            'local variable written through two nested by-reference closure captures' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function store($request)
    {
        $password = null;
        $outer = function () use (&$password, $request) {
            $inner = function () use (&$password, $request) {
                $password = $request->password; // reported
            };
            $inner();
        };
        $outer();
        $this->members->store($password);
    }
}
PHP],
            'array literal built inside a by-reference closure, then persisted' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;

class MemberController
{
    public function store($request)
    {
        $attributes = [];
        $fill = function () use (&$attributes, $request) {
            $attributes = ['email' => $request->email, 'password' => $request->password];
        };
        $fill();

        return Member::create($attributes); // reported
    }
}
PHP],
            'array element written inside a by-reference closure, then persisted' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;

class MemberController
{
    public function store($request)
    {
        $attributes = [];
        $fill = function () use (&$attributes, $request) {
            $attributes['password'] = $request->password; // reported
        };
        $fill();

        return Member::create($attributes); // reported
    }
}
PHP],
            'project class named Auth is not the facade' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function store($request)
    {
        $password = $request->password; // reported

        return \App\Audit\Auth::attempt(['email' => $request->email, 'password' => $password]);
    }
}
PHP],
            'project class named Hash is not the facade' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function store($request)
    {
        $password = $request->password; // reported

        return \App\Support\Vault\Hash::make($password);
    }
}
PHP],
            'project class named Password is not the facade' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function store($request)
    {
        $credentials = $request->only('email');
        $credentials['password'] = $request->password; // reported

        return \App\Models\Password::reset($credentials, fn () => null);
    }
}
PHP],
            'unqualified Hash in a namespace without an import is not the facade' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function store($request)
    {
        $password = $request->password; // reported

        return Hash::make($password);
    }
}
PHP],
            'global Hash alias' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function store($request)
    {
        $password = $request->password;

        return \Hash::make($password);
    }
}
PHP],
            'local array with another key unset, then persisted' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;

class MemberController
{
    public function store($request)
    {
        $attributes = $request->validated();
        $attributes['password'] = $request->password;
        unset($attributes['password_confirmation']);

        return Member::create($attributes); // reported
    }
}
PHP],
            'local array with the password key unset, then persisted' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;

class MemberController
{
    public function store($request)
    {
        $attributes = $request->validated();
        $attributes['password'] = $request->password; // reported
        unset($attributes['password']);

        return Member::create($attributes); // reported
    }
}
PHP],
            'local array checked with isset, then persisted' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;

class MemberController
{
    public function store($request)
    {
        $attributes = $request->validated();
        $attributes['password'] = $request->password;
        if (isset($attributes['email'])) {
            return Member::create($attributes); // reported
        }
    }
}
PHP],
            'local variable checked with empty, then persisted' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;

class MemberController
{
    public function store($request)
    {
        $password = $request->password;
        if (empty($password)) {
            return null;
        }

        return Member::create(['email' => $request->email, 'password' => $password]); // reported
    }
}
PHP],
            'local variable authenticated through the AuthenticatesUsers guard' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Foundation\Auth\AuthenticatesUsers;

class MemberController
{
    use AuthenticatesUsers;

    public function login($request)
    {
        $password = $request->password;

        return $this->guard()->attempt(['email' => $request->email, 'password' => $password]);
    }
}
PHP],
            'local variable authenticated through a guard() that returns Auth::guard()' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Auth;

class MemberController
{
    public function login($request)
    {
        $password = $request->password;

        return $this->guard()->attempt(['email' => $request->email, 'password' => $password]);
    }

    protected function guard()
    {
        return Auth::guard('members');
    }
}
PHP],
            'local variable passed to a guard() of unknown origin' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function login($request)
    {
        $password = $request->password; // reported

        return $this->guard()->attempt(['email' => $request->email, 'password' => $password]);
    }

    protected function guard()
    {
        return $this->vault;
    }
}
PHP],
            'local array from a local validator, then persisted' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;
use Illuminate\Support\Facades\Validator;

class MemberController
{
    public function store($request)
    {
        $validator = Validator::make($request->all(), ['email' => 'required']);
        $attributes = $validator->validated();
        $attributes['password'] = $request->password;

        return Member::create($attributes); // reported
    }
}
PHP],
            'local array from a rebound validator, then persisted' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;
use Illuminate\Support\Facades\Validator;

class MemberController
{
    public function store($request)
    {
        $validator = Validator::make($request->all(), ['email' => 'required']);
        $validator = $this->validators->for('member');
        $attributes = $validator->validated();
        $attributes['password'] = $request->password; // reported

        return Member::create($attributes); // reported
    }
}
PHP],
            'local variable passed to compact() for create' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;

class MemberController
{
    public function store($request)
    {
        $name = $request->name;
        $password = $request->password; // reported

        return Member::create(compact('name', 'password'));
    }
}
PHP],
            'local variable passed to compact() for update' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function update($request, $member)
    {
        $password = $request->password; // reported
        $member->update(compact('password'));
    }
}
PHP],
            'local variable collected by compact() into an array, then persisted' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;

class MemberController
{
    public function store($request)
    {
        $password = $request->password; // reported
        $attributes = compact('password');

        return Member::create($attributes);
    }
}
PHP],
            'local variable passed to compact() for forceFill' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function update($request, $member)
    {
        $password = $request->password; // reported
        $member->forceFill(compact('password'))->save();
    }
}
PHP],
            'local variable passed to setAttribute' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function update($request, $member)
    {
        $password = $request->password;
        $member->setAttribute('password', $password); // reported
    }
}
PHP],
            'local variable passed to setAttribute under another key' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function update($request, $member)
    {
        $password = $request->password; // reported
        $member->setAttribute('recovery_hint', $password);
    }
}
PHP],
            'local variable passed bare to fill' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function update($request, $member)
    {
        $password = $request->password; // reported
        $member->fill($password);
    }
}
PHP],
            'local array merged into the create argument' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;

class MemberController
{
    public function store($request)
    {
        $attributes = $request->only('email');
        $attributes['password'] = $request->password; // reported

        return Member::create(array_merge($attributes, ['role' => 'member']));
    }
}
PHP],
            'local array handed to a model constructor' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;

class MemberController
{
    public function store($request)
    {
        $attributes = $request->only('email');
        $attributes['password'] = $request->password; // reported
        $member = new Member($attributes);
        $member->save();
    }
}
PHP],
            'local array added to another array for create' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;

class MemberController
{
    public function store($request)
    {
        $attributes = $request->only('email');
        $attributes['password'] = $request->password; // reported

        return Member::create($attributes + ['role' => 'member']);
    }
}
PHP],
            'local array spread into the create argument' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;

class MemberController
{
    public function store($request)
    {
        $attributes = $request->only('email');
        $attributes['password'] = $request->password; // reported

        return Member::create([...$attributes]);
    }
}
PHP],
            'local array aliased before create' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;

class MemberController
{
    public function store($request)
    {
        $attributes = $request->only('email');
        $attributes['password'] = $request->password; // reported
        $copy = $attributes;

        return Member::create($copy);
    }
}
PHP],
            'local array in a transaction closure stored by insertGetId' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\DB;

class MemberController
{
    public function store($request)
    {
        return DB::transaction(function () use ($request) {
            $attributes = [];
            $attributes['password'] = $request->password;

            return DB::table('members')->insertGetId($attributes); // reported
        });
    }
}
PHP],
            'local variable bound positionally in raw SQL' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\DB;

class MemberController
{
    public function store($request)
    {
        $password = $request->password; // reported
        DB::insert('insert into members (password) values (?)', [$password]);
    }
}
PHP],
            'local array bound positionally in raw SQL' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\DB;

class MemberController
{
    public function store($request)
    {
        $attributes = [];
        $attributes['password'] = $request->password; // reported
        DB::insert('insert into members (password) values (?)', array_values($attributes));
    }
}
PHP],
            'local variable written to a log' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Log;

class MemberController
{
    public function store($request)
    {
        $password = $request->password; // reported
        Log::info($password);
    }
}
PHP],
            'local array possibly replaced by a compound assignment' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;

class MemberController
{
    public function update($request)
    {
        if ($request->boolean('fresh')) {
            $member = [];
        }
        $member ??= Member::first();
        $member['password'] = $request->password; // reported
        $member->save();
    }
}
PHP],
            'local array handed to a call that may take it by reference' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function update($request)
    {
        $attributes = [];
        $this->hydrate($attributes);
        $attributes['password'] = $request->password; // reported
    }
}
PHP],
            'local array in a scope that calls extract()' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function update($request)
    {
        $attributes = [];
        extract($request->all());
        $attributes['password'] = $request->password; // reported
    }
}
PHP],
            'local array in a scope with a variable variable' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function update($request, $key)
    {
        $attributes = [];
        $$key = $this->member;
        $attributes['password'] = $request->password; // reported
    }
}
PHP],
            'local array in a scope with a variable global' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function update($request, $key)
    {
        $attributes = [];
        global $$key;
        $attributes['password'] = $request->password; // reported
    }
}
PHP],
            'local array from $this->validate() in a controller using ValidatesRequests through its parent, then persisted' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;

class MemberController extends Controller
{
    public function store($request)
    {
        $attributes = $this->validate($request, ['email' => 'required']);
        $attributes['password'] = $request->password;

        return Member::create($attributes); // reported
    }
}
PHP, [
                'app/Http/Controllers/Controller.php' => <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Foundation\Validation\ValidatesRequests;

abstract class Controller
{
    use ValidatesRequests;
}
PHP,
            ]],
            'local array from Validator::make()->validate(), then persisted' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;
use Illuminate\Support\Facades\Validator;

class MemberController
{
    public function store($request)
    {
        $attributes = Validator::make($request->all(), ['email' => 'required'])->validate();
        $attributes['password'] = $request->password;

        return Member::create($attributes); // reported
    }
}
PHP],
            'local array from Validator::make()->validated(), then persisted' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;
use Illuminate\Support\Facades\Validator;

class MemberController
{
    public function store($request)
    {
        $attributes = Validator::make($request->all(), ['email' => 'required'])->validated();
        $attributes['password'] = $request->password;

        return Member::create($attributes); // reported
    }
}
PHP],
            'local array from Arr::only(), then persisted' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;
use Illuminate\Support\Arr;

class MemberController
{
    public function store($request)
    {
        $attributes = Arr::only($request->all(), ['email']);
        $attributes['password'] = $request->password;

        return Member::create($attributes); // reported
    }
}
PHP],
            'local array from Arr::except(), then persisted' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;
use Illuminate\Support\Arr;

class MemberController
{
    public function store($request)
    {
        $attributes = Arr::except($request->all(), ['role']);
        $attributes['password'] = $request->password;

        return Member::create($attributes); // reported
    }
}
PHP],
            'local array from $request->post(), then persisted' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;

class MemberController
{
    public function store($request)
    {
        $attributes = $request->post();
        $attributes['password'] = $request->password;

        return Member::create($attributes); // reported
    }
}
PHP],
            'local array from a form request validated(), then persisted' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Http\Requests\StoreMemberRequest;
use App\Models\Member;

class MemberController
{
    public function store(StoreMemberRequest $input)
    {
        $attributes = $input->validated();
        $attributes['password'] = $input->password;

        return Member::create($attributes); // reported
    }
}
PHP, [
                'app/Http/Requests/StoreMemberRequest.php' => <<<'PHP'
<?php

namespace App\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;

class StoreMemberRequest extends FormRequest
{
}
PHP,
            ]],
            'local array from a form request safe()->only() through a project base, then persisted' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Http\Requests\StoreMemberRequest;
use App\Models\Member;

class MemberController
{
    public function store(StoreMemberRequest $input)
    {
        $attributes = $input->safe()->only(['email']);
        $attributes['password'] = $input->password;

        return Member::create($attributes); // reported
    }
}
PHP, [
                'app/Http/Requests/StoreMemberRequest.php' => <<<'PHP'
<?php

namespace App\Http\Requests;

class StoreMemberRequest extends BaseRequest
{
}
PHP,
                'app/Http/Requests/BaseRequest.php' => <<<'PHP'
<?php

namespace App\Http\Requests;

use Illuminate\Foundation\Http\FormRequest as Base;

abstract class BaseRequest extends Base
{
}
PHP,
            ]],
            'array from a parameter typed as a request-named class that is not a request' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Data\MemberRequest;
use App\Models\Member;

class MemberController
{
    public function store(MemberRequest $input, $request)
    {
        $attributes = $input->validated();
        $attributes['password'] = $request->password; // reported

        return Member::create($attributes); // reported
    }
}
PHP, [
                'app/Data/MemberRequest.php' => <<<'PHP'
<?php

namespace App\Data;

class MemberRequest
{
}
PHP,
            ]],
            'local array captured by a closure that persists it' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;
use Illuminate\Support\Facades\DB;

class MemberController
{
    public function store($request)
    {
        $attributes = [];
        $attributes['password'] = $request->password; // reported

        return DB::transaction(function () use ($attributes) {
            return Member::create($attributes); // reported
        });
    }
}
PHP],
            'local variable checked against a hash and compared' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;

class MemberController
{
    public function confirm(Request $request, $member)
    {
        $password = $request->password;

        return $password === $request->password_confirmation
            && Hash::check($password, $member->password);
    }
}
PHP],
            'local variable used to authenticate' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Auth;

class SessionController
{
    public function store($request)
    {
        $password = $request->input('password');

        return Auth::guard('web')->attempt(['email' => $request->email, 'password' => $password]);
    }
}
PHP],
            'local array persisted inside an arrow function' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;

class MemberController
{
    public function store($request, $teams)
    {
        $attributes = [];
        $attributes['password'] = $request->password; // reported

        return $teams->map(fn ($team) => Member::create($attributes)); // reported
    }
}
PHP],
            'local array in a scope that includes a file' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function store($request)
    {
        $attributes = [];
        $attributes['password'] = $request->password; // reported
        include __DIR__.'/store-member.php';
    }
}
PHP],
            'local array used to reset a password' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Password;

class PasswordResetController
{
    public function store($request)
    {
        $credentials = $request->only('email', 'token');
        $credentials['password'] = $request->password;

        return Password::broker()->reset($credentials, fn ($member, $secret) => $member->save());
    }
}
PHP],
            'local variable holding the raw value, only its hash stored' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;
use Illuminate\Support\Facades\Hash;

class MemberController
{
    public function store($request)
    {
        $password = $request->input('password');
        $attributes = $request->only('name', 'email');
        $attributes['password'] = Hash::make($password);

        return Member::create($attributes);
    }
}
PHP],
            'raw value written to a local array, then persisted' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;

class MemberController
{
    public function store($request)
    {
        $attributes = $request->only('name', 'email');
        $attributes['password'] = $request->password;

        return Member::create($attributes); // reported
    }
}
PHP],
            'raw value written to a local array built by array_merge, then persisted' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;

class MemberController
{
    public function store($request)
    {
        $attributes = array_merge($request->validated(), ['role' => 'member']);
        $attributes['password'] = $request->input('password');

        return Member::create($attributes); // reported
    }
}
PHP],
            'raw value written to an empty local array, then persisted' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;

class MemberController
{
    public function store($request)
    {
        $attributes = [];
        $attributes['email'] = $request->email;
        $attributes['password'] = $request->password;

        return Member::create($attributes); // reported
    }
}
PHP],
            'raw value written to a local array that is never persisted' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Auth;

class SessionController
{
    public function store($request)
    {
        $credentials = $request->only('email');
        $credentials['password'] = $request->input('password');

        return Auth::attempt($credentials);
    }
}
PHP],
            'mutator writing a raw value to the model attributes' => [<<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Member extends Model
{
    public function setPasswordAttribute($password)
    {
        $this->attributes['password'] = $password; // reported
    }
}
PHP],
            'raw value written to an array parameter' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function apply(array $member, $request)
    {
        $member['password'] = $request->password; // reported
    }
}
PHP],
            'raw value assigned to a model property' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;

class MemberController
{
    public function store($request)
    {
        $member = new Member();
        $member->password = $request->password; // reported
    }
}
PHP],
            'local variable holding the raw value passed to create' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;

class MemberController
{
    public function store($request)
    {
        $password = $request->password;

        return Member::create(['email' => $request->email, 'password' => $password]); // reported
    }
}
PHP],
            'local array reassigned from a non-array source before the write' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function update($request, $id)
    {
        $member = $request->only('email');
        $member = $this->members->find($id);
        $member['password'] = $request->password; // reported
    }
}
PHP],
            'raw value written to a local array built from request()->safe(), then persisted' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\Member;

class MemberController
{
    public function store()
    {
        $attributes = request()->safe()->except('role');
        $attributes['password'] = request()->password;

        return Member::create($attributes); // reported
    }
}
PHP],
            'local variable assigned from a single input key before the write' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function update($request)
    {
        $member = $request->input('member');
        $member['password'] = $request->password; // reported
    }
}
PHP],
            'local array overwritten by a foreach before the write' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function update($request, $members)
    {
        $member = [];
        foreach ($members as $member) {
            $member['password'] = $request->password; // reported
        }
    }
}
PHP],
            'captured variable replaced by an array on one branch only' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function update($request, $member)
    {
        $apply = function () use ($member, $request) {
            if ($request->boolean('reset')) {
                $member = [];
            }
            $member['password'] = $request->password; // reported
        };
    }
}
PHP],
            'local array handed by reference to a closure that replaces it' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function update($request)
    {
        $member = [];
        $load = function () use (&$member) {
            $member = $this->members->first();
        };
        $load();
        $member['password'] = $request->password; // reported
    }
}
PHP],
            'local array overwritten by destructuring before the write' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function update($request)
    {
        $member = [];
        [$member] = $this->members->all();
        $member['password'] = $request->password; // reported
    }
}
PHP],
            'local array replaced by a global before the write' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function update($request)
    {
        $member = [];
        global $member;
        $member['password'] = $request->password; // reported
    }
}
PHP],
            'parameter replaced by an array on one branch only' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function update($request, $member)
    {
        if ($request->boolean('reset')) {
            $member = [];
        }
        $member['password'] = $request->password; // reported
    }
}
PHP],
            'local array aliased by reference before the write' => [<<<'PHP'
<?php

namespace App\Http\Controllers;

class MemberController
{
    public function update($request)
    {
        $member = [];
        $member = &$this->member;
        $member['password'] = $request->password; // reported
    }
}
PHP],
        ];
    }

    public function test_ignores_password_with_hash_make(): void
    {
        $code = <<<'PHP'
<?php

class Controller
{
    public function store($request)
    {
        $password = Hash::make($request->password);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Controller.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_skips_vendor_files(): void
    {
        $code = <<<'PHP'
<?php

class SomeClass
{
    public function hash($password)
    {
        return md5($password);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'vendor/package/src/SomeClass.php' => $code,
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['vendor']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    // ==================== AST-based Weak Hash Detection Tests ====================

    public function test_detects_md5_on_credentials_array_password(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function login($request)
    {
        $hash = md5($credentials['password']);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('Weak hashing function md5()', $result);
    }

    public function test_detects_md5_on_request_input_password(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function login($request)
    {
        $hash = md5($request->input('password'));
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('Weak hashing function md5()', $result);
    }

    public function test_detects_sha1_on_request_password_coalesce(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function login($request)
    {
        $hash = sha1($request->password ?? '');
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('Weak hashing function sha1()', $result);
    }

    public function test_detects_plain_text_data_array_password(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function store($request)
    {
        $data['password'] = $request->input('password');
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('plain-text password', $result);
    }

    public function test_detects_plain_text_property_password_storage(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function register($request)
    {
        $user = new \App\Models\User();
        $user->password = $request->password;
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('plain-text password', $result);
    }

    public function test_ignores_property_password_with_hash_make(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function register($request)
    {
        $user = new \App\Models\User();
        $user->password = Hash::make($request->password);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $hasPlainTextIssue = false;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'plain_text_password') {
                $hasPlainTextIssue = true;
                break;
            }
        }
        $this->assertFalse($hasPlainTextIssue, 'Should not flag $user->password when using Hash::make()');
    }

    public function test_ignores_password_assignment_with_bcrypt(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function store($request)
    {
        $password = bcrypt($request->password);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $hasPlainTextIssue = false;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'plain_text_password') {
                $hasPlainTextIssue = true;
                break;
            }
        }
        $this->assertFalse($hasPlainTextIssue, 'Should not flag password assignment when using bcrypt()');
    }

    public function test_ignores_password_assignment_with_hash_driver_make(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Hash;

class AuthController
{
    public function store($request)
    {
        $user->password = Hash::driver('argon2id')->make($request->password);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $hasPlainTextIssue = false;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'plain_text_password') {
                $hasPlainTextIssue = true;
                break;
            }
        }
        $this->assertFalse($hasPlainTextIssue, 'Should not flag $user->password when using Hash::driver()->make()');
    }

    public function test_ignores_password_stored_via_hasher_variable(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Hash;

class AuthController
{
    public function store($request)
    {
        $hasher = Hash::driver('argon2id');
        $user->password = $hasher->make($request->password);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $hasPlainTextIssue = false;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'plain_text_password') {
                $hasPlainTextIssue = true;
                break;
            }
        }
        $this->assertFalse($hasPlainTextIssue, 'Should not flag $user->password when using Hash::driver() variable with ->make()');
    }

    public function test_detects_plain_password_without_hasher_variable(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Hash;

class AuthController
{
    public function store($request)
    {
        $hasher = Hash::driver('argon2id');
        $user->password = $request->password;
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $hasPlainTextIssue = false;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'plain_text_password') {
                $hasPlainTextIssue = true;
                break;
            }
        }
        $this->assertTrue($hasPlainTextIssue, 'Should flag $user->password when raw password is assigned even though a hasher variable exists');
    }

    // ==================== Result Format Tests ====================

    public function test_summary_message_format_singular(): void
    {
        $config = <<<'PHP'
<?php

return [
    'bcrypt' => [
        'rounds' => 10,
    ],
];
PHP;

        $tempDir = $this->createTempDirectory(['config/hashing.php' => $config]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertStringContainsString('1 password security issue', $result->getMessage());
    }

    public function test_summary_message_format_plural(): void
    {
        $config = <<<'PHP'
<?php

return [
    'driver' => 'md5',
    'bcrypt' => [
        'rounds' => 8,
    ],
];
PHP;

        $tempDir = $this->createTempDirectory(['config/hashing.php' => $config]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertStringContainsString('password security issues', $result->getMessage());
    }

    // ==================== Password Policy Tests ====================

    public function test_detects_missing_password_defaults(): void
    {
        $providerCode = <<<'PHP'
<?php

namespace App\Providers;

class AppServiceProvider
{
    public function boot()
    {
        // nothing configured
    }
}
PHP;

        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Auth;

class LoginController
{
    public function login($request)
    {
        Auth::attempt($request->only('email', 'password'));
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Providers/AppServiceProvider.php' => $providerCode,
            'app/Http/Controllers/LoginController.php' => $controller,
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('No Password::defaults()', $result);
    }

    public function test_passes_with_complete_password_defaults(): void
    {
        $providerCode = <<<'PHP'
<?php

namespace App\Providers;

use Illuminate\Validation\Rules\Password;

class AppServiceProvider
{
    public function boot()
    {
        Password::defaults(function () {
            return Password::min(8)
                ->letters()
                ->mixedCase()
                ->numbers()
                ->symbols()
                ->uncompromised();
        });
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Providers/AppServiceProvider.php' => $providerCode,
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_missing_uncompromised_check(): void
    {
        $providerCode = <<<'PHP'
<?php

namespace App\Providers;

use Illuminate\Validation\Rules\Password;

class AppServiceProvider
{
    public function boot()
    {
        Password::defaults(function () {
            return Password::min(8)->mixedCase();
        });
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Providers/AppServiceProvider.php' => $providerCode,
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('breached password', $result);
    }

    public function test_detects_missing_mixed_case(): void
    {
        $providerCode = <<<'PHP'
<?php

namespace App\Providers;

use Illuminate\Validation\Rules\Password;

class AppServiceProvider
{
    public function boot()
    {
        Password::defaults(function () {
            return Password::min(8)->uncompromised();
        });
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Providers/AppServiceProvider.php' => $providerCode,
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('mixed case', $result);
    }

    public function test_detects_weak_password_validation_in_request(): void
    {
        $requestCode = <<<'PHP'
<?php

namespace App\Http\Requests;

class RegisterRequest
{
    public function rules()
    {
        return [
            'email' => 'required|email',
            'password' => 'required|min:4|confirmed',
        ];
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Requests/RegisterRequest.php' => $requestCode,
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('Password validation requires only 4 characters', $result);
    }

    public function test_detects_weak_password_validation_in_controller(): void
    {
        $controllerCode = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function register($request)
    {
        $request->validate([
            'password' => 'required|min:6|confirmed',
        ]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Controllers/AuthController.php' => $controllerCode,
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('Password validation requires only 6 characters', $result);
    }

    // ==================== AST-based Validation Rules Tests ====================

    public function test_detects_weak_password_in_array_rules(): void
    {
        $requestCode = <<<'PHP'
<?php

namespace App\Http\Requests;

class RegisterRequest
{
    public function rules()
    {
        return [
            'password' => ['required', 'min:4', 'confirmed'],
        ];
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Requests/RegisterRequest.php' => $requestCode,
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('Password validation requires only 4 characters', $result);
    }

    public function test_detects_weak_password_min_via_password_rule_object(): void
    {
        $requestCode = <<<'PHP'
<?php

namespace App\Http\Requests;

use Illuminate\Validation\Rules\Password;

class RegisterRequest
{
    public function rules()
    {
        return [
            'password' => Password::min(4)->letters(),
        ];
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Requests/RegisterRequest.php' => $requestCode,
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('Password validation requires only 4 characters', $result);
    }

    public function test_passes_strong_password_rule_object(): void
    {
        $requestCode = <<<'PHP'
<?php

namespace App\Http\Requests;

use Illuminate\Validation\Rules\Password;

class RegisterRequest
{
    public function rules()
    {
        return [
            'password' => Password::min(8)->mixedCase(),
        ];
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Requests/RegisterRequest.php' => $requestCode,
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $hasWeakValidation = false;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'weak_validation_min_length') {
                $hasWeakValidation = true;
                break;
            }
        }
        $this->assertFalse($hasWeakValidation, 'Password::min(8) should not trigger weak validation issue');
    }

    // ==================== Rule::password() Validation Tests ====================

    public function test_detects_weak_min_via_rule_password(): void
    {
        $requestCode = <<<'PHP'
<?php

namespace App\Http\Requests;

use Illuminate\Validation\Rule;

class RegisterRequest
{
    public function rules()
    {
        return [
            'password' => Rule::password()->min(6),
        ];
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Requests/RegisterRequest.php' => $requestCode,
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('Password validation requires only 6 characters', $result);
    }

    public function test_detects_weak_min_via_rule_password_with_chained_methods(): void
    {
        $requestCode = <<<'PHP'
<?php

namespace App\Http\Requests;

use Illuminate\Validation\Rule;

class RegisterRequest
{
    public function rules()
    {
        return [
            'password' => Rule::password()->min(5)->letters()->mixedCase(),
        ];
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Requests/RegisterRequest.php' => $requestCode,
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('Password validation requires only 5 characters', $result);
    }

    public function test_passes_strong_rule_password_min(): void
    {
        $requestCode = <<<'PHP'
<?php

namespace App\Http\Requests;

use Illuminate\Validation\Rule;

class RegisterRequest
{
    public function rules()
    {
        return [
            'password' => Rule::password()->min(8)->letters()->mixedCase(),
        ];
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Requests/RegisterRequest.php' => $requestCode,
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $hasWeakValidation = false;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'weak_validation_min_length') {
                $hasWeakValidation = true;
                break;
            }
        }
        $this->assertFalse($hasWeakValidation, 'Rule::password()->min(8) should not trigger weak validation issue');
    }

    // ==================== Timeout Tests ====================

    public function test_detects_long_password_confirmation_timeout(): void
    {
        $authConfig = <<<'PHP'
<?php

return [
    'defaults' => [
        'guard' => 'web',
    ],
    'password_timeout' => 14400,
];
PHP;

        $tempDir = $this->createTempDirectory([
            'config/auth.php' => $authConfig,
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('Password confirmation timeout', $result);
    }

    public function test_passes_with_short_password_confirmation_timeout(): void
    {
        $authConfig = <<<'PHP'
<?php

return [
    'password_timeout' => 3600,
];
PHP;

        $tempDir = $this->createTempDirectory([
            'config/auth.php' => $authConfig,
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $hasTimeoutIssue = false;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'long_password_confirmation_timeout') {
                $hasTimeoutIssue = true;
                break;
            }
        }
        $this->assertFalse($hasTimeoutIssue);
    }

    public function test_timeout_issue_includes_human_readable_duration(): void
    {
        $authConfig = <<<'PHP'
<?php

return [
    'password_timeout' => 14400,
];
PHP;

        $tempDir = $this->createTempDirectory([
            'config/auth.php' => $authConfig,
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('4h', $result);
    }

    public function test_does_not_flag_laravel_default_timeout(): void
    {
        $authConfig = <<<'PHP'
<?php

return [
    'password_timeout' => 10800,
];
PHP;

        $tempDir = $this->createTempDirectory([
            'config/auth.php' => $authConfig,
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $hasTimeoutIssue = false;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'long_password_confirmation_timeout') {
                $hasTimeoutIssue = true;
                break;
            }
        }
        $this->assertFalse($hasTimeoutIssue, 'Should not flag Laravel default timeout of 10800 (3h)');
    }

    public function test_timeout_threshold_is_configurable(): void
    {
        $authConfig = <<<'PHP'
<?php

return [
    'password_timeout' => 7200,
];
PHP;

        $tempDir = $this->createTempDirectory([
            'config/auth.php' => $authConfig,
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        config()->set('shieldci.analyzers.security.password-security.password_confirmation_max_timeout', 3600);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('Password confirmation timeout', $result);
    }

    // ==================== Password::defaults() AST Tests ====================

    public function test_detects_password_defaults_with_arrow_function(): void
    {
        $providerCode = <<<'PHP'
<?php

namespace App\Providers;

use Illuminate\Validation\Rules\Password;

class AppServiceProvider
{
    public function boot()
    {
        Password::defaults(fn () => Password::min(8)->mixedCase()->uncompromised());
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Providers/AppServiceProvider.php' => $providerCode,
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    // ==================== False Positive Regression Tests ====================

    public function test_fp1_ignores_md5_on_password_prefixed_variables(): void
    {
        $code = <<<'PHP'
<?php

class AuthService
{
    public function resetToken($passwordResetToken)
    {
        return md5($passwordResetToken);
    }

    public function fieldHash($passwordField)
    {
        return sha1($passwordField);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/AuthService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $hasWeakHashIssue = false;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'weak_hash_function') {
                $hasWeakHashIssue = true;
                break;
            }
        }
        $this->assertFalse($hasWeakHashIssue, 'Should not flag md5/sha1 on $passwordResetToken or $passwordField');
    }

    public function test_fp1_still_detects_md5_on_exact_password_variable(): void
    {
        $code = <<<'PHP'
<?php

class AuthController
{
    public function register($request)
    {
        $hash = md5($password);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('Weak hashing function', $result);
    }

    public function test_fp2_detects_eloquent_property_password_assignment(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class UserController
{
    public function store($request)
    {
        $user->password = $request->password;
        $user->save();
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/UserController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('plain-text password', $result);
    }

    public function test_fp3_detects_password_defaults_in_bootstrap_app(): void
    {
        $bootstrapApp = <<<'PHP'
<?php

use Illuminate\Foundation\Application;
use Illuminate\Validation\Rules\Password;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting()
    ->booting(function () {
        Password::defaults(function () {
            return Password::min(8)
                ->mixedCase()
                ->uncompromised();
        });
    })
    ->create();
PHP;

        $tempDir = $this->createTempDirectory([
            'bootstrap/app.php' => $bootstrapApp,
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $hasMissingDefaults = false;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'missing_password_defaults') {
                $hasMissingDefaults = true;
                break;
            }
        }
        $this->assertFalse($hasMissingDefaults, 'Should detect Password::defaults() in bootstrap/app.php');
    }

    public function test_fp3_detects_password_defaults_in_custom_provider(): void
    {
        $providerCode = <<<'PHP'
<?php

namespace App\Providers;

use Illuminate\Validation\Rules\Password;

class SecurityServiceProvider
{
    public function boot()
    {
        Password::defaults(function () {
            return Password::min(10)->mixedCase()->uncompromised();
        });
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Providers/SecurityServiceProvider.php' => $providerCode,
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $hasMissingDefaults = false;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'missing_password_defaults') {
                $hasMissingDefaults = true;
                break;
            }
        }
        $this->assertFalse($hasMissingDefaults, 'Should detect Password::defaults() in custom provider');
    }

    public function test_fp4_ignores_weak_hash_in_block_comment(): void
    {
        $code = <<<'PHP'
<?php

class SecureController
{
    public function hash($password)
    {
        $result = /* md5($password) */ Hash::make($password);
        return $result;
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/SecureController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $hasWeakHashIssue = false;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'weak_hash_function') {
                $hasWeakHashIssue = true;
                break;
            }
        }
        $this->assertFalse($hasWeakHashIssue, 'Should not flag md5() inside block comments');
    }

    public function test_fp6_password_min_outside_defaults_does_not_affect_check(): void
    {
        $providerCode = <<<'PHP'
<?php

namespace App\Providers;

use Illuminate\Validation\Rules\Password;

class AppServiceProvider
{
    public function boot()
    {
        Password::defaults(function () {
            return Password::min(12)->mixedCase()->uncompromised();
        });
    }

    public function someValidation()
    {
        return Password::min(4);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Providers/AppServiceProvider.php' => $providerCode,
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $hasMinLengthIssue = false;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'weak_password_min_length') {
                $hasMinLengthIssue = true;
                break;
            }
        }
        $this->assertFalse($hasMinLengthIssue, 'Password::min(4) outside defaults should not override min(12) inside defaults');
    }

    public function test_fp7_ignores_seeders_and_factories(): void
    {
        $seederCode = <<<'PHP'
<?php

class UserSeeder
{
    public function run()
    {
        $hash = md5($password);
    }
}
PHP;

        $factoryCode = <<<'PHP'
<?php

class UserFactory
{
    public function definition()
    {
        $hash = md5($password);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'database/seeders/UserSeeder.php' => $seederCode,
            'database/factories/UserFactory.php' => $factoryCode,
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['database']);

        $result = $analyzer->analyze();

        $hasWeakHashIssue = false;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'weak_hash_function') {
                $hasWeakHashIssue = true;
                break;
            }
        }
        $this->assertFalse($hasWeakHashIssue, 'Should not scan database/seeders/ or database/factories/');
    }

    // ==================== password_hash() Algorithm Tests ====================

    public function test_detects_password_hash_with_integer_literal_algorithm(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function register($request)
    {
        $hash = password_hash($password, 4);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('potentially weak or unknown algorithm', $result);
    }

    public function test_detects_password_hash_with_variable_algorithm(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function register($request)
    {
        $hash = password_hash($password, $algo);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('potentially weak or unknown algorithm', $result);
    }

    public function test_detects_password_hash_with_unknown_constant(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function register($request)
    {
        $hash = password_hash($password, PASSWORD_MD5);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('potentially weak or unknown algorithm', $result);
    }

    public function test_passes_password_hash_with_password_default(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function register($request)
    {
        $hash = password_hash($password, PASSWORD_DEFAULT);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $hasWeakAlgoIssue = false;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'weak_password_hash_algorithm') {
                $hasWeakAlgoIssue = true;
                break;
            }
        }
        $this->assertFalse($hasWeakAlgoIssue, 'PASSWORD_DEFAULT should be considered safe');
    }

    public function test_passes_password_hash_with_password_bcrypt(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function register($request)
    {
        $hash = password_hash($password, PASSWORD_BCRYPT);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $hasWeakAlgoIssue = false;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'weak_password_hash_algorithm') {
                $hasWeakAlgoIssue = true;
                break;
            }
        }
        $this->assertFalse($hasWeakAlgoIssue, 'PASSWORD_BCRYPT should be considered safe');
    }

    public function test_passes_password_hash_with_argon2id(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function register($request)
    {
        $hash = password_hash($password, PASSWORD_ARGON2ID);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $hasWeakAlgoIssue = false;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'weak_password_hash_algorithm') {
                $hasWeakAlgoIssue = true;
                break;
            }
        }
        $this->assertFalse($hasWeakAlgoIssue, 'PASSWORD_ARGON2ID should be considered safe');
    }

    public function test_passes_password_hash_with_no_second_argument(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function register($request)
    {
        $hash = password_hash($password);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $hasWeakAlgoIssue = false;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'weak_password_hash_algorithm') {
                $hasWeakAlgoIssue = true;
                break;
            }
        }
        $this->assertFalse($hasWeakAlgoIssue, 'password_hash() with no second arg defaults to PASSWORD_DEFAULT which is safe');
    }

    public function test_ignores_password_hash_on_non_password_argument(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function register($request)
    {
        $hash = password_hash($token, 0);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $hasWeakAlgoIssue = false;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'weak_password_hash_algorithm') {
                $hasWeakAlgoIssue = true;
                break;
            }
        }
        $this->assertFalse($hasWeakAlgoIssue, 'Should not flag password_hash() when first arg is not password-related');
    }

    public function test_password_hash_weak_algorithm_has_critical_severity(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function register($request)
    {
        $hash = password_hash($password, $algo);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $algoIssue = null;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'weak_password_hash_algorithm') {
                $algoIssue = $issue;
                break;
            }
        }
        $this->assertNotNull($algoIssue);
        $this->assertEquals(Severity::Critical, $algoIssue->severity);
    }

    // ==================== password_hash() Options Validation Tests ====================

    public function test_detects_password_hash_with_weak_bcrypt_cost(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function register($request)
    {
        $hash = password_hash($password, PASSWORD_BCRYPT, ['cost' => 4]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('bcrypt cost (4)', $result);
    }

    public function test_passes_password_hash_with_strong_bcrypt_cost(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function register($request)
    {
        $hash = password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $hasCostIssue = false;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'weak_password_hash_bcrypt_cost') {
                $hasCostIssue = true;
                break;
            }
        }
        $this->assertFalse($hasCostIssue, 'cost=12 should not trigger weak bcrypt cost issue');
    }

    public function test_detects_password_default_with_explicit_options(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function register($request)
    {
        $hash = password_hash($password, PASSWORD_DEFAULT, ['cost' => 8]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('PASSWORD_DEFAULT', $result);

        // Verify it's an info-level issue, not a bcrypt cost issue
        $defaultIssue = null;
        foreach ($result->getIssues() as $issue) {
            if (str_contains($issue->message, 'PASSWORD_DEFAULT')) {
                $defaultIssue = $issue;
                break;
            }
        }
        $this->assertNotNull($defaultIssue);
        $this->assertSame(Severity::Info, $defaultIssue->severity);
        $this->assertSame('password_default_with_options', $defaultIssue->metadata['issue_type']);

        // Ensure no bcrypt cost issue is emitted (the key behavioral change)
        foreach ($result->getIssues() as $issue) {
            $this->assertStringNotContainsString('bcrypt cost', $issue->message);
        }
    }

    public function test_detects_password_hash_argon2id_with_weak_memory_cost(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function register($request)
    {
        $hash = password_hash($password, PASSWORD_ARGON2ID, ['memory_cost' => 1024]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('argon2 memory_cost (1024 KB)', $result);
    }

    public function test_detects_password_hash_argon2id_with_weak_time_cost(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function register($request)
    {
        $hash = password_hash($password, PASSWORD_ARGON2ID, ['time_cost' => 1]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $timeIssue = null;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'weak_password_hash_argon2_time') {
                $timeIssue = $issue;
                break;
            }
        }
        $this->assertNotNull($timeIssue);
        $this->assertEquals(Severity::Medium, $timeIssue->severity);
    }

    public function test_passes_password_hash_argon2id_with_strong_options(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function register($request)
    {
        $hash = password_hash($password, PASSWORD_ARGON2ID, ['memory_cost' => 65536, 'time_cost' => 2, 'threads' => 2]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $hasArgonOptionIssue = false;
        foreach ($result->getIssues() as $issue) {
            $type = $issue->metadata['issue_type'] ?? '';
            if (in_array($type, ['weak_password_hash_argon2_memory', 'weak_password_hash_argon2_time', 'weak_password_hash_argon2_threads'], true)) {
                $hasArgonOptionIssue = true;
                break;
            }
        }
        $this->assertFalse($hasArgonOptionIssue, 'Strong argon2 options should not trigger any issues');
    }

    public function test_ignores_password_hash_options_with_variable_cost(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function register($request)
    {
        $hash = password_hash($password, PASSWORD_BCRYPT, ['cost' => $cost]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $hasCostIssue = false;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'weak_password_hash_bcrypt_cost') {
                $hasCostIssue = true;
                break;
            }
        }
        $this->assertFalse($hasCostIssue, 'Variable cost should be skipped (cannot evaluate at static analysis time)');
    }

    public function test_password_hash_bcrypt_cost_severity_is_critical(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function register($request)
    {
        $hash = password_hash($password, PASSWORD_BCRYPT, ['cost' => 4]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $costIssue = null;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'weak_password_hash_bcrypt_cost') {
                $costIssue = $issue;
                break;
            }
        }
        $this->assertNotNull($costIssue);
        $this->assertEquals(Severity::Critical, $costIssue->severity);
    }

    // ==================== Unknown password_hash Options Key Tests ====================

    public function test_detects_unknown_keys_in_bcrypt_options(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function register($request)
    {
        $hash = password_hash($password, PASSWORD_BCRYPT, ['cost' => 12, 'foo' => 123]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $unknownIssue = null;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'unknown_password_hash_options') {
                $unknownIssue = $issue;
                break;
            }
        }
        $this->assertNotNull($unknownIssue, 'Should detect unknown key "foo" in bcrypt options');
        $this->assertEquals(Severity::Info, $unknownIssue->severity);
        $this->assertEquals(['foo'], $unknownIssue->metadata['unknown_keys']);
        $this->assertStringContainsString('foo', $unknownIssue->message);
    }

    public function test_detects_unknown_keys_in_argon2id_options(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function register($request)
    {
        $hash = password_hash($password, PASSWORD_ARGON2ID, ['memory_cost' => 65536, 'unknown_opt' => 99]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $unknownIssue = null;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'unknown_password_hash_options') {
                $unknownIssue = $issue;
                break;
            }
        }
        $this->assertNotNull($unknownIssue, 'Should detect unknown key "unknown_opt" in argon2id options');
        $this->assertEquals(Severity::Info, $unknownIssue->severity);
        $this->assertEquals(['unknown_opt'], $unknownIssue->metadata['unknown_keys']);
    }

    public function test_no_warning_for_valid_bcrypt_options(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function register($request)
    {
        $hash = password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $unknownKeyIssues = array_filter(
            $result->getIssues(),
            fn ($issue) => ($issue->metadata['issue_type'] ?? null) === 'unknown_password_hash_options'
        );
        $this->assertEmpty($unknownKeyIssues, 'Valid bcrypt options should not trigger unknown key warning');
    }

    public function test_no_warning_for_valid_argon2id_options(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function register($request)
    {
        $hash = password_hash($password, PASSWORD_ARGON2ID, ['memory_cost' => 65536, 'time_cost' => 4, 'threads' => 2]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $unknownKeyIssues = array_filter(
            $result->getIssues(),
            fn ($issue) => ($issue->metadata['issue_type'] ?? null) === 'unknown_password_hash_options'
        );
        $this->assertEmpty($unknownKeyIssues, 'Valid argon2id options should not trigger unknown key warning');
    }

    public function test_detects_bcrypt_key_as_unknown_in_argon_options(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function register($request)
    {
        $hash = password_hash($password, PASSWORD_ARGON2ID, ['memory_cost' => 65536, 'cost' => 12]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $unknownIssue = null;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'unknown_password_hash_options') {
                $unknownIssue = $issue;
                break;
            }
        }
        $this->assertNotNull($unknownIssue, 'Bcrypt "cost" key should be flagged as unknown for ARGON2ID');
        $this->assertEquals(['cost'], $unknownIssue->metadata['unknown_keys']);
    }

    public function test_detects_unknown_keys_with_non_integer_values(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function register($request)
    {
        $hash = password_hash($password, PASSWORD_BCRYPT, ['cost' => 12, 'salt' => 'mysalt']);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $unknownIssue = null;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'unknown_password_hash_options') {
                $unknownIssue = $issue;
                break;
            }
        }
        $this->assertNotNull($unknownIssue, 'String-valued "salt" key should be detected as unknown even though value-validation skips non-integers');
        $this->assertEquals(['salt'], $unknownIssue->metadata['unknown_keys']);
    }

    // ==================== Password::defaults() Per-Call AND-Reduction Tests ====================

    public function test_detects_weak_defaults_masked_by_strong_provider(): void
    {
        $strongProvider = <<<'PHP'
<?php

namespace App\Providers;

use Illuminate\Validation\Rules\Password;

class AppServiceProvider
{
    public function boot()
    {
        Password::defaults(function () {
            return Password::min(8)->mixedCase()->uncompromised();
        });
    }
}
PHP;

        $weakProvider = <<<'PHP'
<?php

namespace App\Providers;

use Illuminate\Validation\Rules\Password;

class AuthServiceProvider
{
    public function boot()
    {
        Password::defaults(function () {
            return Password::min(8);
        });
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Providers/AppServiceProvider.php' => $strongProvider,
            'app/Providers/AuthServiceProvider.php' => $weakProvider,
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('mixed case', $result);
        $this->assertHasIssueContaining('breached password', $result);
    }

    public function test_passes_when_all_defaults_calls_are_strong(): void
    {
        $providerA = <<<'PHP'
<?php

namespace App\Providers;

use Illuminate\Validation\Rules\Password;

class AppServiceProvider
{
    public function boot()
    {
        Password::defaults(function () {
            return Password::min(8)->mixedCase()->uncompromised();
        });
    }
}
PHP;

        $providerB = <<<'PHP'
<?php

namespace App\Providers;

use Illuminate\Validation\Rules\Password;

class AuthServiceProvider
{
    public function boot()
    {
        Password::defaults(function () {
            return Password::min(10)->mixedCase()->uncompromised();
        });
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Providers/AppServiceProvider.php' => $providerA,
            'app/Providers/AuthServiceProvider.php' => $providerB,
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_two_defaults_in_same_file_one_weak(): void
    {
        $providerCode = <<<'PHP'
<?php

namespace App\Providers;

use Illuminate\Validation\Rules\Password;

class AppServiceProvider
{
    public function boot()
    {
        Password::defaults(function () {
            return Password::min(8)->mixedCase()->uncompromised();
        });

        Password::defaults(function () {
            return Password::min(8);
        });
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Providers/AppServiceProvider.php' => $providerCode,
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('mixed case', $result);
        $this->assertHasIssueContaining('breached password', $result);
    }

    public function test_weak_defaults_in_bootstrap_masked_by_provider(): void
    {
        $weakBootstrap = <<<'PHP'
<?php

use Illuminate\Foundation\Application;
use Illuminate\Validation\Rules\Password;

return Application::configure(basePath: dirname(__DIR__))
    ->booting(function () {
        Password::defaults(function () {
            return Password::min(8);
        });
    })
    ->create();
PHP;

        $strongProvider = <<<'PHP'
<?php

namespace App\Providers;

use Illuminate\Validation\Rules\Password;

class AppServiceProvider
{
    public function boot()
    {
        Password::defaults(function () {
            return Password::min(8)->mixedCase()->uncompromised();
        });
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'bootstrap/app.php' => $weakBootstrap,
            'app/Providers/AppServiceProvider.php' => $strongProvider,
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('mixed case', $result);
        $this->assertHasIssueContaining('breached password', $result);
    }

    // ==================== Password Rehash Detection Tests ====================

    public function test_passes_rehash_when_rehash_on_login_is_true(): void
    {
        $hashingConfig = <<<'PHP'
<?php

return [
    'driver' => 'bcrypt',
    'bcrypt' => ['rounds' => 12],
    'rehash_on_login' => true,
];
PHP;

        $loginController = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Auth;

class LoginController
{
    public function login($request)
    {
        Auth::attempt($request->only('email', 'password'));
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'config/hashing.php' => $hashingConfig,
            'app/Http/Controllers/LoginController.php' => $loginController,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $hasRehashIssue = false;
        foreach ($result->getIssues() as $issue) {
            $type = $issue->metadata['issue_type'] ?? '';
            if (in_array($type, ['rehash_on_login_disabled', 'missing_password_rehash'], true)) {
                $hasRehashIssue = true;
                break;
            }
        }
        $this->assertFalse($hasRehashIssue, 'rehash_on_login=true should not trigger rehash issues');
    }

    public function test_detects_rehash_on_login_disabled(): void
    {
        $hashingConfig = <<<'PHP'
<?php

return [
    'driver' => 'bcrypt',
    'bcrypt' => ['rounds' => 12],
    'rehash_on_login' => false,
];
PHP;

        $loginController = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Auth;

class LoginController
{
    public function login($request)
    {
        Auth::attempt($request->only('email', 'password'));
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'config/hashing.php' => $hashingConfig,
            'app/Http/Controllers/LoginController.php' => $loginController,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('rehash_on_login is false', $result);
    }

    public function test_no_rehash_issue_when_rehash_on_login_false_but_no_auth(): void
    {
        $hashingConfig = <<<'PHP'
<?php

return [
    'driver' => 'bcrypt',
    'bcrypt' => ['rounds' => 12],
    'rehash_on_login' => false,
];
PHP;

        $serviceCode = <<<'PHP'
<?php

namespace App\Services;

class UserService
{
    public function doSomething()
    {
        return 'no auth here';
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'config/hashing.php' => $hashingConfig,
            'app/Services/UserService.php' => $serviceCode,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $hasRehashIssue = false;
        foreach ($result->getIssues() as $issue) {
            $type = $issue->metadata['issue_type'] ?? '';
            if (in_array($type, ['rehash_on_login_disabled', 'missing_password_rehash'], true)) {
                $hasRehashIssue = true;
                break;
            }
        }
        $this->assertFalse($hasRehashIssue, 'No auth code means no rehash issue should be flagged');
    }

    public function test_detects_missing_rehash_when_auth_attempt_exists(): void
    {
        $hashingConfig = <<<'PHP'
<?php

return [
    'driver' => 'bcrypt',
    'bcrypt' => ['rounds' => 12],
];
PHP;

        $loginController = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Auth;

class LoginController
{
    public function login($request)
    {
        Auth::attempt($request->only('email', 'password'));
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'config/hashing.php' => $hashingConfig,
            'app/Http/Controllers/LoginController.php' => $loginController,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // On Laravel 11+, rehash_on_login defaults to true and Auth::attempt() rehashes
        // automatically, so an unset config should not be flagged. On Laravel 9/10 there is
        // no auto-rehash, so the missing-rehash issue remains legitimate.
        if (version_compare(app()->version(), '11.0.0', '>=')) {
            $this->assertNoRehashIssue($result);
        } else {
            $this->assertHasIssueContaining('never rehashes passwords', $result);
        }
    }

    public function test_no_missing_rehash_when_hashing_config_unpublished_on_laravel_11(): void
    {
        if (version_compare(app()->version(), '11.0.0', '<')) {
            $this->markTestSkipped('Running on Laravel '.app()->version().' — rehash-on-login is not automatic before Laravel 11.');
        }

        // Reproduces the real-world false positive: a Laravel 11+ app with an Auth::attempt()
        // login flow and no published config/hashing.php. rehash_on_login defaults to true, so
        // Auth::attempt() rehashes automatically and the analyzer must not flag it.
        $loginController = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Auth;

class LoginController
{
    public function login($request)
    {
        Auth::attempt($request->only('email', 'password'));
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Controllers/LoginController.php' => $loginController,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertNoRehashIssue($result);
    }

    public function test_passes_when_hash_needs_rehash_is_present(): void
    {
        $hashingConfig = <<<'PHP'
<?php

return [
    'driver' => 'bcrypt',
    'bcrypt' => ['rounds' => 12],
];
PHP;

        $loginController = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Hash;

class LoginController
{
    public function login($request)
    {
        if (Auth::attempt($request->only('email', 'password'))) {
            if (Hash::needsRehash($request->user()->password)) {
                $request->user()->update(['password' => Hash::make($request->password)]);
            }
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'config/hashing.php' => $hashingConfig,
            'app/Http/Controllers/LoginController.php' => $loginController,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $hasRehashIssue = false;
        foreach ($result->getIssues() as $issue) {
            $type = $issue->metadata['issue_type'] ?? '';
            if (in_array($type, ['rehash_on_login_disabled', 'missing_password_rehash'], true)) {
                $hasRehashIssue = true;
                break;
            }
        }
        $this->assertFalse($hasRehashIssue, 'Hash::needsRehash() present should not trigger rehash issue');
    }

    public function test_passes_when_password_needs_rehash_is_present(): void
    {
        $hashingConfig = <<<'PHP'
<?php

return [
    'driver' => 'bcrypt',
    'bcrypt' => ['rounds' => 12],
];
PHP;

        $loginController = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Auth;

class LoginController
{
    public function login($request)
    {
        if (Auth::attempt($request->only('email', 'password'))) {
            if (password_needs_rehash($request->user()->password, PASSWORD_DEFAULT)) {
                $request->user()->update(['password' => password_hash($request->password, PASSWORD_DEFAULT)]);
            }
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'config/hashing.php' => $hashingConfig,
            'app/Http/Controllers/LoginController.php' => $loginController,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $hasRehashIssue = false;
        foreach ($result->getIssues() as $issue) {
            $type = $issue->metadata['issue_type'] ?? '';
            if (in_array($type, ['rehash_on_login_disabled', 'missing_password_rehash'], true)) {
                $hasRehashIssue = true;
                break;
            }
        }
        $this->assertFalse($hasRehashIssue, 'password_needs_rehash() present should not trigger rehash issue');
    }

    public function test_no_rehash_issue_when_no_auth_attempt(): void
    {
        $hashingConfig = <<<'PHP'
<?php

return [
    'driver' => 'bcrypt',
    'bcrypt' => ['rounds' => 12],
];
PHP;

        $apiController = <<<'PHP'
<?php

namespace App\Http\Controllers;

class ApiController
{
    public function index()
    {
        return response()->json(['status' => 'ok']);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'config/hashing.php' => $hashingConfig,
            'app/Http/Controllers/ApiController.php' => $apiController,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $hasRehashIssue = false;
        foreach ($result->getIssues() as $issue) {
            $type = $issue->metadata['issue_type'] ?? '';
            if (in_array($type, ['rehash_on_login_disabled', 'missing_password_rehash'], true)) {
                $hasRehashIssue = true;
                break;
            }
        }
        $this->assertFalse($hasRehashIssue, 'No Auth::attempt() means no rehash issue');
    }

    public function test_detects_missing_rehash_with_auth_helper_attempt(): void
    {
        $hashingConfig = <<<'PHP'
<?php

return [
    'driver' => 'bcrypt',
    'bcrypt' => ['rounds' => 12],
];
PHP;

        $loginController = <<<'PHP'
<?php

namespace App\Http\Controllers;

class LoginController
{
    public function login($request)
    {
        auth()->attempt($request->only('email', 'password'));
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'config/hashing.php' => $hashingConfig,
            'app/Http/Controllers/LoginController.php' => $loginController,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        if (version_compare(app()->version(), '11.0.0', '>=')) {
            $this->assertNoRehashIssue($result);
        } else {
            $this->assertHasIssueContaining('never rehashes passwords', $result);
        }
    }

    public function test_no_rehash_issue_when_only_auth_login(): void
    {
        $hashingConfig = <<<'PHP'
<?php

return [
    'driver' => 'bcrypt',
    'bcrypt' => ['rounds' => 12],
];
PHP;

        $loginController = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Auth;

class LoginController
{
    public function login($user)
    {
        Auth::login($user);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'config/hashing.php' => $hashingConfig,
            'app/Http/Controllers/LoginController.php' => $loginController,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertNoRehashIssue($result);
    }

    public function test_no_rehash_issue_when_only_auth_login_using_id(): void
    {
        $hashingConfig = <<<'PHP'
<?php

return [
    'driver' => 'bcrypt',
    'bcrypt' => ['rounds' => 12],
];
PHP;

        $loginController = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Auth;

class LoginController
{
    public function login($id)
    {
        Auth::loginUsingId($id);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'config/hashing.php' => $hashingConfig,
            'app/Http/Controllers/LoginController.php' => $loginController,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertNoRehashIssue($result);
    }

    public function test_no_rehash_issue_when_only_auth_helper_login(): void
    {
        $hashingConfig = <<<'PHP'
<?php

return [
    'driver' => 'bcrypt',
    'bcrypt' => ['rounds' => 12],
];
PHP;

        $loginController = <<<'PHP'
<?php

namespace App\Http\Controllers;

class LoginController
{
    public function login($user)
    {
        auth()->login($user);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'config/hashing.php' => $hashingConfig,
            'app/Http/Controllers/LoginController.php' => $loginController,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertNoRehashIssue($result);
    }

    public function test_detects_missing_rehash_with_fortify_authenticate_using(): void
    {
        $hashingConfig = <<<'PHP'
<?php

return [
    'driver' => 'bcrypt',
    'bcrypt' => ['rounds' => 12],
];
PHP;

        $fortifyProvider = <<<'PHP'
<?php

namespace App\Providers;

use Laravel\Fortify\Fortify;

class FortifyServiceProvider
{
    public function boot()
    {
        Fortify::authenticateUsing(function ($request) {
            return null;
        });
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'config/hashing.php' => $hashingConfig,
            'app/Providers/FortifyServiceProvider.php' => $fortifyProvider,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        if (version_compare(app()->version(), '11.0.0', '>=')) {
            $this->assertNoRehashIssue($result);
        } else {
            $this->assertHasIssueContaining('never rehashes passwords', $result);
        }
    }

    public function test_no_rehash_issue_when_auth_login_with_hash_needs_rehash(): void
    {
        $hashingConfig = <<<'PHP'
<?php

return [
    'driver' => 'bcrypt',
    'bcrypt' => ['rounds' => 12],
];
PHP;

        $loginController = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Hash;

class LoginController
{
    public function login($user)
    {
        Auth::login($user);
        if (Hash::needsRehash($user->password)) {
            $user->update(['password' => Hash::make('secret')]);
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'config/hashing.php' => $hashingConfig,
            'app/Http/Controllers/LoginController.php' => $loginController,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertNoRehashIssue($result);
    }

    public function test_passes_when_hasher_variable_needs_rehash(): void
    {
        $hashingConfig = <<<'PHP'
<?php

return [
    'driver' => 'bcrypt',
    'bcrypt' => ['rounds' => 12],
];
PHP;

        $loginController = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Auth;

class LoginController
{
    public function login($request, $hasher)
    {
        if (Auth::attempt($request->only('email', 'password'))) {
            if ($hasher->needsRehash($request->user()->password)) {
                $request->user()->update(['password' => $hasher->make($request->password)]);
            }
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'config/hashing.php' => $hashingConfig,
            'app/Http/Controllers/LoginController.php' => $loginController,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $hasRehashIssue = false;
        foreach ($result->getIssues() as $issue) {
            $type = $issue->metadata['issue_type'] ?? '';
            if (in_array($type, ['rehash_on_login_disabled', 'missing_password_rehash'], true)) {
                $hasRehashIssue = true;
                break;
            }
        }
        $this->assertFalse($hasRehashIssue, '$hasher->needsRehash() should be recognized as a valid rehash call');
    }

    public function test_ignores_needs_rehash_on_non_hash_variable(): void
    {
        $hashingConfig = <<<'PHP'
<?php

return [
    'driver' => 'bcrypt',
    'bcrypt' => ['rounds' => 12],
];
PHP;

        $loginController = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Auth;

class LoginController
{
    public function login($request, $cache)
    {
        if (Auth::attempt($request->only('email', 'password'))) {
            if ($cache->needsRehash($request->user()->password)) {
                $request->user()->update(['password' => 'rehashed']);
            }
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'config/hashing.php' => $hashingConfig,
            'app/Http/Controllers/LoginController.php' => $loginController,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // $cache->needsRehash() is not a recognized hasher, so on Laravel 9/10 the missing-rehash
        // issue is still flagged. On Laravel 11+, the unset config is treated as default-enabled.
        if (version_compare(app()->version(), '11.0.0', '>=')) {
            $this->assertNoRehashIssue($result);
        } else {
            $this->assertHasIssueContaining('never rehashes passwords', $result);
        }
    }

    // ==================== Validated Array Password Detection (Bug 1 Verification) ====================

    public function test_detects_validated_array_password_as_plaintext(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function store($request)
    {
        $data['password'] = $request->validated()['password'];
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('plain-text password', $result);
    }

    // ==================== Taint Tracking Tests ====================

    public function test_detects_tainted_variable_in_property_assignment(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function store($request, $user)
    {
        $pw = $request->password;
        $user->password = $pw;
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasPlainTextPasswordIssue($result);
    }

    public function test_does_not_flag_tainted_variable_when_hashed(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Hash;

class AuthController
{
    public function store($request, $user)
    {
        $pw = Hash::make($request->password);
        $user->password = $pw;
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertNoPlainTextPasswordIssue($result);
    }

    public function test_detects_tainted_variable_in_inline_array_create(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function store($request)
    {
        $pw = $request->password;
        \App\Models\User::create(['email' => $request->email, 'password' => $pw]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasPlainTextPasswordIssue($result);
    }

    public function test_detects_tainted_variable_in_indirect_array_create(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function store($request)
    {
        $pw = $request->password;
        $data = ['email' => $request->email, 'password' => $pw];
        \App\Models\User::create($data);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasPlainTextPasswordIssue($result);
    }

    public function test_detects_tainted_variable_from_request_input(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function store($request, $user)
    {
        $pass = $request->input('password');
        $user->password = $pass;
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasPlainTextPasswordIssue($result);
    }

    public function test_detects_tainted_variable_from_array_access(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function store($data, $user)
    {
        $pw = $data['password'];
        $user->password = $pw;
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasPlainTextPasswordIssue($result);
    }

    // ==================== hash() Function Weak Algorithm Detection (Bug 3) ====================

    public function test_detects_hash_sha256_for_password(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function register($request)
    {
        $hash = hash('sha256', $request->password);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $hashIssue = null;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'weak_hash_function'
                && isset($issue->metadata['algorithm']) && $issue->metadata['algorithm'] === 'sha256') {
                $hashIssue = $issue;
                break;
            }
        }
        $this->assertNotNull($hashIssue, "Should detect hash('sha256', \$request->password) as weak hashing");
        $this->assertEquals(Severity::Critical, $hashIssue->severity);
        $this->assertEquals('hash', $hashIssue->metadata['function']);
    }

    public function test_detects_hash_md5_for_password(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function register($request)
    {
        $hash = hash('md5', $password);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $hashIssue = null;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'weak_hash_function'
                && isset($issue->metadata['algorithm']) && $issue->metadata['algorithm'] === 'md5') {
                $hashIssue = $issue;
                break;
            }
        }
        $this->assertNotNull($hashIssue, "Should detect hash('md5', \$password) as weak hashing");
        $this->assertEquals(Severity::Critical, $hashIssue->severity);
        $this->assertEquals('hash', $hashIssue->metadata['function']);
    }

    public function test_ignores_hash_with_non_password_argument(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function register($request)
    {
        $hash = hash('sha256', $someData);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $hasWeakHashIssue = false;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'weak_hash_function') {
                $hasWeakHashIssue = true;
                break;
            }
        }
        $this->assertFalse($hasWeakHashIssue, 'Should not flag hash() when second argument is not password-related');
    }

    // ==================== Hashed Value Wrapping Tests ====================

    public function test_ignores_password_with_trim_wrapping_hash_make(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Hash;

class UserController
{
    public function store($request)
    {
        $user->password = trim(Hash::make($request->password));
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/UserController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertNoPlainTextPasswordIssue($result);
    }

    public function test_ignores_password_with_strtolower_wrapping_hash_make(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Hash;

class UserController
{
    public function store($request)
    {
        $user->password = strtolower(Hash::make($request->password));
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/UserController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertNoPlainTextPasswordIssue($result);
    }

    public function test_ignores_password_with_string_cast_wrapping_hash_make(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Hash;

class UserController
{
    public function store($request)
    {
        $user->password = (string) Hash::make($request->password);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/UserController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertNoPlainTextPasswordIssue($result);
    }

    public function test_ignores_password_with_nested_wrapping_hash_make(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Hash;

class UserController
{
    public function store($request)
    {
        $user->password = strtolower(trim(Hash::make($request->password)));
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/UserController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertNoPlainTextPasswordIssue($result);
    }

    public function test_ignores_password_with_cast_wrapping_bcrypt(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class UserController
{
    public function store($request)
    {
        $user->password = (string) bcrypt($request->password);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/UserController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertNoPlainTextPasswordIssue($result);
    }

    public function test_ignores_password_with_ternary_containing_hash(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Hash;

class UserController
{
    public function store($request, $condition)
    {
        $user->password = $condition ? Hash::make($request->password) : '';
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/UserController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertNoPlainTextPasswordIssue($result);
    }

    public function test_still_detects_plaintext_with_trim_wrapping_raw_password(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class UserController
{
    public function store($request)
    {
        $user->password = trim($request->password);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/UserController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasPlainTextPasswordIssue($result);
    }

    // ==================== Method Call Plaintext Detection Tests ====================

    public function test_detects_plaintext_password_in_model_create(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController
{
    public function store($request)
    {
        User::create([
            'name' => $request->name,
            'password' => $request->password,
        ]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/UserController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasPlainTextPasswordIssue($result);
    }

    public function test_detects_plaintext_password_in_db_insert(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\DB;

class UserController
{
    public function store($request)
    {
        DB::table('users')->insert([
            'name' => $request->name,
            'password' => $request->password,
        ]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/UserController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasPlainTextPasswordIssue($result);
    }

    public function test_detects_plaintext_password_in_model_update(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class UserController
{
    public function update($user, $request)
    {
        $user->update([
            'password' => $request->password,
        ]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/UserController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasPlainTextPasswordIssue($result);
    }

    public function test_detects_plaintext_password_in_model_fill(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class UserController
{
    public function update($user, $data)
    {
        $user->fill([
            'password' => $data['password'],
        ]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/UserController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasPlainTextPasswordIssue($result);
    }

    public function test_detects_plaintext_password_in_force_create(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController
{
    public function store($input)
    {
        User::forceCreate([
            'password' => $input->password,
        ]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/UserController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasPlainTextPasswordIssue($result);
    }

    public function test_detects_plaintext_password_in_update_or_create(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController
{
    public function store($request)
    {
        User::updateOrCreate(
            ['email' => $request->email],
            ['password' => $request->password],
        );
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/UserController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasPlainTextPasswordIssue($result);
    }

    public function test_ignores_hashed_password_in_model_create(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Support\Facades\Hash;

class UserController
{
    public function store($request)
    {
        User::create([
            'name' => $request->name,
            'password' => Hash::make($request->password),
        ]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/UserController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertNoPlainTextPasswordIssue($result);
    }

    public function test_ignores_hashed_password_in_model_update(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class UserController
{
    public function update($user, $request)
    {
        $user->update([
            'password' => bcrypt($request->password),
        ]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/UserController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertNoPlainTextPasswordIssue($result);
    }

    public function test_ignores_wrapped_hash_in_model_create(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Support\Facades\Hash;

class UserController
{
    public function store($request)
    {
        User::create([
            'name' => $request->name,
            'password' => trim(Hash::make($request->password)),
        ]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/UserController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertNoPlainTextPasswordIssue($result);
    }

    public function test_ignores_create_without_password_key(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController
{
    public function store($request)
    {
        User::create([
            'name' => $request->name,
            'email' => $request->email,
        ]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/UserController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertNoPlainTextPasswordIssue($result);
    }

    // ==================== Additional Request Method Tests ====================

    public function test_detects_weak_hash_of_request_post_password(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function register($request)
    {
        $password = md5($request->post('password'));
        User::create(['password' => $password]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('Weak hashing function', $result);
    }

    public function test_detects_weak_hash_of_request_query_password(): void
    {
        $code = <<<'PHP'
<?php

class AuthController
{
    public function register($request)
    {
        $password = sha1($request->query('password'));
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('sha1', $result);
    }

    public function test_detects_weak_hash_of_request_json_password(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class AuthController
{
    public function register($request)
    {
        $password = md5($request->json('password'));
        User::create(['password' => $password]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/AuthController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('Weak hashing function', $result);
    }

    public function test_detects_plaintext_password_via_request_post(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

class UserController
{
    public function store($user, $request)
    {
        $user->update([
            'password' => $request->post('password'),
        ]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/UserController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasPlainTextPasswordIssue($result);
    }

    public function test_detects_plaintext_password_in_create_via_request_json(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController
{
    public function store($request)
    {
        User::create([
            'name' => $request->name,
            'password' => $request->json('password'),
        ]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/UserController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasPlainTextPasswordIssue($result);
    }

    // ==================== Rehash Heuristic Tightening Tests ====================

    public function test_does_not_count_hashmap_needs_rehash_as_valid(): void
    {
        $hashingConfig = <<<'PHP'
<?php

return [
    'driver' => 'bcrypt',
    'bcrypt' => ['rounds' => 12],
];
PHP;

        $loginController = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Auth;

class LoginController
{
    public function login($request, $hashmap)
    {
        if (Auth::attempt($request->only('email', 'password'))) {
            if ($hashmap->needsRehash($request->user()->password)) {
                $request->user()->update(['password' => 'rehashed']);
            }
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'config/hashing.php' => $hashingConfig,
            'app/Http/Controllers/LoginController.php' => $loginController,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // $hashmap is not a recognized hasher name, so on Laravel 9/10 the missing-rehash issue
        // is still flagged. On Laravel 11+, the unset config is treated as default-enabled.
        if (version_compare(app()->version(), '11.0.0', '>=')) {
            $this->assertNoRehashIssue($result);
        } else {
            $this->assertHasIssueContaining('never rehashes passwords', $result);
        }
    }

    public function test_hasher_variable_needs_rehash_is_valid(): void
    {
        $hashingConfig = <<<'PHP'
<?php

return [
    'driver' => 'bcrypt',
    'bcrypt' => ['rounds' => 12],
];
PHP;

        $loginController = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Auth;

class LoginController
{
    public function login($request, $hasher)
    {
        if (Auth::attempt($request->only('email', 'password'))) {
            if ($hasher->needsRehash($request->user()->password)) {
                $request->user()->update(['password' => $hasher->make($request->password)]);
            }
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'config/hashing.php' => $hashingConfig,
            'app/Http/Controllers/LoginController.php' => $loginController,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $hasRehashIssue = false;
        foreach ($result->getIssues() as $issue) {
            $type = $issue->metadata['issue_type'] ?? '';
            if (in_array($type, ['rehash_on_login_disabled', 'missing_password_rehash'], true)) {
                $hasRehashIssue = true;
                break;
            }
        }
        $this->assertFalse($hasRehashIssue, '$hasher->needsRehash() should be recognized as a valid rehash call');
    }

    public function test_hash_manager_variable_needs_rehash_is_valid(): void
    {
        $hashingConfig = <<<'PHP'
<?php

return [
    'driver' => 'bcrypt',
    'bcrypt' => ['rounds' => 12],
];
PHP;

        $loginController = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Auth;

class LoginController
{
    public function login($request, $hashManager)
    {
        if (Auth::attempt($request->only('email', 'password'))) {
            if ($hashManager->needsRehash($request->user()->password)) {
                $request->user()->update(['password' => $hashManager->make($request->password)]);
            }
        }
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'config/hashing.php' => $hashingConfig,
            'app/Http/Controllers/LoginController.php' => $loginController,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $hasRehashIssue = false;
        foreach ($result->getIssues() as $issue) {
            $type = $issue->metadata['issue_type'] ?? '';
            if (in_array($type, ['rehash_on_login_disabled', 'missing_password_rehash'], true)) {
                $hasRehashIssue = true;
                break;
            }
        }
        $this->assertFalse($hasRehashIssue, '$hashManager->needsRehash() should be recognized as a valid rehash call');
    }

    // ==================== Indirect Variable Assignment Tests ====================

    public function test_detects_plaintext_password_via_variable_in_model_create(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController
{
    public function store($request)
    {
        $data = [
            'name' => $request->name,
            'password' => $request->password,
        ];
        User::create($data);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/UserController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasPlainTextPasswordIssue($result);
    }

    public function test_detects_plaintext_password_via_variable_in_db_insert(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\DB;

class UserController
{
    public function store($request)
    {
        $data = [
            'name' => $request->name,
            'password' => $request->input('password'),
        ];
        DB::table('users')->insert($data);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/UserController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasPlainTextPasswordIssue($result);
    }

    public function test_ignores_hashed_password_via_variable(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Support\Facades\Hash;

class UserController
{
    public function store($request)
    {
        $data = [
            'name' => $request->name,
            'password' => Hash::make($request->password),
        ];
        User::create($data);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/UserController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertNoPlainTextPasswordIssue($result);
    }

    public function test_ignores_variable_without_password_key(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController
{
    public function store($request)
    {
        $data = [
            'name' => $request->name,
            'email' => $request->email,
        ];
        User::create($data);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/UserController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertNoPlainTextPasswordIssue($result);
    }

    public function test_detects_plaintext_via_variable_in_update_or_create(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController
{
    public function store($request)
    {
        $values = ['password' => $request->password];
        User::updateOrCreate(
            ['email' => $request->email],
            $values,
        );
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/UserController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasPlainTextPasswordIssue($result);
    }

    public function test_detects_incremental_array_password_in_create(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;

class UserController
{
    public function store($request)
    {
        $data = [];
        $data['name'] = $request->name;
        $data['password'] = $request->password;
        User::create($data);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/UserController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasPlainTextPasswordIssue($result);
    }

    public function test_ignores_incremental_array_with_hashed_password(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Support\Facades\Hash;

class UserController
{
    public function store($request)
    {
        $data = [];
        $data['name'] = $request->name;
        $data['password'] = Hash::make($request->password);
        User::create($data);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/UserController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertNoPlainTextPasswordIssue($result);
    }

    public function test_detects_incremental_array_password_in_insert(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\DB;

class UserController
{
    public function store($request)
    {
        $data['name'] = $request->name;
        $data['password'] = $request->input('password');
        DB::table('users')->insert($data);
    }
}
PHP;

        $tempDir = $this->createTempDirectory(['app/Http/Controllers/UserController.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasPlainTextPasswordIssue($result);
    }

    // ==================== CI Compatibility Tests ====================

    public function test_not_run_in_ci(): void
    {
        $this->assertFalse(PasswordSecurityAnalyzer::$runInCI);
    }

    public function test_metadata_has_correct_id(): void
    {
        $analyzer = $this->createAnalyzer();
        $tempDir = $this->createTempDirectory([
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertEquals('password-security', $result->getAnalyzerId());
    }

    // ==================== Helper Assertions ====================

    private function assertNoPlainTextPasswordIssue(ResultInterface $result): void
    {
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'plain_text_password') {
                $this->fail('Expected no plain-text password issue, but one was found: '.$issue->message);
            }
        }

        $this->addToAssertionCount(1);
    }

    private function assertHasPlainTextPasswordIssue(ResultInterface $result): void
    {
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'plain_text_password') {
                $this->addToAssertionCount(1);

                return;
            }
        }

        $this->fail('Expected a plain-text password issue, but none was found');
    }

    private function assertNoRehashIssue(ResultInterface $result): void
    {
        foreach ($result->getIssues() as $issue) {
            $type = $issue->metadata['issue_type'] ?? '';
            if (in_array($type, ['rehash_on_login_disabled', 'missing_password_rehash'], true)) {
                $this->fail('Expected no rehash issue, but found: '.$issue->message);
            }
        }

        $this->addToAssertionCount(1);
    }

    // ==================== False-Positive Prevention Tests ====================

    public function test_no_password_defaults_issue_on_passwordless_project(): void
    {
        $providerCode = <<<'PHP'
<?php

namespace App\Providers;

class AppServiceProvider
{
    public function boot()
    {
        // SSO project - no passwords
    }
}
PHP;

        $middleware = <<<'PHP'
<?php

namespace App\Http\Middleware;

use Illuminate\Support\Facades\Auth;

class LoginUser
{
    public function handle($request, $next)
    {
        $user = $this->getUserFromCloudflareHeader($request);
        Auth::login($user);
        return $next($request);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Providers/AppServiceProvider.php' => $providerCode,
            'app/Http/Middleware/LoginUser.php' => $middleware,
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        foreach ($result->getIssues() as $issue) {
            $this->assertStringNotContainsString(
                'No Password::defaults()',
                $issue->message,
                'Passwordless projects should not get missing Password::defaults() issue'
            );
        }

        $this->addToAssertionCount(1);
    }

    // ==================== Password Detection Coverage Tests ====================

    public function test_no_password_defaults_issue_for_migration_only(): void
    {
        $providerCode = <<<'PHP'
<?php

namespace App\Providers;

class AppServiceProvider
{
    public function boot() {}
}
PHP;

        $migration = <<<'PHP'
<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up()
    {
        Schema::create('users', function (Blueprint $table) {
            $table->id();
            $table->string('email');
            $table->string('password');
            $table->timestamps();
        });
    }
};
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Providers/AppServiceProvider.php' => $providerCode,
            'database/migrations/2024_01_01_create_users_table.php' => $migration,
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app', 'database']);

        $result = $analyzer->analyze();

        foreach ($result->getIssues() as $issue) {
            $this->assertStringNotContainsString(
                'No Password::defaults()',
                $issue->message,
                'Migration password column alone should not trigger Password::defaults() warning'
            );
        }
        $this->addToAssertionCount(1);
    }

    public function test_no_password_defaults_issue_for_fillable_only(): void
    {
        $providerCode = <<<'PHP'
<?php

namespace App\Providers;

class AppServiceProvider
{
    public function boot() {}
}
PHP;

        $userModel = <<<'PHP'
<?php

namespace App\Models;

class User
{
    protected $fillable = ['name', 'email', 'password'];
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Providers/AppServiceProvider.php' => $providerCode,
            'app/Models/User.php' => $userModel,
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        foreach ($result->getIssues() as $issue) {
            $this->assertStringNotContainsString(
                'No Password::defaults()',
                $issue->message,
                'Model $fillable with password alone should not trigger Password::defaults() warning'
            );
        }
        $this->addToAssertionCount(1);
    }

    public function test_no_password_defaults_issue_for_hidden_only(): void
    {
        $providerCode = <<<'PHP'
<?php

namespace App\Providers;

class AppServiceProvider
{
    public function boot() {}
}
PHP;

        $userModel = <<<'PHP'
<?php

namespace App\Models;

class User
{
    protected $hidden = ['password', 'remember_token'];
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Providers/AppServiceProvider.php' => $providerCode,
            'app/Models/User.php' => $userModel,
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        foreach ($result->getIssues() as $issue) {
            $this->assertStringNotContainsString(
                'No Password::defaults()',
                $issue->message,
                'Model $hidden with password alone should not trigger Password::defaults() warning'
            );
        }
        $this->addToAssertionCount(1);
    }

    public function test_detects_password_usage_via_auth_attempt(): void
    {
        $providerCode = <<<'PHP'
<?php

namespace App\Providers;

class AppServiceProvider
{
    public function boot() {}
}
PHP;

        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Auth;

class LoginController
{
    public function login($request)
    {
        Auth::attempt($request->only('email', 'password'));
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Providers/AppServiceProvider.php' => $providerCode,
            'app/Http/Controllers/LoginController.php' => $controller,
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('No Password::defaults()', $result);
    }

    public function test_detects_password_usage_via_validation_rules(): void
    {
        $providerCode = <<<'PHP'
<?php

namespace App\Providers;

class AppServiceProvider
{
    public function boot() {}
}
PHP;

        $request = <<<'PHP'
<?php

namespace App\Http\Requests;

class RegisterRequest
{
    public function rules()
    {
        return [
            'email' => 'required|email',
            'password' => 'required|min:8',
        ];
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Providers/AppServiceProvider.php' => $providerCode,
            'app/Http/Requests/RegisterRequest.php' => $request,
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('No Password::defaults()', $result);
    }

    public function test_detects_password_usage_via_hash_make_call(): void
    {
        $providerCode = <<<'PHP'
<?php

namespace App\Providers;

class AppServiceProvider
{
    public function boot() {}
}
PHP;

        $controller = <<<'PHP'
<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Hash;

class UserController
{
    public function store($request)
    {
        $hashed = Hash::make($request->password);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Providers/AppServiceProvider.php' => $providerCode,
            'app/Http/Controllers/UserController.php' => $controller,
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('No Password::defaults()', $result);
    }

    // ==================== Filament dehydrateStateUsing False-Positive Tests ====================

    public function test_does_not_flag_filament_edit_record_when_dehydrate_state_hashes_password(): void
    {
        // EditRecord page that defines its own form() with dehydrateStateUsing(Hash::make).
        // By the time handleRecordUpdate() receives $data, the password is already hashed.
        $editPage = <<<'PHP'
<?php

namespace App\Filament\Resources\System\Admins\Pages;

use App\Filament\Resources\System\Admins\AdminResource;
use App\Models\User;
use Filament\Forms;
use Filament\Resources\Pages\EditRecord;
use Filament\Schemas\Schema;
use Illuminate\Support\Facades\Hash;

class EditAdmin extends EditRecord
{
    protected static string $resource = AdminResource::class;

    public function form(Schema $schema): Schema
    {
        return $schema->schema([
            Forms\Components\TextInput::make('user.password')
                ->label('Password')
                ->password()
                ->dehydrateStateUsing(fn (string $state): string => Hash::make($state))
                ->required(fn (string $operation): bool => $operation === 'create'),
        ]);
    }

    protected function handleRecordUpdate(\Illuminate\Database\Eloquent\Model $record, array $data): \Illuminate\Database\Eloquent\Model
    {
        $userData = [
            'name' => $data['user']['name'],
            'email' => $data['user']['email'],
        ];

        if (! empty($data['user']['password'])) {
            $userData['password'] = $data['user']['password'];
        }

        $record->user()->update($userData);

        return $record;
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Filament/Resources/System/Admins/Pages/EditAdmin.php' => $editPage,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $hasPlainTextIssue = false;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'plain_text_password') {
                $hasPlainTextIssue = true;
                break;
            }
        }

        $this->assertFalse($hasPlainTextIssue, 'Should not flag $data[...][password] in EditRecord when dehydrateStateUsing hashes it');
    }

    public function test_does_not_flag_filament_create_record_when_sibling_page_dehydrates_password(): void
    {
        // CreateRecord page with no form() definition — the form is defined in the
        // sibling EditRecord page which applies dehydrateStateUsing(Hash::make).
        // The analyzer should detect the sibling-file dehydration and suppress the false positive.
        $createPage = <<<'PHP'
<?php

namespace App\Filament\Resources\System\Admins\Pages;

use App\Filament\Resources\System\Admins\AdminResource;
use App\Models\Admin;
use App\Models\User;
use Filament\Resources\Pages\CreateRecord;
use Illuminate\Database\Eloquent\Model;

class CreateAdmin extends CreateRecord
{
    protected static string $resource = AdminResource::class;

    protected function handleRecordCreation(array $data): Model
    {
        $admin = Admin::create([
            'is_active' => $data['is_active'] ?? true,
        ]);

        $user = new User;
        $user->name = $data['user']['name'];
        $user->email = $data['user']['email'];
        $user->password = $data['user']['password'];

        $admin->user()->save($user);

        return $admin;
    }
}
PHP;

        $editPage = <<<'PHP'
<?php

namespace App\Filament\Resources\System\Admins\Pages;

use Filament\Forms;
use Filament\Resources\Pages\EditRecord;
use Filament\Schemas\Schema;
use Illuminate\Support\Facades\Hash;

class EditAdmin extends EditRecord
{
    public function form(Schema $schema): Schema
    {
        return $schema->schema([
            Forms\Components\TextInput::make('user.password')
                ->dehydrateStateUsing(fn (string $state): string => Hash::make($state)),
        ]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Filament/Resources/System/Admins/Pages/CreateAdmin.php' => $createPage,
            'app/Filament/Resources/System/Admins/Pages/EditAdmin.php' => $editPage,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $hasPlainTextIssue = false;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'plain_text_password') {
                $hasPlainTextIssue = true;
                break;
            }
        }

        $this->assertFalse($hasPlainTextIssue, 'Should not flag CreateRecord handler when sibling EditRecord page dehydrates password via Hash::make');
    }

    public function test_does_not_flag_tall_stack_livewire_component_with_filament_form_dehydration(): void
    {
        // Standalone Livewire component using Filament's InteractsWithForms — no resource
        // page base class, but dehydrateStateUsing(Hash::make) is in the same file.
        // $data returned by $this->form->getState() already contains the hashed password.
        $component = <<<'PHP'
<?php

namespace App\Livewire\Auth;

use App\Models\User;
use Filament\Forms;
use Filament\Forms\Concerns\InteractsWithForms;
use Filament\Forms\Contracts\HasForms;
use Filament\Forms\Form;
use Illuminate\Support\Facades\Hash;
use Livewire\Component;

class RegisterForm extends Component implements HasForms
{
    use InteractsWithForms;

    public ?array $data = [];

    public function mount(): void
    {
        $this->form->fill();
    }

    public function form(Form $form): Form
    {
        return $form
            ->schema([
                Forms\Components\TextInput::make('password')
                    ->password()
                    ->dehydrateStateUsing(fn (string $state): string => Hash::make($state))
                    ->required(),
            ])
            ->statePath('data');
    }

    public function register(): void
    {
        $data = $this->form->getState();

        $user = new User;
        $user->password = $data['password'];
        $user->save();
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Livewire/Auth/RegisterForm.php' => $component,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $hasPlainTextIssue = false;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'plain_text_password') {
                $hasPlainTextIssue = true;
                break;
            }
        }

        $this->assertFalse($hasPlainTextIssue, 'Should not flag $data[password] in a TALL stack Livewire component when dehydrateStateUsing hashes it in the same file');
    }

    public function test_still_flags_filament_create_record_without_password_dehydration(): void
    {
        // A Filament CreateRecord page that genuinely stores the password as plain text —
        // no dehydrateStateUsing with hashing anywhere in the Pages directory.
        $createPage = <<<'PHP'
<?php

namespace App\Filament\Resources\Users\Pages;

use App\Models\User;
use Filament\Resources\Pages\CreateRecord;
use Illuminate\Database\Eloquent\Model;

class CreateUser extends CreateRecord
{
    protected function handleRecordCreation(array $data): Model
    {
        $user = new User;
        $user->password = $data['password'];
        $user->save();

        return $user;
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Filament/Resources/Users/Pages/CreateUser.php' => $createPage,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $hasPlainTextIssue = false;
        foreach ($result->getIssues() as $issue) {
            if (isset($issue->metadata['issue_type']) && $issue->metadata['issue_type'] === 'plain_text_password') {
                $hasPlainTextIssue = true;
                break;
            }
        }

        $this->assertTrue($hasPlainTextIssue, 'Should still flag CreateRecord handler when no dehydrateStateUsing hashing is present');
    }

    // ==================== Hashed Cast Tests (#636) ====================

    private const HASHED_METHOD_MODEL = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Foundation\Auth\User as Authenticatable;
use Illuminate\Notifications\Notifiable;

class User extends Authenticatable
{
    use Notifiable;

    protected $fillable = ['name', 'email', 'password'];

    protected function casts(): array
    {
        return [
            'email_verified_at' => 'datetime',
            'password' => 'hashed',
        ];
    }
}
PHP;

    private const HASHED_PROPERTY_MODEL = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Foundation\Auth\User as Authenticatable;

class User extends Authenticatable
{
    protected $casts = [
        'email_verified_at' => 'datetime',
        'password' => 'hashed',
    ];
}
PHP;

    private const HASHED_MERGE_MODEL = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Foundation\Auth\User as Authenticatable;

class User extends Authenticatable
{
    protected function casts(): array
    {
        return array_merge(parent::casts(), [
            'password' => 'hashed',
        ]);
    }
}
PHP;

    private const UNCAST_MODEL = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Foundation\Auth\User as Authenticatable;

class User extends Authenticatable
{
    protected function casts(): array
    {
        return ['email_verified_at' => 'datetime'];
    }
}
PHP;

    private const ENCRYPTED_MODEL = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Foundation\Auth\User as Authenticatable;

class User extends Authenticatable
{
    protected function casts(): array
    {
        return ['password' => 'encrypted'];
    }
}
PHP;

    private const AUTH_CONFIG = <<<'PHP'
<?php

return [
    'defaults' => [
        'guard' => env('AUTH_GUARD', 'web'),
    ],
    'guards' => [
        'web' => ['driver' => 'session', 'provider' => 'users'],
    ],
    'providers' => [
        'users' => [
            'driver' => 'eloquent',
            'model' => env('AUTH_MODEL', App\Models\User::class),
        ],
    ],
];
PHP;

    private const TWO_GUARD_AUTH_CONFIG = <<<'PHP'
<?php

return [
    'defaults' => ['guard' => 'web'],
    'guards' => [
        'web' => ['driver' => 'session', 'provider' => 'users'],
        'backoffice' => ['driver' => 'session', 'provider' => 'operators'],
    ],
    'providers' => [
        'users' => ['driver' => 'eloquent', 'model' => App\Models\User::class],
        'operators' => ['driver' => 'eloquent', 'model' => App\Models\Operator::class],
    ],
];
PHP;

    private const STATIC_CREATE_ACTION = <<<'PHP'
<?php

namespace App\Actions\Accounts;

use App\Models\User;

class RegisterMember
{
    public function handle(array $fields): User
    {
        return User::create([
            'name' => $fields['name'],
            'email' => $fields['email'],
            'password' => $fields['password'],
        ]);
    }
}
PHP;

    private const REQUEST_USER_CONTROLLER = <<<'PHP'
<?php

namespace App\Http\Controllers\Account;

use Illuminate\Http\Request;

class PasswordController
{
    public function update(Request $request)
    {
        $request->user()->update([
            'password' => $request->password,
        ]);
    }
}
PHP;

    /**
     * @param  array<string, string>  $files
     * @param  array<int, string>  $excludes
     */
    private function plainTextPasswordIssueCount(array $files, array $excludes = []): int
    {
        $tempDir = $this->createTempDirectory($files);

        $analyzer = new PasswordSecurityAnalyzer($this->parser);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);
        $analyzer->setExcludePatterns($excludes);

        $result = $analyzer->analyze();

        $count = 0;
        foreach ($result->getIssues() as $issue) {
            if (($issue->metadata['issue_type'] ?? null) === 'plain_text_password') {
                $count++;
            }
        }

        return $count;
    }

    /**
     * @return array<string, array{array<string, string>}>
     */
    public static function hashedCastWriteProvider(): array
    {
        $inheritedParent = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Foundation\Auth\User as Authenticatable;

abstract class Account extends Authenticatable
{
    protected function casts(): array
    {
        return ['password' => 'hashed'];
    }
}
PHP;

        $inheritedChild = <<<'PHP'
<?php

namespace App\Models;

class User extends Account
{
}
PHP;

        $queryChain = <<<'PHP'
<?php

namespace App\Actions\Accounts;

use App\Models\User;

class ProvisionMember
{
    public function handle(array $fields): void
    {
        User::query()->create(['password' => $fields['password']]);
        User::where('email', $fields['email'])->firstOrCreate(['email' => $fields['email']], ['password' => $fields['password']]);
        User::updateOrCreate(['email' => $fields['email']], ['password' => $fields['password']]);
    }
}
PHP;

        $authHelper = <<<'PHP'
<?php

namespace App\Http\Controllers\Account;

class CredentialController
{
    public function update($request)
    {
        auth()->user()->update(['password' => $request->input('password')]);
    }
}
PHP;

        $authFacade = <<<'PHP'
<?php

namespace App\Http\Controllers\Account;

use Illuminate\Support\Facades\Auth;

class CredentialController
{
    public function update($request)
    {
        Auth::user()->update(['password' => $request->input('password')]);
    }
}
PHP;

        $typedParam = <<<'PHP'
<?php

namespace App\Http\Controllers\Admin;

use App\Models\User;
use Illuminate\Http\Request;

class MemberPasswordController
{
    public function update(Request $request, User $member)
    {
        $member->update(['password' => $request->password]);
        $member->fill(['password' => $request->password]);
        $member->password = $request->password;
        $member->save();
    }
}
PHP;

        $typedClosure = <<<'PHP'
<?php

namespace App\Support;

use App\Models\User;

class Resetter
{
    public function callback(): \Closure
    {
        return function (User $member, string $password) {
            $member->password = $password;
            $member->save();
        };
    }
}
PHP;

        $arrayVariable = <<<'PHP'
<?php

namespace App\Actions\Accounts;

use App\Models\User;

class RegisterMember
{
    public function handle(array $fields): User
    {
        $payload = ['name' => $fields['name'], 'password' => $fields['password']];

        return User::create($payload);
    }
}
PHP;

        $guardConfig = <<<'PHP'
<?php

use App\Models\Staff;

return [
    'defaults' => ['guard' => 'web'],
    'guards' => [
        'web' => ['driver' => 'session', 'provider' => 'users'],
        'admin' => ['driver' => 'session', 'provider' => 'staff'],
    ],
    'providers' => [
        'users' => ['driver' => 'eloquent', 'model' => 'App\Models\Member'],
        'staff' => ['driver' => env('STAFF_DRIVER', 'eloquent'), 'model' => Staff::class],
    ],
];
PHP;

        $staffModel = str_replace('class User extends', 'class Staff extends', self::HASHED_METHOD_MODEL);

        $guardedWrites = <<<'PHP'
<?php

namespace App\Http\Controllers\Staff;

use App\Http\Requests\ChangeSecretRequest;
use Illuminate\Support\Facades\Auth;

class CredentialController
{
    public function update(ChangeSecretRequest $input)
    {
        auth('admin')->user()->update(['password' => $input->password]);
        auth()->guard('admin')->user()->update(['password' => $input->password]);
        Auth::guard('admin')->user()->update(['password' => $input->password]);
        $input->user('admin')->update(['password' => $input->password]);
    }
}
PHP;

        $requestHelper = <<<'PHP'
<?php

namespace App\Http\Controllers\Account;

class CredentialController
{
    public function update()
    {
        request()->user()->fill(['password' => request()->input('password')]);
        request()->user()->password = request()->input('password');
    }
}
PHP;

        $nestedFunctions = <<<'PHP'
<?php

namespace App\Support;

use App\Models\User;

class Resetter
{
    public function reset(?User $member, string $password): void
    {
        $apply = fn () => $member->update(['password' => $password]);
        $later = function () use ($member, $password) {
            $member->fill(['password' => $password]);
        };
    }
}
PHP;

        $eloquentAlias = <<<'PHP'
<?php

namespace App\Models;

class User extends \Eloquent
{
    protected $casts = ['password' => 'hashed'];
}
PHP;

        $hashedOperator = str_replace('class User extends', 'class Operator extends', self::HASHED_METHOD_MODEL);

        // Laravel 11+ merges the framework's web guard and users provider into this file.
        $mergedConfig = <<<'PHP'
<?php

return [
    'guards' => [
        'backoffice' => ['driver' => 'session', 'provider' => 'operators'],
    ],
    'providers' => [
        'operators' => ['driver' => 'eloquent', 'model' => App\Models\Operator::class],
    ],
];
PHP;

        $abstractAccount = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Foundation\Auth\User as Authenticatable;

abstract class Account extends Authenticatable
{
    protected function casts(): array
    {
        return ['password' => 'hashed'];
    }
}
PHP;

        $accountAction = <<<'PHP'
<?php

namespace App\Actions\Accounts;

use App\Models\Account;

class ChangeAccountSecret
{
    public function handle(Account $account, array $input): void
    {
        $account->update(['password' => $input['password']]);
    }
}
PHP;

        $sanctumComposer = '{"require": {"php": "^8.2", "laravel/sanctum": "^4.0"}}';

        $tokenUser = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Foundation\Auth\User as Authenticatable;
use Laravel\Sanctum\HasApiTokens;

class User extends Authenticatable
{
    use HasApiTokens;

    protected function casts(): array
    {
        return ['password' => 'hashed'];
    }
}
PHP;

        $keptCastSubclass = <<<'PHP'
<?php

namespace App\Models;

class MemberAccount extends Account
{
    protected $fillable = ['name'];
}
PHP;

        $finalUser = str_replace('class User extends', 'final class User extends', self::HASHED_METHOD_MODEL);

        $sanctumGuardConfig = <<<'PHP'
<?php

return [
    'guards' => [
        'web' => ['driver' => 'session', 'provider' => 'users'],
        'sanctum' => ['driver' => 'sanctum', 'provider' => null],
    ],
    'providers' => [
        'users' => ['driver' => 'eloquent', 'model' => App\Models\User::class],
    ],
];
PHP;

        $typedUserController = <<<'PHP'
<?php

namespace App\Http\Controllers\Admin;

use App\Models\User;

class MemberPasswordController
{
    public function update($request, User $member)
    {
        $member->update(['password' => $request->password]);
    }
}
PHP;

        return [
            'casts() method, static create' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'app/Actions/Accounts/RegisterMember.php' => self::STATIC_CREATE_ACTION,
            ]],
            '$casts property, static create' => [[
                'app/Models/User.php' => self::HASHED_PROPERTY_MODEL,
                'app/Actions/Accounts/RegisterMember.php' => self::STATIC_CREATE_ACTION,
            ]],
            'array_merge(parent::casts()), static create' => [[
                'app/Models/User.php' => self::HASHED_MERGE_MODEL,
                'app/Actions/Accounts/RegisterMember.php' => self::STATIC_CREATE_ACTION,
            ]],
            'cast declared on a project parent' => [[
                'app/Models/Account.php' => $inheritedParent,
                'app/Models/User.php' => $inheritedChild,
                'app/Actions/Accounts/RegisterMember.php' => self::STATIC_CREATE_ACTION,
            ]],
            'builder chains rooted at the class' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'app/Actions/Accounts/ProvisionMember.php' => $queryChain,
            ]],
            '$request->user() with config/auth.php' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'config/auth.php' => self::AUTH_CONFIG,
                'app/Http/Controllers/Account/PasswordController.php' => self::REQUEST_USER_CONTROLLER,
            ]],
            '$request->user() without config/auth.php' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'app/Http/Controllers/Account/PasswordController.php' => self::REQUEST_USER_CONTROLLER,
            ]],
            'auth()->user() with config/auth.php' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'config/auth.php' => self::AUTH_CONFIG,
                'app/Http/Controllers/Account/CredentialController.php' => $authHelper,
            ]],
            'auth()->user() without config/auth.php' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'app/Http/Controllers/Account/CredentialController.php' => $authHelper,
            ]],
            'Auth::user() with config/auth.php' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'config/auth.php' => self::AUTH_CONFIG,
                'app/Http/Controllers/Account/CredentialController.php' => $authFacade,
            ]],
            'Auth::user() without config/auth.php' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'app/Http/Controllers/Account/CredentialController.php' => $authFacade,
            ]],
            'parameter type-hinted as the model' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'app/Http/Controllers/Admin/MemberPasswordController.php' => $typedParam,
            ]],
            'closure parameter type-hinted as the model' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'app/Support/Resetter.php' => $typedClosure,
            ]],
            'array variable passed to create' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'app/Actions/Accounts/RegisterMember.php' => $arrayVariable,
            ]],
            'guard-specific authenticated user' => [[
                'app/Models/Staff.php' => $staffModel,
                'config/auth.php' => $guardConfig,
                'app/Http/Controllers/Staff/CredentialController.php' => $guardedWrites,
            ]],
            'request() helper user' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'app/Http/Controllers/Account/CredentialController.php' => $requestHelper,
            ]],
            'arrow function and closure capture of a typed parameter' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'app/Support/Resetter.php' => $nestedFunctions,
            ]],
            'parent written as the Eloquent alias' => [[
                'app/Models/User.php' => $eloquentAlias,
                'app/Actions/Accounts/RegisterMember.php' => self::STATIC_CREATE_ACTION,
            ]],
            'guard-less user when the framework adds the web guard back' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'app/Models/Operator.php' => $hashedOperator,
                'config/auth.php' => $mergedConfig,
                'app/Http/Controllers/Account/PasswordController.php' => self::REQUEST_USER_CONTROLLER,
            ]],
            'guard-less user when every guard authenticates a hashing model' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'app/Models/Operator.php' => $hashedOperator,
                'config/auth.php' => self::TWO_GUARD_AUTH_CONFIG,
                'app/Http/Controllers/Account/PasswordController.php' => self::REQUEST_USER_CONTROLLER,
            ]],
            'typed parameter whose project subclasses keep the cast' => [[
                'app/Models/Account.php' => $abstractAccount,
                'app/Models/MemberAccount.php' => $keptCastSubclass,
                'app/Actions/Accounts/ChangeAccountSecret.php' => $accountAction,
            ]],
            'typed parameter of a final model' => [[
                'app/Models/User.php' => $finalUser,
                'app/Http/Controllers/Admin/MemberPasswordController.php' => <<<'PHP'
<?php

namespace App\Http\Controllers\Admin;

use App\Models\User;

class MemberPasswordController
{
    public function update($request, User $member)
    {
        $member->update(['password' => $request->password]);
    }
}
PHP,
            ]],
            'Sanctum installed and only the hashing user model issues tokens' => [[
                'composer.json' => $sanctumComposer,
                'app/Models/User.php' => $tokenUser,
                'config/auth.php' => self::AUTH_CONFIG,
                'app/Http/Controllers/Account/PasswordController.php' => self::REQUEST_USER_CONTROLLER,
            ]],
            'config/auth.php without guards or providers on Laravel 11+' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'config/auth.php' => "<?php\n\nreturn ['password_timeout' => 3600];\n",
                'app/Http/Controllers/Account/PasswordController.php' => self::REQUEST_USER_CONTROLLER,
            ]],
            'sanctum-driver guard with no provider and only the hashing user model issues tokens' => [[
                'composer.json' => $sanctumComposer,
                'app/Models/User.php' => $tokenUser,
                'config/auth.php' => $sanctumGuardConfig,
                'app/Http/Controllers/Account/PasswordController.php' => self::REQUEST_USER_CONTROLLER,
            ]],
            'an unparseable app file that never names the model' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'app/Support/Draft.php' => "<?php\n\nnamespace App\\Support;\n\nclass Draft {\n",
                'app/Http/Controllers/Admin/MemberPasswordController.php' => $typedUserController,
            ]],
        ];
    }

    /**
     * @dataProvider hashedCastWriteProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('hashedCastWriteProvider')]
    public function test_ignores_raw_password_written_to_a_model_that_casts_it_to_hashed(array $files): void
    {
        $this->skipUnlessInstalledLaravelHashes($files);

        $this->assertSame(0, $this->plainTextPasswordIssueCount($files));
    }

    public function test_keeps_the_finding_where_the_installed_laravel_does_not_hash_the_cast(): void
    {
        $version = app()->version();

        if (version_compare($version, '11.0.0', '>=')) {
            $this->markTestSkipped('Laravel '.$version.' hashes a password cast to hashed through $casts or casts().');
        }

        $model = version_compare($version, '10.10.0', '<') ? self::HASHED_PROPERTY_MODEL : self::HASHED_METHOD_MODEL;

        $this->assertSame(1, $this->plainTextPasswordIssueCount([
            'app/Models/User.php' => $model,
            'app/Actions/Accounts/RegisterMember.php' => self::STATIC_CREATE_ACTION,
        ]));
    }

    /**
     * Skips a case whose password the installed Laravel would not hash, where the analyzer
     * rightly keeps the finding: the hashed cast arrived in Laravel 10.10, and Eloquent reads
     * a casts() method only from Laravel 11.
     *
     * @param  array<string, string>  $files
     */
    private function skipUnlessInstalledLaravelHashes(array $files): void
    {
        $version = app()->version();

        if (version_compare($version, '10.10.0', '<')) {
            $this->markTestSkipped('Laravel '.$version.' has no hashed cast.');
        }

        if (version_compare($version, '11.0.0', '<') && str_contains(implode("\n", $files), 'function casts(')) {
            $this->markTestSkipped('Laravel '.$version.' does not read a casts() method.');
        }
    }

    /**
     * @return array<string, array{array<string, string>}>
     */
    public static function unprovenHashedCastWriteProvider(): array
    {
        $unresolvable = <<<'PHP'
<?php

namespace App\Actions\Accounts;

use App\Models\Customer;

class RegisterCustomer
{
    public function handle(array $fields): void
    {
        Customer::create(['password' => $fields['password']]);
    }
}
PHP;

        $queryBuilder = <<<'PHP'
<?php

namespace App\Actions\Accounts;

use Illuminate\Support\Facades\DB;

class ImportMember
{
    public function handle(array $fields): void
    {
        DB::table('users')->insert(['password' => $fields['password']]);
    }
}
PHP;

        $eloquentBuilderWrites = <<<'PHP'
<?php

namespace App\Actions\Accounts;

use App\Models\User;

class ResetMember
{
    public function handle(array $fields): void
    {
        User::where('email', $fields['email'])->update(['password' => $fields['password']]);
    }
}
PHP;

        $staticInsert = <<<'PHP'
<?php

namespace App\Actions\Accounts;

use App\Models\User;

class ImportMember
{
    public function handle(array $fields): void
    {
        User::insert(['password' => $fields['password']]);
    }
}
PHP;

        $untyped = <<<'PHP'
<?php

namespace App\Http\Controllers\Admin;

class MemberPasswordController
{
    public function update($request, $member)
    {
        $member->update(['password' => $request->password]);
    }
}
PHP;

        $reassigned = <<<'PHP'
<?php

namespace App\Http\Controllers\Admin;

use App\Models\User;

class MemberPasswordController
{
    public function update($request, User $member)
    {
        $member = $member->replacement;
        $member->password = $request->password;
    }
}
PHP;

        $relationUser = <<<'PHP'
<?php

namespace App\Http\Controllers\Admin;

class OrderController
{
    public function update($request, $order)
    {
        $order->user()->update(['password' => $request->password]);
    }
}
PHP;

        $adminModel = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Foundation\Auth\User as Authenticatable;

class Admin extends Authenticatable
{
}
PHP;

        $adminConfig = str_replace('App\Models\User::class', 'App\Models\Admin::class', self::AUTH_CONFIG);
        $dynamicConfig = str_replace("env('AUTH_MODEL', App\Models\User::class)", "config('tenancy.user_model')", self::AUTH_CONFIG);

        $vendorParent = <<<'PHP'
<?php

namespace App\Models;

use Vendor\Package\BaseAccount;

class User extends BaseAccount
{
    protected function casts(): array
    {
        return ['password' => 'hashed'];
    }
}
PHP;

        $databaseDriverConfig = str_replace("'driver' => 'eloquent'", "'driver' => 'database'", self::AUTH_CONFIG);

        $adminGuard = <<<'PHP'
<?php

namespace App\Http\Controllers\Staff;

class CredentialController
{
    public function update($request)
    {
        auth('admin')->user()->update(['password' => $request->password]);
    }
}
PHP;

        $byReference = <<<'PHP'
<?php

namespace App\Support;

use App\Models\User;

class Resetter
{
    public function reset(User $member, string $password): void
    {
        $swap = function () use (&$member) {
            $member = $member->replacement;
        };
        $member->password = $password;
    }
}
PHP;

        $uncapturedClosure = <<<'PHP'
<?php

namespace App\Support;

use App\Models\User;

class Resetter
{
    public function reset(User $member, string $password): void
    {
        $later = function ($member) use ($password) {
            $member->update(['password' => $password]);
        };
    }
}
PHP;

        $relationCreate = <<<'PHP'
<?php

namespace App\Actions\Accounts;

use App\Models\User;

class AddCredential
{
    public function handle(array $fields): void
    {
        User::query()->first()->credentials()->create(['password' => $fields['password']]);
    }
}
PHP;

        $setMutator = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Foundation\Auth\User as Authenticatable;

class User extends Authenticatable
{
    protected function casts(): array
    {
        return ['password' => 'hashed'];
    }

    public function setPasswordAttribute($value): void
    {
        $this->attributes['password'] = trim($value);
    }
}
PHP;

        $attributeMutator = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Casts\Attribute;
use Illuminate\Foundation\Auth\User as Authenticatable;

class User extends Authenticatable
{
    protected $casts = ['password' => 'hashed'];

    protected function password(): Attribute
    {
        return Attribute::make(set: fn (string $value) => trim($value));
    }
}
PHP;

        $uncastOperator = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Foundation\Auth\User as Authenticatable;

class Operator extends Authenticatable
{
}
PHP;

        $abstractAccount = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Foundation\Auth\User as Authenticatable;

abstract class Account extends Authenticatable
{
    protected function casts(): array
    {
        return ['password' => 'hashed'];
    }
}
PHP;

        $accountAction = <<<'PHP'
<?php

namespace App\Actions\Accounts;

use App\Models\Account;

class ChangeAccountSecret
{
    public function handle(Account $account, array $input): void
    {
        $account->update(['password' => $input['password']]);
    }
}
PHP;

        $sanctumComposer = '{"require": {"php": "^8.2", "laravel/sanctum": "^4.0"}}';

        $tokenUser = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Foundation\Auth\User as Authenticatable;
use Laravel\Sanctum\HasApiTokens;

class User extends Authenticatable
{
    use HasApiTokens;

    protected function casts(): array
    {
        return ['password' => 'hashed'];
    }
}
PHP;

        $legacyAccount = <<<'PHP'
<?php

namespace App\Models;

class LegacyAccount extends Account
{
    protected function casts(): array
    {
        return ['password' => 'string'];
    }
}
PHP;

        $mutatingSubclass = <<<'PHP'
<?php

namespace App\Models;

class ImportedUser extends User
{
    public function setPasswordAttribute($value): void
    {
        $this->attributes['password'] = $value;
    }
}
PHP;

        $typedUserAction = <<<'PHP'
<?php

namespace App\Http\Controllers\Admin;

use App\Models\User;

class MemberPasswordController
{
    public function update($request, User $member)
    {
        $member->update(['password' => $request->password]);
    }
}
PHP;

        $tokenClient = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Foundation\Auth\User as Authenticatable;
use Laravel\Sanctum\HasApiTokens;

class ApiClient extends Authenticatable
{
    use HasApiTokens;
}
PHP;

        $sanctumGuardConfig = <<<'PHP'
<?php

return [
    'guards' => [
        'web' => ['driver' => 'session', 'provider' => 'users'],
        'sanctum' => ['driver' => 'sanctum', 'provider' => null],
    ],
    'providers' => [
        'users' => ['driver' => 'eloquent', 'model' => App\Models\User::class],
    ],
];
PHP;

        $statefulCustomerConfig = <<<'PHP'
<?php

return [
    'guards' => [
        'web' => ['driver' => 'session', 'provider' => 'customers'],
        'api' => ['driver' => 'sanctum', 'provider' => null],
    ],
    'providers' => [
        'customers' => ['driver' => 'eloquent', 'model' => App\Models\Customer::class],
    ],
];
PHP;

        $uncastCustomer = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Foundation\Auth\User as Authenticatable;

class Customer extends Authenticatable
{
}
PHP;

        $apiGuardRequest = <<<'PHP'
<?php

namespace App\Http\Controllers\Api;

use Illuminate\Http\Request;

class SecretController
{
    public function update(Request $request)
    {
        $request->user('api')->update(['password' => $request->password]);
    }
}
PHP;

        $apiGuardHelper = <<<'PHP'
<?php

namespace App\Http\Controllers\Api;

class SecretController
{
    public function update($request)
    {
        auth('api')->user()->update(['password' => $request->password]);
    }
}
PHP;

        return [
            'model without the cast' => [[
                'app/Models/User.php' => self::UNCAST_MODEL,
                'app/Actions/Accounts/RegisterMember.php' => self::STATIC_CREATE_ACTION,
            ]],
            'cast to encrypted' => [[
                'app/Models/User.php' => self::ENCRYPTED_MODEL,
                'app/Actions/Accounts/RegisterMember.php' => self::STATIC_CREATE_ACTION,
            ]],
            'model chain leaves the project' => [[
                'app/Models/User.php' => $vendorParent,
                'app/Actions/Accounts/RegisterMember.php' => self::STATIC_CREATE_ACTION,
            ]],
            'unresolvable class' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'app/Actions/Accounts/RegisterCustomer.php' => $unresolvable,
            ]],
            'DB::table()->insert()' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'app/Actions/Accounts/ImportMember.php' => $queryBuilder,
            ]],
            'Eloquent builder update bypasses casts' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'app/Actions/Accounts/ResetMember.php' => $eloquentBuilderWrites,
            ]],
            'static insert bypasses casts' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'app/Actions/Accounts/ImportMember.php' => $staticInsert,
            ]],
            'untyped variable' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'app/Http/Controllers/Admin/MemberPasswordController.php' => $untyped,
            ]],
            'typed parameter reassigned' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'app/Http/Controllers/Admin/MemberPasswordController.php' => $reassigned,
            ]],
            'user() relation on an untyped model variable' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'app/Http/Controllers/Admin/OrderController.php' => $relationUser,
            ]],
            'config/auth.php names a model without the cast' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'app/Models/Admin.php' => $adminModel,
                'config/auth.php' => $adminConfig,
                'app/Http/Controllers/Account/PasswordController.php' => self::REQUEST_USER_CONTROLLER,
            ]],
            'config/auth.php model not statically resolvable' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'config/auth.php' => $dynamicConfig,
                'app/Http/Controllers/Account/PasswordController.php' => self::REQUEST_USER_CONTROLLER,
            ]],
            'config/auth.php provider uses the database driver' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'config/auth.php' => $databaseDriverConfig,
                'app/Http/Controllers/Account/PasswordController.php' => self::REQUEST_USER_CONTROLLER,
            ]],
            'non-default guard without config/auth.php' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'app/Http/Controllers/Staff/CredentialController.php' => $adminGuard,
            ]],
            'typed parameter rebound through a by-reference capture' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'app/Support/Resetter.php' => $byReference,
            ]],
            'closure parameter shadows the typed parameter' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'app/Support/Resetter.php' => $uncapturedClosure,
            ]],
            'relation create on a chain rooted at the class' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'app/Actions/Accounts/AddCredential.php' => $relationCreate,
            ]],
            'set mutator runs instead of the cast' => [[
                'app/Models/User.php' => $setMutator,
                'app/Actions/Accounts/RegisterMember.php' => self::STATIC_CREATE_ACTION,
            ]],
            'Attribute mutator runs instead of the cast' => [[
                'app/Models/User.php' => $attributeMutator,
                'app/Actions/Accounts/RegisterMember.php' => self::STATIC_CREATE_ACTION,
            ]],
            'guard-less user when another guard authenticates a model without the cast' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'app/Models/Operator.php' => $uncastOperator,
                'config/auth.php' => self::TWO_GUARD_AUTH_CONFIG,
                'app/Http/Controllers/Account/PasswordController.php' => self::REQUEST_USER_CONTROLLER,
            ]],
            'typed parameter whose project subclass drops the cast' => [[
                'app/Models/Account.php' => $abstractAccount,
                'app/Models/LegacyAccount.php' => $legacyAccount,
                'app/Actions/Accounts/ChangeAccountSecret.php' => $accountAction,
            ]],
            'typed parameter whose project subclass adds a set mutator' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'app/Models/ImportedUser.php' => $mutatingSubclass,
                'app/Http/Controllers/Admin/MemberPasswordController.php' => $typedUserAction,
            ]],
            'grandchild of the typed model drops the cast' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'app/Models/StaffUser.php' => "<?php\n\nnamespace App\\Models;\n\nclass StaffUser extends User\n{\n}\n",
                'app/Legacy/ContractorAccount.php' => "<?php\n\nnamespace App\\Legacy;\n\nuse App\\Models\\StaffUser as Base;\n\nclass ContractorAccount extends Base\n{\n    protected function casts(): array\n    {\n        return ['password' => 'string'];\n    }\n}\n",
                'app/Http/Controllers/Admin/MemberPasswordController.php' => $typedUserAction,
            ]],
            'anonymous class extends the typed model and drops the cast' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'app/Support/LegacyImporter.php' => <<<'PHP'
<?php

namespace App\Support;

use App\Models\User;

class LegacyImporter
{
    public function model(): User
    {
        return new class extends User
        {
            protected function casts(): array
            {
                return ['password' => 'string'];
            }
        };
    }
}
PHP,
                'app/Http/Controllers/Admin/MemberPasswordController.php' => $typedUserAction,
            ]],
            'a project file that may declare a subclass does not parse' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'app/Models/Broken.php' => "<?php\n\nnamespace App\\Models;\n\nclass Broken extends User {\n",
                'app/Http/Controllers/Admin/MemberPasswordController.php' => $typedUserAction,
            ]],
            'Sanctum token user without the cast' => [[
                'composer.json' => $sanctumComposer,
                'app/Models/User.php' => $tokenUser,
                'app/Models/ApiClient.php' => $tokenClient,
                'config/auth.php' => self::AUTH_CONFIG,
                'app/Http/Controllers/Account/PasswordController.php' => self::REQUEST_USER_CONTROLLER,
            ]],
            'sanctum-driver guard with no provider and a token user without the cast' => [[
                'composer.json' => $sanctumComposer,
                'app/Models/User.php' => $tokenUser,
                'app/Models/ApiClient.php' => $tokenClient,
                'config/auth.php' => $sanctumGuardConfig,
                'app/Http/Controllers/Account/PasswordController.php' => self::REQUEST_USER_CONTROLLER,
            ]],
            'session guard with no provider' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'config/auth.php' => str_replace("'driver' => 'sanctum', 'provider' => null", "'driver' => 'session', 'provider' => null", $sanctumGuardConfig),
                'app/Http/Controllers/Account/PasswordController.php' => self::REQUEST_USER_CONTROLLER,
            ]],
            'config/auth.php guards not readable' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'config/auth.php' => "<?php\n\nreturn ['guards' => require __DIR__.'/guards.php'];\n",
                'app/Http/Controllers/Account/PasswordController.php' => self::REQUEST_USER_CONTROLLER,
            ]],
            'sanctum-driver guard falls back to a stateful guard without the cast ($request->user)' => [[
                'composer.json' => $sanctumComposer,
                'app/Models/User.php' => $tokenUser,
                'app/Models/Customer.php' => $uncastCustomer,
                'config/auth.php' => $statefulCustomerConfig,
                'app/Http/Controllers/Api/SecretController.php' => $apiGuardRequest,
            ]],
            'sanctum-driver guard falls back to a stateful guard without the cast (auth helper)' => [[
                'composer.json' => $sanctumComposer,
                'app/Models/User.php' => $tokenUser,
                'app/Models/Customer.php' => $uncastCustomer,
                'config/auth.php' => $statefulCustomerConfig,
                'app/Http/Controllers/Api/SecretController.php' => $apiGuardHelper,
            ]],
        ];
    }

    /**
     * @dataProvider unprovenHashedCastWriteProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('unprovenHashedCastWriteProvider')]
    public function test_still_flags_raw_password_when_a_hashed_cast_is_not_proven(array $files): void
    {
        $this->assertGreaterThan(0, $this->plainTextPasswordIssueCount($files));
    }

    public function test_an_unreadable_directory_under_app_keeps_the_typed_parameter_finding_without_erroring(): void
    {
        if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
            $this->markTestSkipped('root reads a directory whatever its mode');
        }

        $dir = $this->createTempDirectory([
            'app/Models/User.php' => self::HASHED_METHOD_MODEL,
            'app/Sealed/Hidden.php' => "<?php\n\nnamespace App\\Sealed;\n\nclass Hidden extends \\App\\Models\\User {}\n",
            'app/Http/Controllers/Admin/MemberPasswordController.php' => <<<'PHP'
<?php

namespace App\Http\Controllers\Admin;

use App\Models\User;

class MemberPasswordController
{
    public function update($request, User $member)
    {
        $member->update(['password' => $request->password]);
    }
}
PHP,
        ]);
        chmod($dir.'/app/Sealed', 0000);

        try {
            $analyzer = $this->createAnalyzer();
            $analyzer->setBasePath($dir);
            $analyzer->setPaths(['app']);

            $result = $analyzer->analyze();

            $this->assertFailed($result);
            $this->assertHasIssueContaining('plain-text password', $result);
        } finally {
            chmod($dir.'/app/Sealed', 0755);
        }
    }

    /**
     * @return array<string, array{array<string, string>, array<int, string>}>
     */
    public static function excludedDeclarationProvider(): array
    {
        return [
            'excluded token owner without the cast' => [[
                'composer.json' => '{"require": {"laravel/sanctum": "^4.0"}}',
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'app/Models/ApiClient.php' => <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Laravel\Sanctum\HasApiTokens;

class ApiClient extends Model
{
    use HasApiTokens;
}
PHP,
                'app/Http/Controllers/Account/PasswordController.php' => self::REQUEST_USER_CONTROLLER,
            ], ['app/Models/ApiClient.php']],
            'excluded subclass that drops the cast' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'app/Legacy/LegacyUser.php' => <<<'PHP'
<?php

namespace App\Legacy;

use App\Models\User;

class LegacyUser extends User
{
    protected function casts(): array
    {
        return ['password' => 'string'];
    }
}
PHP,
                'app/Http/Controllers/Admin/MemberPasswordController.php' => <<<'PHP'
<?php

namespace App\Http\Controllers\Admin;

use App\Models\User;
use Illuminate\Http\Request;

class MemberPasswordController
{
    public function update(Request $request, User $member)
    {
        $member->update(['password' => $request->password]);
    }
}
PHP,
            ], ['app/Legacy/*']],
        ];
    }

    /**
     * Exclude patterns decide where findings are reported, not which classes exist.
     *
     * @dataProvider excludedDeclarationProvider
     *
     * @param  array<string, string>  $files
     * @param  array<int, string>  $excludes
     */
    #[DataProvider('excludedDeclarationProvider')]
    public function test_still_flags_raw_password_when_an_excluded_file_declares_an_unproven_model(array $files, array $excludes): void
    {
        $this->assertGreaterThan(0, $this->plainTextPasswordIssueCount($files, $excludes));
    }

    // ==================== Uninspected Password Writes ====================

    /**
     * A class body wrapped in a file that imports the model, the request and the DB facade.
     */
    private static function writer(string $body): string
    {
        return <<<PHP
<?php

namespace App\Actions\Accounts;

use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;

class CredentialWriter
{
{$body}
}
PHP;
    }

    /**
     * Writes Eloquent runs through setAttribute(), so a hashed cast on the model applies.
     *
     * @return array<string, array{string}>
     */
    public static function castingWriteProvider(): array
    {
        return [
            'forceFill on a typed model' => [self::writer(<<<'PHP'
    public function reset(User $member, array $input): void
    {
        $member->forceFill(['password' => $input['password']])->save();
    }
PHP)],
            'setAttribute on a typed model' => [self::writer(<<<'PHP'
    public function reset(User $member, array $input): void
    {
        $member->setAttribute('password', $input['password']);
        $member->save();
    }
PHP)],
            'setAttribute of a local on a typed model' => [self::writer(<<<'PHP'
    public function reset(User $member, Request $request): void
    {
        $password = $request->password;
        $member->setAttribute('password', $password);
        $member->save();
    }
PHP)],
            'updateQuietly on a typed model' => [self::writer(<<<'PHP'
    public function reset(User $member, array $input): void
    {
        $member->updateQuietly(['password' => $input['password']]);
    }
PHP)],
            'createQuietly on the model class' => [self::writer(<<<'PHP'
    public function store(array $input): void
    {
        User::createQuietly(['email' => $input['email'], 'password' => $input['password']]);
    }
PHP)],
            'forceCreateQuietly on the model class' => [self::writer(<<<'PHP'
    public function store(array $input): void
    {
        User::forceCreateQuietly(['email' => $input['email'], 'password' => $input['password']]);
    }
PHP)],
            'nullsafe update on the authenticated user' => [self::writer(<<<'PHP'
    public function change(Request $request): void
    {
        $request->user()?->update(['password' => $request->password]);
    }
PHP)],
            'nullsafe forceFill on the authenticated user' => [self::writer(<<<'PHP'
    public function change(Request $request): void
    {
        $request->user()?->forceFill(['password' => $request->password])->save();
    }
PHP)],
            'string() accessor written by create' => [self::writer(<<<'PHP'
    public function store(Request $request): void
    {
        User::create(['password' => $request->string('password')]);
    }
PHP)],
            'str() accessor written by update' => [self::writer(<<<'PHP'
    public function change(Request $request, User $member): void
    {
        $member->update(['password' => $request->str('password')]);
    }
PHP)],
            'validated() accessor written by fill' => [self::writer(<<<'PHP'
    public function change(Request $request, User $member): void
    {
        $member->fill(['password' => $request->validated('password')]);
    }
PHP)],
        ];
    }

    /**
     * Writes that go to the table as given, so no cast on the model applies.
     *
     * @return array<string, array{string}>
     */
    public static function castBypassingWriteProvider(): array
    {
        return [
            'insertGetId on a table' => [self::writer(<<<'PHP'
    public function store(array $input): int
    {
        return DB::table('users')->insertGetId(['email' => $input['email'], 'password' => $input['password']]);
    }
PHP)],
            'updateOrInsert with the password in the values' => [self::writer(<<<'PHP'
    public function store(array $input): void
    {
        DB::table('users')->updateOrInsert(['email' => $input['email']], ['password' => $input['password']]);
    }
PHP)],
            'updateOrInsert with the password in the attributes' => [self::writer(<<<'PHP'
    public function store(array $input): void
    {
        DB::table('users')->updateOrInsert(['email' => $input['email'], 'password' => $input['password']]);
    }
PHP)],
            'insertOrIgnore of one row' => [self::writer(<<<'PHP'
    public function store(array $input): void
    {
        DB::table('users')->insertOrIgnore(['email' => $input['email'], 'password' => $input['password']]);
    }
PHP)],
            'insertOrIgnore of several rows' => [self::writer(<<<'PHP'
    public function store(array $first, array $second): void
    {
        DB::table('users')->insertOrIgnore([
            ['email' => $first['email'], 'password' => $first['password']],
            ['email' => $second['email'], 'password' => $second['password']],
        ]);
    }
PHP)],
            'insert of several rows' => [self::writer(<<<'PHP'
    public function store(array $first, array $second): void
    {
        DB::table('users')->insert([
            ['email' => $first['email'], 'password' => $first['password']],
            ['email' => $second['email'], 'password' => $second['password']],
        ]);
    }
PHP)],
            'upsert of several rows on the model class' => [self::writer(<<<'PHP'
    public function store(array $input): void
    {
        User::upsert([['email' => $input['email'], 'password' => $input['password']]], ['email']);
    }
PHP)],
            'insertOrIgnore on the model class' => [self::writer(<<<'PHP'
    public function store(array $input): void
    {
        User::insertOrIgnore(['email' => $input['email'], 'password' => $input['password']]);
    }
PHP)],
            'insertGetId on a model query' => [self::writer(<<<'PHP'
    public function store(array $input): int
    {
        return User::query()->insertGetId(['email' => $input['email'], 'password' => $input['password']]);
    }
PHP)],
            'updateOrInsert on a constrained model query' => [self::writer(<<<'PHP'
    public function store(array $input): void
    {
        User::where('email', $input['email'])->updateOrInsert(['email' => $input['email']], ['password' => $input['password']]);
    }
PHP)],
        ];
    }

    /**
     * @dataProvider castingWriteProvider
     * @dataProvider castBypassingWriteProvider
     */
    #[DataProvider('castingWriteProvider')]
    #[DataProvider('castBypassingWriteProvider')]
    public function test_flags_raw_password_written_to_a_model_without_a_hashed_cast(string $writer): void
    {
        $this->assertSame(1, $this->plainTextPasswordIssueCount([
            'app/Models/User.php' => self::UNCAST_MODEL,
            'config/auth.php' => self::AUTH_CONFIG,
            'app/Actions/Accounts/CredentialWriter.php' => $writer,
        ]));
    }

    /**
     * @dataProvider castingWriteProvider
     */
    #[DataProvider('castingWriteProvider')]
    public function test_ignores_raw_password_a_casting_write_hands_to_a_hashed_model(string $writer): void
    {
        $this->skipUnlessInstalledLaravelHashes(['app/Models/User.php' => self::HASHED_METHOD_MODEL]);

        $this->assertSame(0, $this->plainTextPasswordIssueCount([
            'app/Models/User.php' => self::HASHED_METHOD_MODEL,
            'config/auth.php' => self::AUTH_CONFIG,
            'app/Actions/Accounts/CredentialWriter.php' => $writer,
        ]));
    }

    /**
     * @dataProvider castBypassingWriteProvider
     */
    #[DataProvider('castBypassingWriteProvider')]
    public function test_flags_raw_password_a_cast_bypassing_write_stores_even_on_a_hashed_model(string $writer): void
    {
        $this->assertSame(1, $this->plainTextPasswordIssueCount([
            'app/Models/User.php' => self::HASHED_METHOD_MODEL,
            'config/auth.php' => self::AUTH_CONFIG,
            'app/Actions/Accounts/CredentialWriter.php' => $writer,
        ]));
    }

    private const RESET_ACCOUNT_SECRET_ACTION = <<<'PHP'
<?php

namespace App\Actions\Accounts;

use App\Models\User;
use Illuminate\Support\Facades\Validator;

class ResetAccountSecret
{
    /**
     * @param  array<string, string>  $input
     */
    public function reset(User $member, array $input): void
    {
        Validator::make($input, [
            'password' => ['required', 'string', 'confirmed'],
        ])->validate();

        $member->forceFill([
            'password' => $input['password'],
        ])->save();
    }
}
PHP;

    /**
     * @return array<string, array{string}>
     */
    public static function starterKitModelProvider(): array
    {
        return [
            'casts() method' => [self::HASHED_METHOD_MODEL],
            '$casts property' => [self::HASHED_PROPERTY_MODEL],
        ];
    }

    /**
     * A starter-kit password reset action writes the raw password through forceFill() on a
     * typed user model that casts it to hashed.
     *
     * @dataProvider starterKitModelProvider
     */
    #[DataProvider('starterKitModelProvider')]
    public function test_ignores_a_starter_kit_force_fill_reset_on_a_hashed_model(string $model): void
    {
        $this->skipUnlessInstalledLaravelHashes(['app/Models/User.php' => $model]);

        $this->assertSame(0, $this->plainTextPasswordIssueCount([
            'app/Models/User.php' => $model,
            'app/Actions/Accounts/ResetAccountSecret.php' => self::RESET_ACCOUNT_SECRET_ACTION,
        ]));
    }

    public function test_flags_a_starter_kit_force_fill_reset_on_a_model_without_the_cast(): void
    {
        $this->assertSame(1, $this->plainTextPasswordIssueCount([
            'app/Models/User.php' => self::UNCAST_MODEL,
            'app/Actions/Accounts/ResetAccountSecret.php' => self::RESET_ACCOUNT_SECRET_ACTION,
        ]));
    }

    public function test_ignores_set_attribute_of_another_attribute_or_a_hashed_value(): void
    {
        $this->assertSame(0, $this->plainTextPasswordIssueCount([
            'app/Models/User.php' => self::UNCAST_MODEL,
            'app/Actions/Accounts/CredentialWriter.php' => self::writer(<<<'PHP'
    public function reset(User $member, array $input): void
    {
        $member->setAttribute('password', Hash::make($input['password']));
        $member->setAttribute('settings', ['password' => $input['password']]);
        $member->setAttribute('password_hint', $input['password']);
        $member->save();
    }
PHP),
        ]));
    }

    public function test_ignores_hashed_passwords_in_several_rows(): void
    {
        $this->assertSame(0, $this->plainTextPasswordIssueCount([
            'app/Actions/Accounts/CredentialWriter.php' => self::writer(<<<'PHP'
    public function store(array $first, array $second): void
    {
        DB::table('users')->insert([
            ['email' => $first['email'], 'password' => Hash::make($first['password'])],
            ['email' => $second['email'], 'password' => bcrypt($second['password'])],
        ]);
    }
PHP),
        ]));
    }

    public function test_flags_weak_hash_of_a_string_accessor_password(): void
    {
        $tempDir = $this->createTempDirectory([
            'app/Actions/Accounts/CredentialWriter.php' => self::writer(<<<'PHP'
    public function digest(Request $request): string
    {
        return md5($request->string('password'));
    }
PHP),
        ]);

        $analyzer = new PasswordSecurityAnalyzer($this->parser);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertHasIssueContaining('Weak hashing function md5() used for password', $result);
    }

    // ==================== Writes Through $this, Reset Callbacks and Stored Rows ====================

    private static function memberModel(string $cast, string $methods, string $class = 'User', string $extends = 'Authenticatable'): string
    {
        $casts = $cast === '' ? '' : "'password' => '{$cast}', ";

        return <<<PHP
<?php

namespace App\Models;

use Illuminate\Foundation\Auth\User as Authenticatable;

class {$class} extends {$extends}
{
    protected function casts(): array
    {
        return [{$casts}'email_verified_at' => 'datetime'];
    }

{$methods}
}
PHP;
    }

    private const THIS_FORCE_FILL = <<<'PHP'
    public function rotateSecret(string $password): void
    {
        $this->forceFill(['password' => $password])->save();
    }
PHP;

    private const THIS_SET_ATTRIBUTE = <<<'PHP'
    public function rotateSecret(string $password): void
    {
        $this->setAttribute('password', $password);
        $this->save();
    }
PHP;

    private const THIS_UPDATE = <<<'PHP'
    public function rotateSecret(string $password): void
    {
        $this->update(['password' => $password]);
    }
PHP;

    private const THIS_IN_INNER_CLOSURE = <<<'PHP'
    public function rotateLater(string $password): \Closure
    {
        return fn () => $this->forceFill(['password' => $password])->save();
    }
PHP;

    private const PARENT_SET_ATTRIBUTE = <<<'PHP'
    public function rotateSecret(string $password): void
    {
        parent::setAttribute('password', $password);
        parent::forceFill(['password' => $password]);
        static::update(['password' => $password]);
    }
PHP;

    /**
     * @return array<string, array{array<string, string>}>
     */
    public static function hashedThisWriteProvider(): array
    {
        $child = fn (string $methods): string => <<<PHP
<?php

namespace App\Models;

class Account extends User
{
{$methods}
}
PHP;

        return [
            'forceFill on $this' => [['app/Models/User.php' => self::memberModel('hashed', self::THIS_FORCE_FILL)]],
            'setAttribute on $this' => [['app/Models/User.php' => self::memberModel('hashed', self::THIS_SET_ATTRIBUTE)]],
            'update on $this' => [['app/Models/User.php' => self::memberModel('hashed', self::THIS_UPDATE)]],
            'arrow function inheriting $this' => [['app/Models/User.php' => self::memberModel('hashed', self::THIS_IN_INNER_CLOSURE)]],
            'final model' => [['app/Models/User.php' => str_replace('class User', 'final class User', self::memberModel('hashed', self::THIS_FORCE_FILL))]],
            '$this in a subclass of the hashed model' => [[
                'app/Models/User.php' => self::memberModel('hashed', ''),
                'app/Models/Account.php' => $child(self::THIS_FORCE_FILL),
            ]],
            'parent:: and static:: in a subclass of the hashed model' => [[
                'app/Models/User.php' => self::memberModel('hashed', ''),
                'app/Models/Account.php' => $child(self::PARENT_SET_ATTRIBUTE),
            ]],
        ];
    }

    /**
     * @dataProvider hashedThisWriteProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('hashedThisWriteProvider')]
    public function test_ignores_raw_password_written_through_this_on_a_hashed_model(array $files): void
    {
        $this->skipUnlessInstalledLaravelHashes($files);

        $this->assertSame(0, $this->plainTextPasswordIssueCount($files));
    }

    /**
     * @return array<string, array{array<string, string>, int}>
     */
    public static function unprovenThisWriteProvider(): array
    {
        return [
            'forceFill on $this without the cast' => [['app/Models/User.php' => self::memberModel('', self::THIS_FORCE_FILL)], 1],
            'setAttribute on $this without the cast' => [['app/Models/User.php' => self::memberModel('', self::THIS_SET_ATTRIBUTE)], 1],
            'parent:: and static:: without the cast' => [['app/Models/User.php' => self::memberModel('', self::PARENT_SET_ATTRIBUTE)], 3],
            'a subclass drops the cast' => [[
                'app/Models/User.php' => self::memberModel('hashed', self::THIS_FORCE_FILL),
                'app/Models/Account.php' => str_replace(
                    'use Illuminate\Foundation\Auth\User as Authenticatable;',
                    '',
                    self::memberModel('string', '', 'Account', 'User'),
                ),
            ], 1],
            'a static closure does not hold $this' => [['app/Models/User.php' => self::memberModel('hashed', <<<'PHP'
    public function rotateLater(string $password): \Closure
    {
        return static function () use ($password) {
            $this->forceFill(['password' => $password])->save();
        };
    }
PHP)], 1],
            'a closure the method rebinds' => [['app/Models/User.php' => self::memberModel('hashed', <<<'PHP'
    public function rotateOn(object $other, string $password): void
    {
        \Closure::bind(function () use ($password) {
            $this->forceFill(['password' => $password])->save();
        }, $other)();
    }
PHP)], 1],
            '$this in a class that is not a model' => [['app/Services/SecretStore.php' => <<<'PHP'
<?php

namespace App\Services;

class SecretStore
{
    public function rotateSecret(string $password): void
    {
        $this->update(['password' => $password]);
    }

    public function update(array $values): void
    {
    }
}
PHP], 1],
        ];
    }

    /**
     * @dataProvider unprovenThisWriteProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('unprovenThisWriteProvider')]
    public function test_still_flags_raw_password_written_through_this_when_the_cast_is_unproven(array $files, int $expected): void
    {
        $this->assertSame($expected, $this->plainTextPasswordIssueCount($files));
    }

    private const RESET_CONTROLLER = <<<'PHP'
<?php

namespace App\Http\Controllers\Auth;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Password;

class NewSecretController
{
    public function store(Request $request)
    {
        return Password::reset($request->only('email', 'password', 'token'), function ($member, $password) {
            $member->forceFill(['password' => $password])->save();
        });
    }
}
PHP;

    private const RESET_COMPONENT = <<<'PHP'
<?php

namespace App\Livewire\Auth;

use Illuminate\Support\Facades\Password;

class ChooseSecret
{
    public string $password = '';

    public function resetSecret(): void
    {
        Password::broker('members')->reset(['email' => 'x'], function ($member) {
            $member->forceFill(['password' => $this->password])->save();
        });

        app('auth.password')->broker()->reset(['email' => 'x'], fn ($member) => $member->update(['password' => $this->password]));
    }
}
PHP;

    private const BROKER_AUTH_CONFIG = <<<'PHP'
<?php

return [
    'defaults' => ['guard' => 'web', 'passwords' => env('AUTH_PASSWORD_BROKER', 'members')],
    'guards' => [
        'web' => ['driver' => 'session', 'provider' => 'people'],
    ],
    'providers' => [
        'people' => ['driver' => 'eloquent', 'model' => App\Models\User::class],
        'vault' => ['driver' => 'database', 'table' => 'users'],
    ],
    'passwords' => [
        'members' => ['provider' => 'people', 'table' => 'password_reset_tokens'],
        'archived' => ['provider' => 'vault', 'table' => 'password_reset_tokens'],
    ],
];
PHP;

    /**
     * @return array<string, array{array<string, string>}>
     */
    public static function hashedResetCallbackProvider(): array
    {
        return [
            'Password::reset with the default broker' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'config/auth.php' => self::BROKER_AUTH_CONFIG,
                'app/Http/Controllers/Auth/NewSecretController.php' => self::RESET_CONTROLLER,
            ]],
            'Password::reset with config/auth.php unpublished' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'app/Http/Controllers/Auth/NewSecretController.php' => self::RESET_CONTROLLER,
            ]],
            'Password::reset with no defaults or passwords key on Laravel 11+' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'config/auth.php' => <<<'PHP'
<?php

return [
    'guards' => ['web' => ['driver' => 'session', 'provider' => 'users']],
    'providers' => ['users' => ['driver' => 'eloquent', 'model' => App\Models\User::class]],
];
PHP,
                'app/Http/Controllers/Auth/NewSecretController.php' => self::RESET_CONTROLLER,
            ]],
            'named and resolved brokers writing a component property' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'config/auth.php' => self::BROKER_AUTH_CONFIG,
                'app/Livewire/Auth/ChooseSecret.php' => self::RESET_COMPONENT,
            ]],
        ];
    }

    /**
     * @dataProvider hashedResetCallbackProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('hashedResetCallbackProvider')]
    public function test_ignores_raw_password_a_reset_callback_writes_to_the_hashed_broker_model(array $files): void
    {
        $this->skipUnlessInstalledLaravelHashes($files);

        $this->assertSame(0, $this->plainTextPasswordIssueCount($files));
    }

    /**
     * @return array<string, array{array<string, string>, int}>
     */
    public static function unprovenResetCallbackProvider(): array
    {
        return [
            'broker model without the cast' => [[
                'app/Models/User.php' => self::UNCAST_MODEL,
                'config/auth.php' => self::BROKER_AUTH_CONFIG,
                'app/Http/Controllers/Auth/NewSecretController.php' => self::RESET_CONTROLLER,
            ], 1],
            'broker on a database provider' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'config/auth.php' => self::BROKER_AUTH_CONFIG,
                'app/Http/Controllers/Auth/NewSecretController.php' => str_replace('Password::reset(', "Password::broker('archived')->reset(", self::RESET_CONTROLLER),
            ], 1],
            'defaults without a passwords broker' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'config/auth.php' => self::AUTH_CONFIG,
                'app/Http/Controllers/Auth/NewSecretController.php' => self::RESET_CONTROLLER,
            ], 1],
            'broker the config does not declare' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'config/auth.php' => self::BROKER_AUTH_CONFIG,
                'app/Http/Controllers/Auth/NewSecretController.php' => str_replace('Password::reset(', "Password::broker('staff')->reset(", self::RESET_CONTROLLER),
            ], 1],
            'callback parameter reassigned' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'config/auth.php' => self::BROKER_AUTH_CONFIG,
                'app/Http/Controllers/Auth/NewSecretController.php' => str_replace(
                    '$member->forceFill(',
                    '$member = $request->user(\'other\'); $member->forceFill(',
                    self::RESET_CONTROLLER,
                ),
            ], 1],
            'a password rule object, not the facade' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'config/auth.php' => self::BROKER_AUTH_CONFIG,
                'app/Http/Controllers/Auth/NewSecretController.php' => str_replace(
                    'use Illuminate\Support\Facades\Password;',
                    'use Illuminate\Validation\Rules\Password;',
                    self::RESET_CONTROLLER,
                ),
            ], 1],
            'the second callback parameter' => [[
                'app/Models/User.php' => self::HASHED_METHOD_MODEL,
                'config/auth.php' => self::BROKER_AUTH_CONFIG,
                'app/Http/Controllers/Auth/NewSecretController.php' => str_replace(
                    '$member->forceFill([',
                    '$password->forceFill([',
                    self::RESET_CONTROLLER,
                ),
            ], 1],
        ];
    }

    /**
     * @dataProvider unprovenResetCallbackProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('unprovenResetCallbackProvider')]
    public function test_still_flags_raw_password_a_reset_callback_writes_when_the_broker_model_is_unproven(array $files, int $expected): void
    {
        $this->assertSame($expected, $this->plainTextPasswordIssueCount($files));
    }

    private static function migration(string $body): string
    {
        return <<<PHP
<?php

namespace App\Console\Commands;

use App\Models\LegacyMember;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class ImportMembers
{
{$body}
}
PHP;
    }

    private const LEGACY_MODEL = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class LegacyMember extends Model
{
}
PHP;

    /**
     * @return array<string, array{string}>
     */
    public static function storedHashCopyProvider(): array
    {
        return [
            'foreach over a table query into updateOrInsert' => [self::migration(<<<'PHP'
    public function handle(): void
    {
        foreach (DB::table('legacy_members')->get() as $legacy) {
            DB::table('users')->updateOrInsert(['email' => $legacy->email], ['password' => $legacy->password]);
        }
    }
PHP)],
            'foreach over a query result variable into insert' => [self::migration(<<<'PHP'
    public function handle(): void
    {
        $rows = DB::connection('legacy')->table('members')->where('active', true)->cursor();

        foreach ($rows as $legacy) {
            DB::table('users')->insert(['email' => $legacy->email, 'password' => $legacy->password]);
        }
    }
PHP)],
            'foreach over Model::all()' => [self::migration(<<<'PHP'
    public function handle(): void
    {
        foreach (LegacyMember::all() as $legacy) {
            DB::table('users')->insert(['email' => $legacy->email, 'password' => $legacy->password]);
        }
    }
PHP)],
            'chunk callback rows' => [self::migration(<<<'PHP'
    public function handle(): void
    {
        LegacyMember::query()->chunk(100, function ($batch) {
            foreach ($batch as $legacy) {
                DB::table('users')->insertOrIgnore(['email' => $legacy->email, 'password' => $legacy->password]);
            }
        });
    }
PHP)],
            'each callback on a lazy query' => [self::migration(<<<'PHP'
    public function handle(): void
    {
        DB::table('legacy_members')->lazyById()->each(function ($legacy) {
            DB::table('users')->insert(['email' => $legacy->email, 'password' => $legacy->password]);
        });
    }
PHP)],
            'a row read with first()' => [self::migration(<<<'PHP'
    public function handle(string $email): void
    {
        $legacy = DB::table('legacy_members')->where('email', $email)->first();

        DB::table('users')->insert(['email' => $email, 'password' => $legacy->password]);
    }
PHP)],
            'a model read with findOrFail()' => [self::migration(<<<'PHP'
    public function handle(int $id): void
    {
        $legacy = LegacyMember::findOrFail($id);

        DB::table('users')->insertGetId(['email' => $legacy->email, 'password' => $legacy->password]);
    }
PHP)],
        ];
    }

    /**
     * @dataProvider storedHashCopyProvider
     */
    #[DataProvider('storedHashCopyProvider')]
    public function test_ignores_a_stored_password_copied_from_another_row(string $importer): void
    {
        $this->assertSame(0, $this->plainTextPasswordIssueCount([
            'app/Models/LegacyMember.php' => self::LEGACY_MODEL,
            'app/Console/Commands/ImportMembers.php' => $importer,
        ]));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function unprovenStoredRowProvider(): array
    {
        return [
            'a request property' => [self::migration(<<<'PHP'
    public function handle(Request $request): void
    {
        DB::table('users')->insert(['email' => $request->email, 'password' => $request->password]);
    }
PHP)],
            'an object parameter' => [self::migration(<<<'PHP'
    public function handle(object $payload): void
    {
        DB::table('users')->insert(['email' => $payload->email, 'password' => $payload->password]);
    }
PHP)],
            'a foreach value rebound later' => [self::migration(<<<'PHP'
    public function handle(Request $request): void
    {
        foreach (DB::table('legacy_members')->get() as $legacy) {
            $legacy = $request;
            DB::table('users')->insert(['password' => $legacy->password]);
        }
    }
PHP)],
            'a foreach over an array that is not a query' => [self::migration(<<<'PHP'
    public function handle(array $payloads): void
    {
        foreach ($payloads as $legacy) {
            DB::table('users')->insert(['password' => $legacy->password]);
        }
    }
PHP)],
            'first() on a class that is not a model' => [self::migration(<<<'PHP'
    public function handle(): void
    {
        $legacy = \App\Support\Inbox::first();

        DB::table('users')->insert(['password' => $legacy->password]);
    }
PHP)],
        ];
    }

    /**
     * @dataProvider unprovenStoredRowProvider
     */
    #[DataProvider('unprovenStoredRowProvider')]
    public function test_still_flags_a_password_property_of_an_unproven_row(string $importer): void
    {
        $this->assertSame(1, $this->plainTextPasswordIssueCount([
            'app/Models/LegacyMember.php' => self::LEGACY_MODEL,
            'app/Console/Commands/ImportMembers.php' => $importer,
        ]));
    }

    // ==================== Round 3: Mutated Rows, Query Roots, Traits, Request Helpers, Mutators ====================

    /**
     * @return array<string, array{string, int}>
     */
    public static function unprovenStoredCopyProvider(): array
    {
        return [
            'a model mass-filled before the copy' => [self::migration(<<<'PHP'
    public function handle(Request $request, int $id): void
    {
        $account = LegacyMember::findOrFail($id);
        $account->fill($request->all());

        DB::table('password_history')->insert(['user_id' => $id, 'password' => $account->password]);
    }
PHP), 1],
            'a row whose password is overwritten before the copy' => [self::migration(<<<'PHP'
    public function handle(Request $request): void
    {
        foreach (DB::table('legacy_members')->get() as $legacy) {
            $legacy->password = $request->password;
            DB::table('users')->insert(['password' => $legacy->password]);
        }
    }
PHP), 2],
            'a row handed to another method before the copy' => [self::migration(<<<'PHP'
    public function handle(): void
    {
        $legacy = DB::table('legacy_members')->first();
        $this->scrub($legacy);

        DB::table('users')->insert(['password' => $legacy->password]);
    }
PHP), 1],
            'hydrated models are not stored rows' => [self::migration(<<<'PHP'
    public function handle(Request $request): void
    {
        LegacyMember::hydrate($request->input('members'))->each(function ($member) {
            DB::table('users')->insert(['email' => $member->email, 'password' => $member->password]);
        });
    }
PHP), 1],
            'hydrate on a model query' => [self::migration(<<<'PHP'
    public function handle(Request $request): void
    {
        foreach (LegacyMember::query()->hydrate($request->input('members'))->all() as $member) {
            DB::table('users')->insert(['password' => $member->password]);
        }

        LegacyMember::query()->hydrate($request->input('members'))->each(fn ($member) => DB::table('users')->insert(['password' => $member->password]));
    }
PHP), 2],
            'a model built with make()' => [self::migration(<<<'PHP'
    public function handle(Request $request): void
    {
        $member = LegacyMember::make($request->all());

        DB::table('users')->insert(['password' => $member->password]);
    }
PHP), 1],
        ];
    }

    /**
     * @dataProvider unprovenStoredCopyProvider
     */
    #[DataProvider('unprovenStoredCopyProvider')]
    public function test_still_flags_a_password_property_of_a_row_that_may_not_be_stored(string $importer, int $expected): void
    {
        $this->assertSame($expected, $this->plainTextPasswordIssueCount([
            'app/Models/LegacyMember.php' => self::LEGACY_MODEL,
            'app/Console/Commands/ImportMembers.php' => $importer,
        ]));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function storedCopyQueryRootProvider(): array
    {
        return [
            'each on a constrained model query' => [self::migration(<<<'PHP'
    public function handle(): void
    {
        LegacyMember::where('active', true)->each(function ($legacy) {
            DB::table('users')->insert(['password' => $legacy->password]);
        });
    }
PHP)],
            'cursor on an ordered model query, reading the key' => [self::migration(<<<'PHP'
    public function handle(): void
    {
        foreach (LegacyMember::query()->latest()->cursor() as $legacy) {
            DB::table('users')->insert(['legacy_id' => $legacy->getKey(), 'password' => $legacy->password]);
        }
    }
PHP)],
        ];
    }

    /**
     * @dataProvider storedCopyQueryRootProvider
     */
    #[DataProvider('storedCopyQueryRootProvider')]
    public function test_ignores_a_stored_password_read_through_a_known_query_entry(string $importer): void
    {
        $this->assertSame(0, $this->plainTextPasswordIssueCount([
            'app/Models/LegacyMember.php' => self::LEGACY_MODEL,
            'app/Console/Commands/ImportMembers.php' => $importer,
        ]));
    }

    private const CHANGES_SECRET_TRAIT = <<<'PHP'
<?php

namespace App\Models\Concerns;

trait ChangesSecret
{
    public function changeSecret(string $password): void
    {
        $this->forceFill(['password' => $password])->save();
    }
}
PHP;

    private static function traitUser(string $class, string $cast, string $trait = 'ChangesSecret'): string
    {
        $casts = $cast === '' ? '' : "'password' => '{$cast}'";

        return <<<PHP
<?php

namespace App\Models;

use App\Models\Concerns\\{$trait};
use Illuminate\Foundation\Auth\User as Authenticatable;

class {$class} extends Authenticatable
{
    use {$trait};

    protected function casts(): array
    {
        return [{$casts}];
    }
}
PHP;
    }

    /**
     * @return array<string, array{array<string, string>, int}>
     */
    public static function traitThisWriteProvider(): array
    {
        return [
            'used only by a hashed model' => [[
                'app/Models/Concerns/ChangesSecret.php' => self::CHANGES_SECRET_TRAIT,
                'app/Models/User.php' => self::traitUser('User', 'hashed'),
            ], 0],
            'used by a hashed model through another trait' => [[
                'app/Models/Concerns/ChangesSecret.php' => self::CHANGES_SECRET_TRAIT,
                'app/Models/Concerns/ManagesAccount.php' => <<<'PHP'
<?php

namespace App\Models\Concerns;

trait ManagesAccount
{
    use ChangesSecret;
}
PHP,
                'app/Models/User.php' => self::traitUser('User', 'hashed', 'ManagesAccount'),
            ], 0],
            'also used by a model without the cast' => [[
                'app/Models/Concerns/ChangesSecret.php' => self::CHANGES_SECRET_TRAIT,
                'app/Models/User.php' => self::traitUser('User', 'hashed'),
                'app/Models/Operator.php' => self::traitUser('Operator', ''),
            ], 1],
            'used by no class' => [[
                'app/Models/Concerns/ChangesSecret.php' => self::CHANGES_SECRET_TRAIT,
                'app/Models/User.php' => self::memberModel('hashed', ''),
            ], 1],
        ];
    }

    /**
     * @dataProvider traitThisWriteProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('traitThisWriteProvider')]
    public function test_resolves_this_in_a_trait_to_the_classes_using_it(array $files, int $expected): void
    {
        if ($expected === 0) {
            $this->skipUnlessInstalledLaravelHashes($files);
        }

        $this->assertSame($expected, $this->plainTextPasswordIssueCount($files));
    }

    /**
     * @return array<string, array{string, int}>
     */
    public static function requestHelperProvider(): array
    {
        $file = fn (string $import, string $value): string => <<<PHP
<?php

namespace App\Actions\Accounts;

use App\Models\User;
{$import}

class RegisterMember
{
    public function handle(): void
    {
        User::create(['email' => 'member@example.test', 'password' => {$value}]);
    }
}
PHP;

        return [
            'request() helper with the key' => [$file('', "request('password')"), 1],
            'request()->string()' => [$file('', "request()->string('password')"), 1],
            'request()->validated()' => [$file('', "request()->validated('password')"), 1],
            'Request facade input()' => [$file('use Illuminate\Support\Facades\Request;', "Request::input('password')"), 1],
            'Request facade str()' => [$file('use Illuminate\Support\Facades\Request;', "Request::str('password')"), 1],
            'global Request alias get()' => [$file('', "\\Request::get('password')"), 1],
            'request() helper with another key' => [$file('', "request('password_hint')"), 0],
            'a project class named Request' => [$file('use App\Support\Request;', "Request::input('password')"), 0],
        ];
    }

    /**
     * @dataProvider requestHelperProvider
     */
    #[DataProvider('requestHelperProvider')]
    public function test_reads_the_request_helper_and_facade_as_raw_input(string $action, int $expected): void
    {
        $this->assertSame($expected, $this->plainTextPasswordIssueCount([
            'app/Models/User.php' => self::UNCAST_MODEL,
            'app/Actions/Accounts/RegisterMember.php' => $action,
        ]));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function rawAttributesModelProvider(): array
    {
        return [
            'hashed model' => [self::HASHED_METHOD_MODEL],
            'model without the cast' => [self::UNCAST_MODEL],
        ];
    }

    /**
     * @dataProvider rawAttributesModelProvider
     */
    #[DataProvider('rawAttributesModelProvider')]
    public function test_flags_raw_password_written_with_set_raw_attributes(string $model): void
    {
        $this->assertSame(1, $this->plainTextPasswordIssueCount([
            'app/Models/User.php' => $model,
            'app/Actions/Accounts/CredentialWriter.php' => self::writer(<<<'PHP'
    public function change(Request $request, User $member): void
    {
        $member->setRawAttributes(['email' => $member->email, 'password' => $request->password]);
        $member->save();
    }
PHP),
        ]));
    }

    private static function mutatorModel(string $mutator, string $cast = ''): string
    {
        $casts = $cast === '' ? '' : "'password' => '{$cast}'";

        return <<<PHP
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Casts\Attribute;
use Illuminate\Foundation\Auth\User as Authenticatable;
use Illuminate\Support\Facades\Hash;

class User extends Authenticatable
{
    protected function casts(): array
    {
        return [{$casts}];
    }

{$mutator}
}
PHP;
    }

    private const HASHING_SET_MUTATOR = <<<'PHP'
    public function setPasswordAttribute($value): void
    {
        $this->attributes['password'] = Hash::make($value);
    }
PHP;

    private const MUTATOR_WRITES = <<<'PHP'
    public function change(Request $request, User $member): void
    {
        $member->forceFill(['password' => $request->password])->save();
        $member->setAttribute('password', $request->password);
        $member->update(['password' => $request->password]);
        User::create(['password' => $request->password]);
    }
PHP;

    /**
     * @return array<string, array{string}>
     */
    public static function hashingMutatorProvider(): array
    {
        return [
            'set mutator hashing with Hash::make()' => [self::mutatorModel(self::HASHING_SET_MUTATOR)],
            'set mutator hashing with a hashed cast too' => [self::mutatorModel(self::HASHING_SET_MUTATOR, 'hashed')],
            'Attribute set arrow function hashing' => [self::mutatorModel(<<<'PHP'
    protected function password(): Attribute
    {
        return Attribute::make(set: fn ($value) => Hash::make($value));
    }
PHP)],
            'Attribute set closure hashing with bcrypt()' => [self::mutatorModel(<<<'PHP'
    protected function password(): Attribute
    {
        return Attribute::make(
            get: fn ($value) => $value,
            set: function ($value) {
                return bcrypt($value);
            },
        );
    }
PHP)],
        ];
    }

    /**
     * @dataProvider hashingMutatorProvider
     */
    #[DataProvider('hashingMutatorProvider')]
    public function test_ignores_raw_password_a_hashing_set_mutator_receives(string $model): void
    {
        $this->assertSame(0, $this->plainTextPasswordIssueCount([
            'app/Models/User.php' => $model,
            'app/Actions/Accounts/CredentialWriter.php' => self::writer(self::MUTATOR_WRITES),
        ]));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function unprovenMutatorProvider(): array
    {
        return [
            'set mutator storing the value' => [self::mutatorModel(<<<'PHP'
    public function setPasswordAttribute($value): void
    {
        $this->attributes['password'] = $value;
    }
PHP, 'hashed')],
            'set mutator hashing on one branch only' => [self::mutatorModel(<<<'PHP'
    public function setPasswordAttribute($value): void
    {
        if (strlen($value) === 60) {
            $this->attributes['password'] = $value;

            return;
        }

        $this->attributes['password'] = Hash::make($value);
    }
PHP)],
            'set mutator writing another key' => [self::mutatorModel(<<<'PHP'
    public function setPasswordAttribute($value): void
    {
        $this->attributes['secret'] = Hash::make($value);
        $this->attributes[$this->column()] = $value;
    }
PHP)],
            'Attribute with no set' => [self::mutatorModel(<<<'PHP'
    protected function password(): Attribute
    {
        return Attribute::make(get: fn ($value) => $value);
    }
PHP)],
            'Attribute set returning the value' => [self::mutatorModel(<<<'PHP'
    protected function password(): Attribute
    {
        return Attribute::make(set: fn ($value) => trim($value));
    }
PHP)],
        ];
    }

    /**
     * @dataProvider unprovenMutatorProvider
     */
    #[DataProvider('unprovenMutatorProvider')]
    public function test_still_flags_raw_password_when_the_set_mutator_does_not_prove_hashing(string $model): void
    {
        $this->assertSame(4, $this->plainTextPasswordIssueCount([
            'app/Models/User.php' => $model,
            'app/Actions/Accounts/CredentialWriter.php' => self::writer(self::MUTATOR_WRITES),
        ]));
    }

    public function test_flags_a_cast_bypassing_write_on_a_model_with_a_hashing_mutator(): void
    {
        $this->assertSame(1, $this->plainTextPasswordIssueCount([
            'app/Models/User.php' => self::mutatorModel(self::HASHING_SET_MUTATOR),
            'app/Actions/Accounts/CredentialWriter.php' => self::writer(<<<'PHP'
    public function store(Request $request): void
    {
        DB::table('users')->insert(['password' => $request->password]);
    }
PHP),
        ]));
    }

    public function test_finds_a_subclass_of_a_class_whose_name_is_not_ascii(): void
    {
        $this->assertSame(1, $this->plainTextPasswordIssueCount([
            'app/Models/User.php' => self::HASHED_METHOD_MODEL,
            'app/Legacy/Gäste.php' => <<<'PHP'
<?php

namespace App\Legacy;

use App\Models\User;

class Gäste extends User
{
}
PHP,
            'app/Legacy/Ältere.php' => <<<'PHP'
<?php

namespace App\Legacy;

class Ältere extends Gäste
{
    protected function casts(): array
    {
        return ['password' => 'string'];
    }
}
PHP,
            'app/Http/Controllers/Admin/MemberPasswordController.php' => <<<'PHP'
<?php

namespace App\Http\Controllers\Admin;

use App\Models\User;
use Illuminate\Http\Request;

class MemberPasswordController
{
    public function update(Request $request, User $member)
    {
        $member->update(['password' => $request->password]);
    }
}
PHP,
        ]));
    }

    // ==================== Round 4: Mutator Rules, Stored-Row Models, Raw Links, Request Helper ====================

    private static function passwordTrait(string $name, string $body): string
    {
        return <<<PHP
<?php

namespace App\Models\Concerns;

use Illuminate\Support\Facades\Hash;

trait {$name}
{
{$body}
}
PHP;
    }

    /**
     * @return array<string, array{array<string, string>, int}>
     */
    public static function mutatorRuleProvider(): array
    {
        $model = fn (string $mutator, string $cast = ''): array => ['app/Models/User.php' => self::mutatorModel($mutator, $cast)];

        return [
            'Attribute method without a return type is no mutator' => [$model(<<<'PHP'
    protected function password()
    {
        return Attribute::make(set: fn ($value) => Hash::make($value));
    }
PHP), 4],
            'Attribute method without a return type leaves the hashed cast to decide' => [$model(<<<'PHP'
    protected function password()
    {
        return Attribute::make(set: fn ($value) => $value);
    }
PHP, 'hashed'), 0],
            'return type naming another Attribute class' => [['app/Models/User.php' => str_replace(
                'use Illuminate\Database\Eloquent\Casts\Attribute;',
                'use App\Support\Attribute;',
                self::mutatorModel(<<<'PHP'
    protected function password(): Attribute
    {
        return Attribute::make(set: fn ($value) => Hash::make($value));
    }
PHP),
            )], 4],
            'Laravel return type built from another Attribute class' => [$model(<<<'PHP'
    protected function password(): Attribute
    {
        return \App\Support\Attribute::make(set: fn ($value) => Hash::make($value));
    }
PHP), 4],
            'getter-only Attribute on a hashed model' => [$model(<<<'PHP'
    protected function password(): Attribute
    {
        return Attribute::make(get: fn ($value) => $value);
    }
PHP, 'hashed'), 0],
            'set hashing on one ternary branch' => [$model(<<<'PHP'
    protected function password(): Attribute
    {
        return Attribute::make(set: fn ($value) => app()->isLocal() ? $value : Hash::make($value));
    }
PHP), 4],
            'setter hashing only the coalesce fallback' => [$model(<<<'PHP'
    public function setPasswordAttribute($value): void
    {
        $this->attributes['password'] = $value ?? Hash::make(str()->random());
    }
PHP), 4],
            'setter destructuring the raw value in' => [$model(<<<'PHP'
    public function setPasswordAttribute($value): void
    {
        $this->attributes['password'] = Hash::make($value);
        [$this->attributes['password']] = [$value];
    }
PHP), 4],
            'setter writing through a dynamic property name' => [$model(<<<'PHP'
    public function setPasswordAttribute($value): void
    {
        $this->attributes['password'] = Hash::make($value);
        $this->{'attributes'}['password'] = $value;
    }
PHP), 4],
            'setter calling setRawAttributes' => [$model(<<<'PHP'
    public function setPasswordAttribute($value): void
    {
        $this->attributes['password'] = Hash::make($value);
        $this->setRawAttributes(['password' => $value] + $this->getAttributes());
    }
PHP), 4],
            'setter hashing on every branch' => [$model(<<<'PHP'
    public function setPasswordAttribute($value): void
    {
        $this->attributes['password'] = $value === null ? Hash::make(str()->random()) : Hash::make($value);
    }
PHP), 0],
            'raw setter in a trait of a hashed model' => [[
                'app/Models/Concerns/LegacyPassword.php' => self::passwordTrait('LegacyPassword', <<<'PHP'
    public function setPasswordAttribute($value): void
    {
        $this->attributes['password'] = $value;
    }
PHP),
                'app/Models/User.php' => self::mutatorModel('    use Concerns\LegacyPassword;', 'hashed'),
            ], 4],
            'raw setter in a trait used by a trait of a hashed model' => [[
                'app/Models/Concerns/LegacyPassword.php' => self::passwordTrait('LegacyPassword', <<<'PHP'
    public function setPasswordAttribute($value): void
    {
        $this->attributes['password'] = $value;
    }
PHP),
                'app/Models/Concerns/Account.php' => self::passwordTrait('Account', '    use LegacyPassword;'),
                'app/Models/User.php' => self::mutatorModel('    use Concerns\Account;', 'hashed'),
            ], 4],
            'hashing setter in a trait' => [[
                'app/Models/Concerns/HashesPassword.php' => self::passwordTrait('HashesPassword', <<<'PHP'
    public function setPasswordAttribute($value): void
    {
        $this->attributes['password'] = Hash::make($value);
    }
PHP),
                'app/Models/User.php' => self::mutatorModel('    use Concerns\HashesPassword;'),
            ], 0],
            'a trait that cannot be read on a hashed model' => [
                $model('    use Concerns\MissingPasswordRules;', 'hashed'),
                4,
            ],
        ];
    }

    /**
     * @dataProvider mutatorRuleProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('mutatorRuleProvider')]
    public function test_follows_the_mutator_laravel_runs_for_the_password(array $files, int $expected): void
    {
        if ($expected === 0) {
            $this->skipUnlessInstalledLaravelHashes($files);
        }

        $this->assertSame($expected, $this->plainTextPasswordIssueCount([
            ...$files,
            'app/Actions/Accounts/CredentialWriter.php' => self::writer(self::MUTATOR_WRITES),
        ]));
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function transformedStoredRowProvider(): array
    {
        $copy = self::migration(<<<'PHP'
    public function handle(int $id): void
    {
        $pending = \App\Models\PendingSignup::findOrFail($id);

        DB::table('users')->insert(['email' => $pending->email, 'password' => $pending->password]);
    }
PHP);

        $model = fn (string $body): string => <<<PHP
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Casts\Attribute;
use Illuminate\Database\Eloquent\Model;

class PendingSignup extends Model
{
{$body}
}
PHP;

        return [
            'encrypted cast' => [$model("    protected \$casts = ['password' => 'encrypted'];"), $copy],
            'get accessor method' => [$model(<<<'PHP'
    public function getPasswordAttribute($value): string
    {
        return decrypt($value);
    }
PHP), $copy],
            'Attribute with a get' => [$model(<<<'PHP'
    protected function password(): Attribute
    {
        return Attribute::make(get: fn ($value) => decrypt($value));
    }
PHP), $copy],
            'selectRaw binding a request value' => [$model(''), self::migration(<<<'PHP'
    public function handle(Request $request): void
    {
        $row = DB::table('users')->selectRaw('? as password', [$request->password])->first();

        DB::table('users')->insert(['password' => $row->password]);
    }
PHP)],
        ];
    }

    /**
     * @dataProvider transformedStoredRowProvider
     */
    #[DataProvider('transformedStoredRowProvider')]
    public function test_still_flags_a_password_read_from_a_row_that_may_not_hold_the_stored_value(string $model, string $importer): void
    {
        $this->assertSame(1, $this->plainTextPasswordIssueCount([
            'app/Models/PendingSignup.php' => $model,
            'app/Console/Commands/ImportMembers.php' => $importer,
        ]));
    }

    public function test_ignores_a_password_copied_from_a_model_that_neither_casts_nor_accesses_it(): void
    {
        $this->assertSame(0, $this->plainTextPasswordIssueCount([
            'app/Models/PendingSignup.php' => <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class PendingSignup extends Model
{
    protected $casts = ['confirmed_at' => 'datetime'];
}
PHP,
            'app/Console/Commands/ImportMembers.php' => self::migration(<<<'PHP'
    public function handle(int $id): void
    {
        $pending = \App\Models\PendingSignup::findOrFail($id);

        DB::table('users')->insert(['email' => $pending->email, 'password' => $pending->password]);
    }
PHP),
        ]));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function namespacedRequestFunctionProvider(): array
    {
        return [
            'a request() declared in the namespace' => [<<<'PHP'
<?php

namespace App\Actions\Accounts;

use App\Models\User;

function request(string $key): string
{
    return config('defaults.'.$key);
}

class RegisterMember
{
    public function handle(): void
    {
        User::create(['email' => 'member@example.test', 'password' => request('password')]);
    }
}
PHP],
            'a request() imported with use function' => [<<<'PHP'
<?php

namespace App\Actions\Accounts;

use App\Models\User;
use function App\Support\Defaults\request;

class RegisterMember
{
    public function handle(): void
    {
        User::create(['email' => 'member@example.test', 'password' => request('password')]);
    }
}
PHP],
        ];
    }

    /**
     * @dataProvider namespacedRequestFunctionProvider
     */
    #[DataProvider('namespacedRequestFunctionProvider')]
    public function test_ignores_a_request_function_that_is_not_the_helper(string $action): void
    {
        $this->assertSame(0, $this->plainTextPasswordIssueCount([
            'app/Models/User.php' => self::UNCAST_MODEL,
            'app/Actions/Accounts/RegisterMember.php' => $action,
        ]));
    }

    public function test_reads_a_fully_qualified_request_helper_in_a_namespace(): void
    {
        $this->assertSame(1, $this->plainTextPasswordIssueCount([
            'app/Models/User.php' => self::UNCAST_MODEL,
            'app/Actions/Accounts/RegisterMember.php' => <<<'PHP'
<?php

namespace App\Actions\Accounts;

use App\Models\User;

class RegisterMember
{
    public function handle(): void
    {
        User::create(['email' => 'member@example.test', 'password' => \request('password')]);
    }
}
PHP,
        ]));
    }

    public function test_reads_files_afresh_on_a_second_run(): void
    {
        $this->skipUnlessInstalledLaravelHashes(['app/Models/User.php' => self::HASHED_METHOD_MODEL]);

        $dir = $this->createTempDirectory([
            'app/Models/User.php' => self::HASHED_METHOD_MODEL,
            'app/Legacy/Archive.php' => "<?php\n\nnamespace App\\Legacy;\n\nclass Archive\n{\n}\n",
            'app/Http/Controllers/Admin/MemberPasswordController.php' => <<<'PHP'
<?php

namespace App\Http\Controllers\Admin;

use App\Models\User;
use Illuminate\Http\Request;

class MemberPasswordController
{
    public function update(Request $request, User $member)
    {
        $member->update(['password' => $request->password]);
    }
}
PHP,
        ]);

        $analyzer = new PasswordSecurityAnalyzer($this->parser);
        $analyzer->setBasePath($dir);
        $analyzer->setPaths(['app']);

        $count = function () use ($analyzer): int {
            $issues = array_filter(
                $analyzer->analyze()->getIssues(),
                fn ($issue): bool => ($issue->metadata['issue_type'] ?? null) === 'plain_text_password',
            );

            return count($issues);
        };

        $this->assertSame(0, $count());

        file_put_contents($dir.'/app/Legacy/Archive.php', <<<'PHP'
<?php

namespace App\Legacy;

use App\Models\User;

class Archive extends User
{
    protected function casts(): array
    {
        return ['password' => 'string'];
    }
}
PHP);
        // The parser keys its cache on the modification time, which has a one-second grain.
        touch($dir.'/app/Legacy/Archive.php', time() + 5);
        clearstatcache();

        $this->assertSame(1, $count());
    }

    // ==================== Round 5: Nullable Attribute Unions, Callback Rows, Hashed Variables, Outside Traits ====================

    /**
     * @return array<string, array{string, string, int}>
     */
    public static function attributeUnionProvider(): array
    {
        $method = fn (string $type): string => <<<PHP
    protected function password(): {$type}
    {
        return Attribute::make(set: fn (string \$value) => trim(\$value));
    }
PHP;

        return [
            'Attribute|null' => [$method('Attribute|null'), 'hashed', 4],
            'null|Attribute' => [$method('null|Attribute'), 'hashed', 4],
            'Attribute|another class' => [$method('Attribute|\App\Support\Secret'), 'hashed', 0],
        ];
    }

    /**
     * Laravel reads a mutator's return type with ReflectionNamedType, which PHP gives for a
     * class unioned with null but not for a union of two classes.
     *
     * @dataProvider attributeUnionProvider
     */
    #[DataProvider('attributeUnionProvider')]
    public function test_reads_a_nullable_attribute_union_as_a_mutator(string $mutator, string $cast, int $expected): void
    {
        if ($expected === 0) {
            $this->skipUnlessInstalledLaravelHashes(['app/Models/User.php' => self::mutatorModel($mutator, $cast)]);
        }

        $this->assertSame($expected, $this->plainTextPasswordIssueCount([
            'app/Models/User.php' => self::mutatorModel($mutator, $cast),
            'app/Actions/Accounts/CredentialWriter.php' => self::writer(self::MUTATOR_WRITES),
        ]));
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function changedStoredRowProvider(): array
    {
        $plain = self::LEGACY_MODEL;

        return [
            'get accessor typed Attribute|null' => [<<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Casts\Attribute;
use Illuminate\Database\Eloquent\Model;

class LegacyMember extends Model
{
    protected function password(): Attribute|null
    {
        return Attribute::make(get: fn ($value) => decrypt($value));
    }
}
PHP, self::migration(<<<'PHP'
    public function handle(int $id): void
    {
        $legacy = LegacyMember::findOrFail($id);

        DB::table('users')->insert(['password' => $legacy->password]);
    }
PHP)],
            'each callback filling the row' => [$plain, self::migration(<<<'PHP'
    public function handle(Request $request): void
    {
        LegacyMember::query()->each(function ($member) use ($request) {
            $member->fill($request->all());
            DB::table('legacy_accounts')->insert(['password' => $member->password]);
        });
    }
PHP)],
            'chunk rows changed before the loop' => [$plain, self::migration(<<<'PHP'
    public function handle(Request $request): void
    {
        LegacyMember::query()->chunk(100, function ($batch) use ($request) {
            $batch->transform(fn ($row) => $request->user());

            foreach ($batch as $legacy) {
                DB::table('users')->insert(['password' => $legacy->password]);
            }
        });
    }
PHP)],
            'fetched rows changed before the loop' => [$plain, self::migration(<<<'PHP'
    public function handle(Request $request): void
    {
        $rows = DB::table('legacy_members')->get();
        $rows->push((object) ['password' => $request->password]);

        foreach ($rows as $legacy) {
            DB::table('users')->insert(['password' => $legacy->password]);
        }
    }
PHP)],
        ];
    }

    /**
     * @dataProvider changedStoredRowProvider
     */
    #[DataProvider('changedStoredRowProvider')]
    public function test_still_flags_a_copy_from_rows_the_function_may_change(string $model, string $importer): void
    {
        $this->assertSame(1, $this->plainTextPasswordIssueCount([
            'app/Models/LegacyMember.php' => $model,
            'app/Console/Commands/ImportMembers.php' => $importer,
        ]));
    }

    private const HASHED_VARIABLE_WRITES = <<<'PHP'
        $member->forceFill(['password' => $password])->save();
        $member->setAttribute('password', $password);
        $member->update(['password' => $password]);
        User::create(['password' => $password]);
PHP;

    /**
     * @return array<string, array{string, int}>
     */
    public static function passwordVariableProvider(): array
    {
        $method = fn (string $setup, string $params = 'array $input'): string => self::writer(
            "    public function change(User \$member, {$params}): void\n    {\n{$setup}\n".self::HASHED_VARIABLE_WRITES."\n    }",
        );

        return [
            'hashed once' => [$method("        \$password = Hash::make(\$input['password']);"), 0],
            'hashed on both branches' => [$method("        \$password = isset(\$input['password']) ? Hash::make(\$input['password']) : bcrypt(str()->random());"), 0],
            'hashed on one branch' => [$method("        \$password = isset(\$input['legacy']) ? \$input['password'] : Hash::make(\$input['password']);"), 4],
            'hashed then replaced' => [$method("        \$password = Hash::make(\$input['password']);\n        \$password .= \$input['suffix'];"), 4],
            'a parameter' => [$method('', 'string $password'), 4],
            'destructured' => [$method("        [\$password] = [Hash::make(\$input['password'])];\n        [\$password] = [\$input['password']];"), 4],
            'extracted' => [$method("        \$password = Hash::make(\$input['password']);\n        extract(\$input);"), 4],
            'a variable variable' => [$method("        \$password = Hash::make(\$input['password']);\n        \$name = 'password';\n        \$\$name = \$input['password'];"), 4],
            'captured by reference' => [$method("        \$password = Hash::make(\$input['password']);\n        \$reset = function () use (&\$password, \$input) {\n            \$password = \$input['password'];\n        };\n        \$reset();"), 5],
            'never assigned' => [$method(''), 4],
        ];
    }

    /**
     * @dataProvider passwordVariableProvider
     */
    #[DataProvider('passwordVariableProvider')]
    public function test_reads_a_password_variable_as_raw_unless_every_assignment_hashes(string $writer, int $expected): void
    {
        $this->assertSame($expected, $this->plainTextPasswordIssueCount([
            'app/Models/User.php' => self::UNCAST_MODEL,
            'app/Actions/Accounts/CredentialWriter.php' => $writer,
        ]));
    }

    /**
     * Traits outside the project are located through Composer's autoloader and parsed, never
     * included, so one whose file would fatal on load is only unproven.
     *
     * @return array<string, array{string, int}>
     */
    public static function outsideTraitProvider(): array
    {
        return [
            'a trait whose file would fatal on include' => [<<<'PHP'
<?php

namespace Fixture\Outside;

trait SecretHelpers
{
    use \Fixture\Missing\Unloadable;
}
PHP, 4],
            'a trait with no password mutator' => [<<<'PHP'
<?php

namespace Fixture\Outside;

trait SecretHelpers
{
    public function rotateSecretToken(): string
    {
        return bin2hex(random_bytes(16));
    }
}
PHP, 0],
            'a trait with a raw set mutator' => [<<<'PHP'
<?php

namespace Fixture\Outside;

trait SecretHelpers
{
    public function setPasswordAttribute($value): void
    {
        $this->attributes['password'] = $value;
    }
}
PHP, 4],
        ];
    }

    /**
     * @dataProvider outsideTraitProvider
     */
    #[DataProvider('outsideTraitProvider')]
    public function test_reads_a_trait_outside_the_project_without_loading_it(string $trait, int $expected): void
    {
        if ($expected === 0) {
            $this->skipUnlessInstalledLaravelHashes(['app/Models/User.php' => self::mutatorModel('', 'hashed')]);
        }

        $library = $this->createTempDirectory(['src/SecretHelpers.php' => $trait]);
        $loader = new ClassLoader;
        $loader->addPsr4('Fixture\\Outside\\', $library.'/src');
        $loader->register();

        try {
            $this->assertSame($expected, $this->plainTextPasswordIssueCount([
                'app/Models/User.php' => self::mutatorModel('    use \Fixture\Outside\SecretHelpers;', 'hashed'),
                'app/Actions/Accounts/CredentialWriter.php' => self::writer(self::MUTATOR_WRITES),
            ]));
            $this->assertFalse(trait_exists('Fixture\\Outside\\SecretHelpers', false));
        } finally {
            $loader->unregister();
        }
    }

    // ==================== Round 6: Assignment Lines, Trait Adaptations, Aliases ====================

    /**
     * @return array<string, array{string, int}>
     */
    public static function localAssignmentProvider(): array
    {
        $controller = fn (string $body): string => <<<PHP
<?php

namespace App\\Http\\Controllers;

use App\\Models\\User;
use Illuminate\\Http\\Request;
use Illuminate\\Support\\Facades\\Hash;

class ShareController
{
{$body}
}
PHP;

        return [
            'validated() checked against a hash' => [$controller(<<<'PHP'
    public function verify(Request $request, $share)
    {
        $password = $request->validated('password');

        if (! Hash::check($password, $share->password_hash)) {
            abort(403);
        }
    }
PHP), 0],
            'request() helper into a local' => [$controller(<<<'PHP'
    public function verify($share)
    {
        $password = request('password');

        return Hash::check($password, $share->password_hash);
    }
PHP), 0],
            'string() into a local array' => [$controller(<<<'PHP'
    public function verify(Request $request)
    {
        $credentials['password'] = $request->string('password');

        return auth()->attempt($credentials);
    }
PHP), 0],
            'input() into a local, as before' => [$controller(<<<'PHP'
    public function verify(Request $request, $share)
    {
        $password = $request->input('password');

        return $share->unlock($password);
    }
PHP), 1],
            'validated() into a model property' => [$controller(<<<'PHP'
    public function update(Request $request, User $member)
    {
        $member->password = $request->validated('password');
        $member->save();
    }
PHP), 1],
            'validated() into an array that is created' => [$controller(<<<'PHP'
    public function store(Request $request)
    {
        $data['password'] = $request->validated('password');

        User::create($data);
    }
PHP), 1],
            'validated() through a local into create' => [$controller(<<<'PHP'
    public function store(Request $request)
    {
        $secret = $request->validated('password');

        User::create(['password' => $secret]);
    }
PHP), 1],
        ];
    }

    /**
     * @dataProvider localAssignmentProvider
     */
    #[DataProvider('localAssignmentProvider')]
    public function test_counts_the_new_raw_inputs_only_as_written_values(string $controller, int $expected): void
    {
        $this->assertSame($expected, $this->plainTextPasswordIssueCount([
            'app/Models/User.php' => self::UNCAST_MODEL,
            'app/Http/Controllers/ShareController.php' => $controller,
        ]));
    }

    private const TYPED_UPDATE_CONTROLLER = <<<'PHP'
<?php

namespace App\Http\Controllers\Admin;

use App\Models\User;
use Illuminate\Http\Request;

final class MemberPasswordController
{
    public function update(Request $request, User $member)
    {
        $member->update(['password' => $request->password]);
    }
}
PHP;

    private static function finalHashedUser(string $preamble, string $uses): string
    {
        return <<<PHP
<?php

namespace App\\Models;

use App\\Models\\Concerns\\LegacyPassword;
use Illuminate\\Database\\Eloquent\\Factories\\HasFactory;
use Illuminate\\Foundation\\Auth\\User as Authenticatable;
use Illuminate\\Notifications\\Notifiable;

{$preamble}

final class User extends Authenticatable
{
{$uses}

    protected function casts(): array
    {
        return ['password' => 'hashed'];
    }
}
PHP;
    }

    /**
     * @return array<string, array{array<string, string>, int}>
     */
    public static function traitLookupProvider(): array
    {
        $legacy = self::passwordTrait('LegacyPassword', <<<'PHP'
    public function legacyPassword($value): void
    {
        $this->attributes['password'] = $value;
    }
PHP);

        return [
            'an adaptation of an unrelated method' => [[
                'app/Models/User.php' => self::finalHashedUser('', "    use HasFactory, Notifiable {\n        notify as protected baseNotify;\n    }"),
            ], 0],
            'an alias that names the set mutator' => [[
                'app/Models/Concerns/LegacyPassword.php' => $legacy,
                'app/Models/User.php' => self::finalHashedUser('', "    use LegacyPassword {\n        legacyPassword as setPasswordAttribute;\n    }"),
            ], 1],
            'a trait declared in the model file' => [[
                'app/Models/User.php' => self::finalHashedUser("trait HasUuid\n{\n    public function newUniqueId(): string\n    {\n        return (string) \\Illuminate\\Support\\Str::uuid();\n    }\n}", '    use HasUuid;'),
            ], 0],
            'a raw set mutator in a trait declared in the model file' => [[
                'app/Models/User.php' => self::finalHashedUser("trait HasUuid\n{\n    public function setPasswordAttribute(\$value): void\n    {\n        \$this->attributes['password'] = \$value;\n    }\n}", '    use HasUuid;'),
            ], 1],
            'two traits supplying different password methods' => [[
                'app/Models/Concerns/MasksPassword.php' => self::passwordTrait('MasksPassword', "    public function password(): string\n    {\n        return '********';\n    }"),
                'app/Models/Concerns/HintsPassword.php' => self::passwordTrait('HintsPassword', "    public function password(): string\n    {\n        return 'hint';\n    }"),
                'app/Models/User.php' => self::finalHashedUser('', '    use \App\Models\Concerns\MasksPassword, \App\Models\Concerns\HintsPassword;'),
            ], 1],
            'a set mutator aliased from a trait that cannot be read' => [[
                'app/Models/Concerns/HashesPassword.php' => self::passwordTrait('HashesPassword', "    public function setPasswordAttribute(\$value): void\n    {\n        \$this->attributes['password'] = Hash::make(\$value);\n    }"),
                'app/Models/User.php' => self::finalHashedUser('', "    use \\App\\Models\\Concerns\\HashesPassword, \\Vendor\\Package\\SecretHelpers {\n        \\App\\Models\\Concerns\\HashesPassword::setPasswordAttribute insteadof \\Vendor\\Package\\SecretHelpers;\n        \\Vendor\\Package\\SecretHelpers::storeSecret as setPasswordAttribute;\n    }"),
            ], 1],
        ];
    }

    /**
     * @dataProvider traitLookupProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('traitLookupProvider')]
    public function test_looks_up_trait_methods_as_php_resolves_them(array $files, int $expected): void
    {
        if ($expected === 0) {
            $this->skipUnlessInstalledLaravelHashes($files);
        }

        $this->assertSame($expected, $this->plainTextPasswordIssueCount([
            ...$files,
            'app/Http/Controllers/Admin/MemberPasswordController.php' => self::TYPED_UPDATE_CONTROLLER,
        ]));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function aliasedStoredRowProvider(): array
    {
        return [
            'a destructuring write to the row' => [self::migration(<<<'PHP'
    public function handle(Request $request): void
    {
        $row = DB::table('legacy_members')->first();
        [$row->password] = [$request->password];

        DB::table('users')->insert(['password' => $row->password]);
    }
PHP)],
            'a reference to the row password' => [self::migration(<<<'PHP'
    public function handle(Request $request): void
    {
        $row = DB::table('legacy_members')->first();
        $slot = &$row->password;
        $slot = $request->input('secret');

        DB::table('users')->insert(['password' => $row->password]);
    }
PHP)],
            'extract() in the function' => [self::migration(<<<'PHP'
    public function handle(Request $request): void
    {
        $row = DB::table('legacy_members')->first();
        extract(['row' => $request]);

        DB::table('users')->insert(['password' => $row->password]);
    }
PHP)],
            'an included file' => [self::migration(<<<'PHP'
    public function handle(string $patch): void
    {
        $row = DB::table('legacy_members')->first();
        include $patch;

        DB::table('users')->insert(['password' => $row->password]);
    }
PHP)],
            'rows handed on in another loop' => [self::migration(<<<'PHP'
    public function handle(Request $request): void
    {
        $members = DB::table('legacy_members')->get();

        foreach ($members as $member) {
            $this->overwrite($member, $request);
        }

        foreach ($members as $row) {
            DB::table('users')->insert(['password' => $row->password]);
        }
    }
PHP)],
        ];
    }

    /**
     * @dataProvider aliasedStoredRowProvider
     */
    #[DataProvider('aliasedStoredRowProvider')]
    public function test_still_flags_a_copy_from_a_row_the_function_may_change_indirectly(string $importer): void
    {
        $this->assertSame(1, $this->plainTextPasswordIssueCount([
            'app/Models/LegacyMember.php' => self::LEGACY_MODEL,
            'app/Console/Commands/ImportMembers.php' => $importer,
        ]));
    }

    public function test_still_flags_a_hashed_password_variable_with_a_reference_taken(): void
    {
        $this->assertSame(4, $this->plainTextPasswordIssueCount([
            'app/Models/User.php' => self::UNCAST_MODEL,
            'app/Actions/Accounts/CredentialWriter.php' => self::writer(
                "    public function change(User \$member, array \$input): void\n    {\n"
                ."        \$password = Hash::make(\$input['password']);\n"
                ."        \$alias = &\$password;\n"
                ."        \$alias = \$input['secret'];\n"
                .self::HASHED_VARIABLE_WRITES."\n    }",
            ),
        ]));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function thisAliasSetterProvider(): array
    {
        return [
            '$this assigned to a local' => [<<<'PHP'
    public function setPasswordAttribute($value): void
    {
        $this->attributes['password'] = Hash::make($value);
        $self = $this;
        $self->attributes['password'] = $value;
    }
PHP],
            '$this passed to tap()' => [<<<'PHP'
    public function setPasswordAttribute($value): void
    {
        $this->attributes['password'] = Hash::make($value);
        tap($this, fn ($model) => $model->attributes['password'] = $value);
    }
PHP],
        ];
    }

    /**
     * @dataProvider thisAliasSetterProvider
     */
    #[DataProvider('thisAliasSetterProvider')]
    public function test_still_flags_raw_password_when_the_setter_aliases_this(string $setter): void
    {
        $this->assertSame(4, $this->plainTextPasswordIssueCount([
            'app/Models/User.php' => self::mutatorModel($setter),
            'app/Actions/Accounts/CredentialWriter.php' => self::writer(self::MUTATOR_WRITES),
        ]));
    }

    // ==================== Round 7: Class-Wide Trait Resolution, Receivers, Scoped Proofs ====================

    private const HASHES_PASSWORD_TRAIT = <<<'PHP'
    public function setPasswordAttribute($value): void
    {
        $this->attributes['password'] = Hash::make($value);
    }
PHP;

    private const STORES_PASSWORD_TRAIT = <<<'PHP'
    public function setPasswordAttribute($value): void
    {
        $this->attributes['password'] = $value;
    }
PHP;

    private static function finalUser(string $uses): string
    {
        return <<<PHP
<?php

namespace App\\Models;

use App\\Models\\Concerns\\HashesPassword;
use App\\Models\\Concerns\\StoresPassword;
use Illuminate\\Foundation\\Auth\\User as Authenticatable;

final class User extends Authenticatable
{
{$uses}
}
PHP;
    }

    /**
     * @return array<string, array{string, int}>
     */
    public static function classWideTraitProvider(): array
    {
        return [
            'insteadof in a later use picks the raw setter' => ["    use HashesPassword;\n    use StoresPassword {\n        StoresPassword::setPasswordAttribute insteadof HashesPassword;\n    }", 1],
            'insteadof picks the hashing setter' => ["    use HashesPassword, StoresPassword {\n        HashesPassword::setPasswordAttribute insteadof StoresPassword;\n    }", 0],
            'a visibility-only alias keeps the hashing setter' => ["    use HashesPassword {\n        setPasswordAttribute as protected;\n    }", 0],
            'two setters left in conflict' => ['    use HashesPassword, StoresPassword;', 1],
            'an alias adding the raw setter' => ["    use HashesPassword {\n        HashesPassword::setPasswordAttribute insteadof StoresPassword;\n    }\n    use StoresPassword {\n        StoresPassword::setPasswordAttribute as protected storeRaw;\n    }", 0],
        ];
    }

    /**
     * @dataProvider classWideTraitProvider
     */
    #[DataProvider('classWideTraitProvider')]
    public function test_resolves_trait_methods_across_the_class_as_php_does(string $uses, int $expected): void
    {
        $this->assertSame($expected, $this->plainTextPasswordIssueCount([
            'app/Models/Concerns/HashesPassword.php' => self::passwordTrait('HashesPassword', self::HASHES_PASSWORD_TRAIT),
            'app/Models/Concerns/StoresPassword.php' => self::passwordTrait('StoresPassword', self::STORES_PASSWORD_TRAIT),
            'app/Models/User.php' => self::finalUser($uses),
            'app/Http/Controllers/Admin/MemberPasswordController.php' => self::TYPED_UPDATE_CONTROLLER,
        ]));
    }

    /**
     * @return array<string, array{string, string, int}>
     */
    public static function propertyReceiverProvider(): array
    {
        return [
            'request() into a plain class property' => ['app/Support/Credentials.php', <<<'PHP'
<?php

namespace App\Support;

final class Credentials
{
    public string $password = '';

    public function capture(): void
    {
        $this->password = request('password');
    }
}
PHP, 0],
            'string() into a form object property' => ['app/Livewire/Forms/SignInForm.php', <<<'PHP'
<?php

namespace App\Livewire\Forms;

use Livewire\Form;

class SignInForm extends Form
{
    public string $password = '';

    public function capture(): void
    {
        $this->password = request()->string('password');
    }
}
PHP, 0],
            'input() into a plain class property, as before' => ['app/Support/Credentials.php', <<<'PHP'
<?php

namespace App\Support;

final class Credentials
{
    public string $password = '';

    public function capture($request): void
    {
        $this->password = $request->input('password');
    }
}
PHP, 1],
            'a hashed variable into a plain class property' => ['app/Support/Credentials.php', <<<'PHP'
<?php

namespace App\Support;

use Illuminate\Support\Facades\Hash;

final class Credentials
{
    public string $password = '';

    public function capture($request): void
    {
        $password = Hash::make($request->input('password'));
        $this->password = $password;
    }
}
PHP, 0],
            'a stored row password into an untyped object' => ['app/Support/Credentials.php', <<<'PHP'
<?php

namespace App\Support;

use Illuminate\Support\Facades\DB;

final class Credentials
{
    public function copy($target): void
    {
        $row = DB::table('legacy_members')->first();
        $target->password = $row->password;
    }
}
PHP, 0],
            'request() into a typed model property' => ['app/Support/Credentials.php', <<<'PHP'
<?php

namespace App\Support;

use App\Models\User;

final class Credentials
{
    public function capture(User $member): void
    {
        $member->password = request('password');
        $member->save();
    }
}
PHP, 1],
            'validated() into $this on a model' => ['app/Models/Operator.php', <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Operator extends Model
{
    public function changeSecret($request): void
    {
        $this->password = $request->validated('password');
        $this->save();
    }
}
PHP, 1],
        ];
    }

    /**
     * @dataProvider propertyReceiverProvider
     */
    #[DataProvider('propertyReceiverProvider')]
    public function test_reads_the_new_inputs_on_a_property_only_of_a_model(string $path, string $class, int $expected): void
    {
        $this->assertSame($expected, $this->plainTextPasswordIssueCount([
            'app/Models/User.php' => self::UNCAST_MODEL,
            $path => $class,
        ]));
    }

    public function test_a_scoped_hashed_password_wins_over_a_raw_one_elsewhere_in_the_file(): void
    {
        $this->assertSame(1, $this->plainTextPasswordIssueCount([
            'app/Models/User.php' => self::UNCAST_MODEL,
            'app/Http/Controllers/AccountController.php' => <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;

class AccountController
{
    public function login(Request $request)
    {
        $password = $request->input('password');

        session(['pending_password' => $password]);
    }

    public function reset(Request $request, User $user)
    {
        $password = Hash::make($request->input('password'));
        $user->forceFill(['password' => $password])->save();
        $user->password = $password;
    }
}
PHP,
        ]));
    }

    public function test_compact_does_not_unprove_a_hashed_password_variable(): void
    {
        $this->assertSame(0, $this->plainTextPasswordIssueCount([
            'app/Models/User.php' => self::UNCAST_MODEL,
            'app/Http/Controllers/ProfileController.php' => <<<'PHP'
<?php

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;

class ProfileController
{
    public function update(Request $request, User $user)
    {
        $password = Hash::make($request->input('password'));
        $user->forceFill(['password' => $password])->save();

        return view('profile.edit', compact('user'));
    }
}
PHP,
        ]));
    }

    /**
     * @return array<string, array{string, int}>
     */
    public static function selectedColumnProvider(): array
    {
        $copy = fn (string $select): string => self::migration(<<<PHP
    public function handle(Request \$request): void
    {
        \$row = DB::table('legacy_members')->{$select}->first();

        DB::table('users')->insert(['password' => \$row->password]);
    }
PHP);

        return [
            'a raw expression selected as password' => [$copy("select('id', DB::raw(\"'\".\$request->input('secret').\"' as password\"))"), 1],
            'a selected column list' => [$copy("addSelect(['id', 'password'])"), 0],
            'selected column names' => [$copy("select('id', 'password')"), 0],
        ];
    }

    /**
     * @dataProvider selectedColumnProvider
     */
    #[DataProvider('selectedColumnProvider')]
    public function test_reads_rows_as_stored_only_when_their_columns_are_selected_by_name(string $importer, int $expected): void
    {
        $this->assertSame($expected, $this->plainTextPasswordIssueCount([
            'app/Models/LegacyMember.php' => self::LEGACY_MODEL,
            'app/Console/Commands/ImportMembers.php' => $importer,
        ]));
    }

    // ==================== Round 8: Shared Traits, Per-Class Descendants, Widened Inputs ====================

    /**
     * @return array<string, array{array<string, string>, int}>
     */
    public static function sharedTraitProvider(): array
    {
        $profile = self::passwordTrait('HasProfile', "    use HashesPassword;\n\n    public function profileUrl(): string\n    {\n        return '/profile';\n    }");
        $abstract = self::passwordTrait('RequiresPassword', '    abstract public function setPasswordAttribute($value): void;');

        return [
            'the same trait setter reached through two traits' => [[
                'app/Models/Concerns/HashesPassword.php' => self::passwordTrait('HashesPassword', self::HASHES_PASSWORD_TRAIT),
                'app/Models/Concerns/HasProfile.php' => $profile,
                'app/Models/User.php' => str_replace('Concerns\StoresPassword;', 'Concerns\HasProfile;', self::finalUser('    use HashesPassword, HasProfile;')),
            ], 0],
            'an abstract setter beside a hashing one' => [[
                'app/Models/Concerns/HashesPassword.php' => self::passwordTrait('HashesPassword', self::HASHES_PASSWORD_TRAIT),
                'app/Models/Concerns/RequiresPassword.php' => $abstract,
                'app/Models/User.php' => str_replace('Concerns\StoresPassword;', 'Concerns\RequiresPassword;', self::finalUser('    use RequiresPassword, HashesPassword;')),
            ], 0],
            'an abstract setter beside a raw one' => [[
                'app/Models/Concerns/StoresPassword.php' => self::passwordTrait('StoresPassword', self::STORES_PASSWORD_TRAIT),
                'app/Models/Concerns/RequiresPassword.php' => $abstract,
                'app/Models/User.php' => str_replace('Concerns\HashesPassword;', 'Concerns\RequiresPassword;', self::finalUser('    use RequiresPassword, StoresPassword;')),
            ], 1],
        ];
    }

    /**
     * @dataProvider sharedTraitProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('sharedTraitProvider')]
    public function test_reads_one_trait_method_reached_twice_as_one(array $files, int $expected): void
    {
        $this->assertSame($expected, $this->plainTextPasswordIssueCount([
            ...$files,
            'app/Http/Controllers/Admin/MemberPasswordController.php' => self::TYPED_UPDATE_CONTROLLER,
        ]));
    }

    public function test_searches_each_class_for_its_own_descendants(): void
    {
        $tempDir = $this->createTempDirectory([
            'app/Models/User.php' => self::HASHED_METHOD_MODEL,
            'app/Models/Admin.php' => "<?php\n\nnamespace App\\Models;\n\nclass Admin extends User\n{\n}\n",
            'app/Models/SuperAdmin.php' => "<?php\n\nnamespace App\\Models;\n\nclass SuperAdmin extends Admin\n{\n    protected function casts(): array\n    {\n        return ['password' => 'string'];\n    }\n}\n",
            'app/Legacy/User.php' => "<?php\n\nnamespace App\\Legacy;\n\nuse Illuminate\\Database\\Eloquent\\Model;\n\nclass User extends Model\n{\n}\n",
            'app/Http/Writers.php' => <<<'PHP'
<?php

namespace App\Http;

use Illuminate\Http\Request;

class Writers
{
    public function legacy(Request $request, \App\Legacy\User $member): void
    {
        $member->update(['password' => $request->password]);
    }

    public function member(Request $request, \App\Models\User $member): void
    {
        $member->update(['password' => $request->password]);
    }

    public function admin(Request $request, \App\Models\Admin $member): void
    {
        $member->update(['password' => $request->password]);
    }

    public function memberAgain(Request $request, \App\Models\User $member): void
    {
        $member->update(['password' => $request->password]);
    }
}
PHP,
        ]);

        $analyzer = new PasswordSecurityAnalyzer($this->parser);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $lines = [];
        foreach ($analyzer->analyze()->getIssues() as $issue) {
            if (($issue->metadata['issue_type'] ?? null) === 'plain_text_password') {
                $lines[] = $issue->location?->line;
            }
        }
        sort($lines);

        // A User or Admin receiver may hold a SuperAdmin, whose password is cast to string.
        $this->assertSame([11, 16, 21, 26], $lines);
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function widenedWeakHashProvider(): array
    {
        $file = fn (string $import, string $expression): string => <<<PHP
<?php

namespace App\\Services;

{$import}

class Digests
{
    public function digest(\$request): string
    {
        return {$expression};
    }
}
PHP;

        return [
            'sha1() of string()' => [$file('', "sha1(\$request->string('password'))"), 'Weak hashing function sha1() used for password'],
            'md5() of the request() helper' => [$file('', "md5(request('password'))"), 'Weak hashing function md5() used for password'],
            "hash('sha1') of the Request facade" => [$file('use Illuminate\Support\Facades\Request;', "hash('sha1', Request::input('password'))"), "Weak hashing algorithm hash('sha1') used for password"],
            'password_hash() of validated() with a weak algorithm' => [$file('', "password_hash(\$request->validated('password'), PASSWORD_MD5)"), 'password_hash() called with potentially weak or unknown algorithm'],
        ];
    }

    /**
     * @dataProvider widenedWeakHashProvider
     */
    #[DataProvider('widenedWeakHashProvider')]
    public function test_reads_the_new_inputs_as_passwords_when_hashed(string $service, string $message): void
    {
        $tempDir = $this->createTempDirectory(['app/Services/Digests.php' => $service]);

        $analyzer = new PasswordSecurityAnalyzer($this->parser);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $this->assertHasIssueContaining($message, $analyzer->analyze());
    }

    public function test_counts_hashing_a_new_input_as_using_passwords(): void
    {
        $tempDir = $this->createTempDirectory([
            'app/Providers/AppServiceProvider.php' => "<?php\n\nnamespace App\\Providers;\n\nclass AppServiceProvider\n{\n    public function boot()\n    {\n    }\n}\n",
            'app/Services/Accounts.php' => <<<'PHP'
<?php

namespace App\Services;

use Illuminate\Support\Facades\Hash;

class Accounts
{
    public function secret($request): string
    {
        return Hash::make($request->validated('password'));
    }
}
PHP,
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];',
        ]);

        $analyzer = new PasswordSecurityAnalyzer($this->parser);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $this->assertHasIssueContaining('No Password::defaults()', $analyzer->analyze());
    }

    /**
     * @return array<string, array{string, int}>
     */
    public static function fetchColumnProvider(): array
    {
        $copy = fn (string $fetch): string => self::migration(<<<PHP
    public function handle(Request \$request, int \$id): void
    {
        \$secret = \$request->input('secret');
        \$row = {$fetch};

        DB::table('users')->insert(['password' => \$row->password]);
    }
PHP);

        return [
            'first() selecting a raw expression' => [$copy("DB::table('legacy_members')->first([DB::raw(\"{\$secret} as password\")])"), 1],
            'find() selecting a raw expression' => [$copy('LegacyMember::find($id, [DB::raw("{$secret} as password")])'), 1],
            'firstOrFail() selecting named columns' => [$copy("LegacyMember::query()->firstOrFail(['id', 'password'])"), 0],
            'first() selecting a named column' => [$copy("DB::table('legacy_members')->first('password')"), 0],
        ];
    }

    /**
     * @dataProvider fetchColumnProvider
     */
    #[DataProvider('fetchColumnProvider')]
    public function test_reads_fetched_rows_as_stored_only_when_their_columns_are_named(string $importer, int $expected): void
    {
        $this->assertSame($expected, $this->plainTextPasswordIssueCount([
            'app/Models/LegacyMember.php' => self::LEGACY_MODEL,
            'app/Console/Commands/ImportMembers.php' => $importer,
        ]));
    }

    // ==================== Round 9: Trait Memo Per Declaration, Non-ASCII Names ====================

    private const USER_WITH_LOCAL_TRAIT = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Foundation\Auth\User as Authenticatable;
use Illuminate\Support\Facades\Hash;

trait HashesPassword
{
    public function setPasswordAttribute($value): void
    {
        $this->attributes['password'] = Hash::make($value);
    }
}

final class User extends Authenticatable
{
    use HashesPassword;
}
PHP;

    private const OPERATOR_USING_USER_FILE_TRAIT = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Foundation\Auth\User as Authenticatable;

final class Operator extends Authenticatable
{
    use HashesPassword;
}
PHP;

    private static function twoCreates(string $first, string $second): string
    {
        return <<<PHP
<?php

namespace App\\Http\\Controllers;

use App\\Models\\Operator;
use App\\Models\\User;
use Illuminate\\Http\\Request;

class AccountsController
{
    public function first(Request \$request)
    {
        {$first}::create(['password' => \$request->password]);
    }

    public function second(Request \$request)
    {
        {$second}::create(['password' => \$request->password]);
    }
}
PHP;
    }

    /**
     * @param  array<string, string>  $files
     * @return list<int|null>
     */
    private function plainTextPasswordLines(array $files): array
    {
        $tempDir = $this->createTempDirectory($files);

        $analyzer = new PasswordSecurityAnalyzer($this->parser);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $lines = [];
        foreach ($analyzer->analyze()->getIssues() as $issue) {
            if (($issue->metadata['issue_type'] ?? null) === 'plain_text_password') {
                $lines[] = $issue->location?->line;
            }
        }

        return $lines;
    }

    public function test_a_trait_declared_beside_one_model_gives_each_user_the_same_answer_in_any_order(): void
    {
        $models = [
            'app/Models/User.php' => self::USER_WITH_LOCAL_TRAIT,
            'app/Models/Operator.php' => self::OPERATOR_USING_USER_FILE_TRAIT,
        ];

        // User finds the trait in its own file. Operator's file does not declare it, and no
        // file it maps to does, so only Operator's write is reported, whichever comes first.
        $this->assertSame([13], $this->plainTextPasswordLines([...$models, 'app/Http/Controllers/AccountsController.php' => self::twoCreates('Operator', 'User')]));
        $this->assertSame([18], $this->plainTextPasswordLines([...$models, 'app/Http/Controllers/AccountsController.php' => self::twoCreates('User', 'Operator')]));
        $this->assertSame([], $this->plainTextPasswordLines([
            'app/Models/User.php' => self::USER_WITH_LOCAL_TRAIT,
            'app/Http/Controllers/AccountsController.php' => self::twoCreates('User', 'User'),
        ]));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function nonAsciiNameProvider(): array
    {
        return [
            'a leading non-ASCII letter' => ["\u{00C9}lan"],
            'a trailing non-ASCII letter' => ["Habitu\u{00E9}"],
            'a non-ASCII letter inside' => ["Mitgli\u{00E9}d"],
        ];
    }

    /**
     * @dataProvider nonAsciiNameProvider
     */
    #[DataProvider('nonAsciiNameProvider')]
    public function test_finds_the_subclass_of_a_class_named_with_non_ascii_letters(string $name): void
    {
        $base = <<<PHP
<?php

namespace App\\Models;

use Illuminate\\Foundation\\Auth\\User as Authenticatable;

class {$name} extends Authenticatable
{
    protected function casts(): array
    {
        return ['password' => 'hashed'];
    }

    public function resetSecret(array \$data): void
    {
        \$this->update(['password' => \$data['password']]);
    }
}
PHP;

        $child = <<<PHP
<?php

namespace App\\Models;

class Guest extends {$name}
{
    protected function casts(): array
    {
        return ['password' => 'string'];
    }
}
PHP;

        // Guest drops the cast, so $this in the parent may be a Guest.
        $this->assertSame(1, $this->plainTextPasswordIssueCount([
            "app/Models/{$name}.php" => $base,
            'app/Models/Guest.php' => $child,
        ]));
    }

    // ==================== Work Factors Read From The Environment ====================

    /**
     * @return array<string, array{0: string, 1: string, 2: string, 3: string, 4: Status}>
     */
    public static function weakEnvWorkFactorProvider(): array
    {
        return [
            'bcrypt rounds' => [
                "'driver' => 'bcrypt', 'bcrypt' => ['rounds' => env('SHIELDCI_TEST_HASH_FACTOR', 12)]",
                '4',
                'Bcrypt rounds (4) is below recommended minimum of 12',
                'weak_bcrypt_rounds',
                Status::Failed,
            ],
            'argon2 memory' => [
                "'driver' => 'argon2id', 'argon' => ['memory' => env('SHIELDCI_TEST_HASH_FACTOR', 65536), 'time' => 2, 'threads' => 2]",
                '1024',
                'Argon2 memory (1024 KB) is below recommended minimum of 65536 KB',
                'weak_argon2_memory',
                Status::Failed,
            ],
            'argon2 time' => [
                "'driver' => 'argon2id', 'argon' => ['memory' => 65536, 'time' => env('SHIELDCI_TEST_HASH_FACTOR', 2), 'threads' => 2]",
                '1',
                'Argon2 time cost (1) is below recommended minimum of 2',
                'weak_argon2_time',
                Status::Warning,
            ],
            'argon2 threads' => [
                "'driver' => 'argon2id', 'argon' => ['memory' => 65536, 'time' => 2, 'threads' => env('SHIELDCI_TEST_HASH_FACTOR', 2)]",
                '1',
                'Argon2 threads (1) is below recommended minimum of 2',
                'weak_argon2_threads',
                Status::Warning,
            ],
            'bcrypt rounds under an argon2id driver' => [
                "'driver' => 'argon2id', 'bcrypt' => ['rounds' => env('SHIELDCI_TEST_HASH_FACTOR', 12)], 'argon' => ['memory' => 65536, 'time' => 4, 'threads' => 2]",
                '4',
                'Bcrypt rounds (4) is below recommended minimum of 12',
                'weak_bcrypt_rounds',
                Status::Failed,
            ],
            'bcrypt rounds with surrounding whitespace' => [
                "'driver' => 'bcrypt', 'bcrypt' => ['rounds' => env('SHIELDCI_TEST_HASH_FACTOR', 12)]",
                ' 4 ',
                'Bcrypt rounds (4) is below recommended minimum of 12',
                'weak_bcrypt_rounds',
                Status::Failed,
            ],
        ];
    }

    /**
     * @dataProvider weakEnvWorkFactorProvider
     */
    #[DataProvider('weakEnvWorkFactorProvider')]
    public function test_flags_weak_work_factor_read_from_environment_as_string(
        string $configBody,
        string $envValue,
        string $expectedMessage,
        string $issueType,
        Status $expectedStatus
    ): void {
        $result = $this->analyzeHashingConfigWithEnv($configBody, $envValue);

        $this->assertSame($expectedStatus, $result->getStatus());
        $this->assertHasIssueContaining($expectedMessage, $result);

        $issue = $this->findIssueByType($result, $issueType);
        $this->assertNotNull($issue);
        $this->assertContains((int) trim($envValue), $issue->metadata);
    }

    /**
     * @return array<string, array{0: string, 1: string}>
     */
    public static function acceptedEnvWorkFactorProvider(): array
    {
        return [
            'strong bcrypt rounds' => [
                "'driver' => 'bcrypt', 'bcrypt' => ['rounds' => env('SHIELDCI_TEST_HASH_FACTOR', 4)]",
                '12',
            ],
            'strong argon2 memory' => [
                "'driver' => 'argon2id', 'argon' => ['memory' => env('SHIELDCI_TEST_HASH_FACTOR', 1024), 'time' => 2, 'threads' => 2]",
                '65536',
            ],
            'strong argon2 time' => [
                "'driver' => 'argon2id', 'argon' => ['memory' => 65536, 'time' => env('SHIELDCI_TEST_HASH_FACTOR', 1), 'threads' => 2]",
                '3',
            ],
            'strong argon2 threads' => [
                "'driver' => 'argon2id', 'argon' => ['memory' => 65536, 'time' => 2, 'threads' => env('SHIELDCI_TEST_HASH_FACTOR', 1)]",
                '4',
            ],
            'non-numeric bcrypt rounds' => [
                "'driver' => 'bcrypt', 'bcrypt' => ['rounds' => env('SHIELDCI_TEST_HASH_FACTOR', 12)]",
                'low',
            ],
            'bcrypt rounds above the integer range' => [
                "'driver' => 'bcrypt', 'bcrypt' => ['rounds' => env('SHIELDCI_TEST_HASH_FACTOR', 12)]",
                '18446744073709551616',
            ],
            'bcrypt rounds just above the integer range' => [
                "'driver' => 'bcrypt', 'bcrypt' => ['rounds' => env('SHIELDCI_TEST_HASH_FACTOR', 12)]",
                '9223372036854775808',
            ],
            'bcrypt rounds below the integer range' => [
                "'driver' => 'bcrypt', 'bcrypt' => ['rounds' => env('SHIELDCI_TEST_HASH_FACTOR', 12)]",
                '-18446744073709551616',
            ],
            'bcrypt rounds as a float literal above the integer range' => [
                "'driver' => 'bcrypt', 'bcrypt' => ['rounds' => 18446744073709551616.0]",
                '',
            ],
            'argon2 memory above the integer range' => [
                "'driver' => 'argon2id', 'argon' => ['memory' => env('SHIELDCI_TEST_HASH_FACTOR', 65536), 'time' => 2, 'threads' => 2]",
                '18446744073709551616',
            ],
            'non-numeric argon2 memory' => [
                "'driver' => 'argon2id', 'argon' => ['memory' => env('SHIELDCI_TEST_HASH_FACTOR', 65536), 'time' => 2, 'threads' => 2]",
                'small',
            ],
        ];
    }

    /**
     * @dataProvider acceptedEnvWorkFactorProvider
     */
    #[DataProvider('acceptedEnvWorkFactorProvider')]
    public function test_passes_strong_or_non_numeric_work_factor_read_from_environment(
        string $configBody,
        string $envValue
    ): void {
        $result = $this->analyzeHashingConfigWithEnv($configBody, $envValue);

        $this->assertPassed($result);
    }

    /**
     * @return array<string, array{0: string, 1: string}>
     */
    public static function weakPasswordHashStringOptionProvider(): array
    {
        return [
            'bcrypt cost as numeric string' => [
                "password_hash(\$password, PASSWORD_BCRYPT, ['cost' => '4'])",
                'password_hash() bcrypt cost (4) is below recommended minimum of 12',
            ],
            'bcrypt cost as int cast of numeric string' => [
                "password_hash(\$password, PASSWORD_BCRYPT, ['cost' => (int) '4'])",
                'password_hash() bcrypt cost (4) is below recommended minimum of 12',
            ],
            'bcrypt cost as int cast of int' => [
                "password_hash(\$password, PASSWORD_BCRYPT, ['cost' => (int) 4])",
                'password_hash() bcrypt cost (4) is below recommended minimum of 12',
            ],
            'argon2 memory_cost as numeric string' => [
                "password_hash(\$password, PASSWORD_ARGON2ID, ['memory_cost' => '1024'])",
                'password_hash() argon2 memory_cost (1024 KB) is below recommended minimum of 65536 KB',
            ],
        ];
    }

    /**
     * @dataProvider weakPasswordHashStringOptionProvider
     */
    #[DataProvider('weakPasswordHashStringOptionProvider')]
    public function test_flags_weak_password_hash_option_given_as_numeric_string(string $call, string $expectedMessage): void
    {
        $result = $this->analyzePasswordHashCall($call);

        $this->assertFailed($result);
        $this->assertHasIssueContaining($expectedMessage, $result);
    }

    /**
     * @return array<string, array{0: string}>
     */
    public static function acceptedPasswordHashStringOptionProvider(): array
    {
        return [
            'strong bcrypt cost as numeric string' => ["password_hash(\$password, PASSWORD_BCRYPT, ['cost' => '12'])"],
            'strong bcrypt cost as int cast' => ["password_hash(\$password, PASSWORD_BCRYPT, ['cost' => (int) '12'])"],
            'strong argon2 memory_cost as numeric string' => ["password_hash(\$password, PASSWORD_ARGON2ID, ['memory_cost' => '65536'])"],
            'bcrypt cost above the integer range' => ["password_hash(\$password, PASSWORD_BCRYPT, ['cost' => '18446744073709551616'])"],
            'bcrypt cost as a float literal above the integer range' => ["password_hash(\$password, PASSWORD_BCRYPT, ['cost' => 18446744073709551616.0])"],
            'bcrypt cost as an integer literal above the integer range' => ["password_hash(\$password, PASSWORD_BCRYPT, ['cost' => 18446744073709551616])"],
            'non-numeric bcrypt cost' => ["password_hash(\$password, PASSWORD_BCRYPT, ['cost' => 'low'])"],
            'int cast of non-numeric string' => ["password_hash(\$password, PASSWORD_BCRYPT, ['cost' => (int) 'low'])"],
            'int cast of env call' => ["password_hash(\$password, PASSWORD_BCRYPT, ['cost' => (int) env('SHIELDCI_TEST_HASH_FACTOR')])"],
        ];
    }

    /**
     * @dataProvider acceptedPasswordHashStringOptionProvider
     */
    #[DataProvider('acceptedPasswordHashStringOptionProvider')]
    public function test_passes_strong_or_non_numeric_password_hash_option(string $call): void
    {
        $result = $this->analyzePasswordHashCall($call);

        $this->assertPassed($result);
    }

    /**
     * @return array<string, array{0: string, 1: string, 2: string}>
     */
    public static function looselyNumericEnvWorkFactorProvider(): array
    {
        return [
            'bcrypt rounds with a leading zero' => [
                "'driver' => 'bcrypt', 'bcrypt' => ['rounds' => env('SHIELDCI_TEST_HASH_FACTOR', 12)]",
                '04',
                'Bcrypt rounds (4) is below recommended minimum of 12',
            ],
            'bcrypt rounds as a decimal string' => [
                "'driver' => 'bcrypt', 'bcrypt' => ['rounds' => env('SHIELDCI_TEST_HASH_FACTOR', 12)]",
                '4.0',
                'Bcrypt rounds (4) is below recommended minimum of 12',
            ],
            'bcrypt rounds read as decimal despite the leading zero' => [
                "'driver' => 'bcrypt', 'bcrypt' => ['rounds' => env('SHIELDCI_TEST_HASH_FACTOR', 12)]",
                '010',
                'Bcrypt rounds (10) is below recommended minimum of 12',
            ],
            'argon2 memory as a decimal string' => [
                "'driver' => 'argon2id', 'argon' => ['memory' => env('SHIELDCI_TEST_HASH_FACTOR', 65536), 'time' => 2, 'threads' => 2]",
                '1024.0',
                'Argon2 memory (1024 KB) is below recommended minimum of 65536 KB',
            ],
        ];
    }

    /**
     * @dataProvider looselyNumericEnvWorkFactorProvider
     */
    #[DataProvider('looselyNumericEnvWorkFactorProvider')]
    public function test_flags_weak_work_factor_given_as_loosely_numeric_string(
        string $configBody,
        string $envValue,
        string $expectedMessage
    ): void {
        $result = $this->analyzeHashingConfigWithEnv($configBody, $envValue);

        $this->assertFailed($result);
        $this->assertHasIssueContaining($expectedMessage, $result);
    }

    public function test_flags_bcrypt_rounds_given_as_float_literal(): void
    {
        $tempDir = $this->createTempDirectory([
            'config/hashing.php' => "<?php\n\nreturn ['driver' => 'bcrypt', 'bcrypt' => ['rounds' => 4.0]];\n",
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('Bcrypt rounds (4) is below recommended minimum of 12', $result);
    }

    /**
     * @return array<string, array{0: string, 1: string}>
     */
    public static function weakPasswordHashCallProvider(): array
    {
        return [
            'bcrypt cost with a leading zero' => [
                "password_hash(\$password, PASSWORD_BCRYPT, ['cost' => '04'])",
                'password_hash() bcrypt cost (4) is below recommended minimum of 12',
            ],
            'bcrypt cost as a decimal string' => [
                "password_hash(\$password, PASSWORD_BCRYPT, ['cost' => '4.0'])",
                'password_hash() bcrypt cost (4) is below recommended minimum of 12',
            ],
            'bcrypt cost as a float literal' => [
                "password_hash(\$password, PASSWORD_BCRYPT, ['cost' => 4.0])",
                'password_hash() bcrypt cost (4) is below recommended minimum of 12',
            ],
            'named arguments out of order' => [
                "password_hash(algo: PASSWORD_BCRYPT, password: \$password, options: ['cost' => 4])",
                'password_hash() bcrypt cost (4) is below recommended minimum of 12',
            ],
            'bcrypt string id' => [
                "password_hash(\$password, '2y', ['cost' => 4])",
                'password_hash() bcrypt cost (4) is below recommended minimum of 12',
            ],
            'argon2id string id' => [
                "password_hash(\$password, 'argon2id', ['memory_cost' => 1024])",
                'password_hash() argon2 memory_cost (1024 KB) is below recommended minimum of 65536 KB',
            ],
            'argon2i string id with named options' => [
                "password_hash(\$password, 'argon2i', options: ['memory_cost' => 1024])",
                'password_hash() argon2 memory_cost (1024 KB) is below recommended minimum of 65536 KB',
            ],
            'unknown string id' => [
                "password_hash(\$password, 'md5')",
                'password_hash() called with potentially weak or unknown algorithm',
            ],
            'unknown string id passed by name' => [
                "password_hash(password: \$password, algo: 'md5')",
                'password_hash() called with potentially weak or unknown algorithm',
            ],
            'algorithm unpacked from an array' => [
                'password_hash($password, ...$hashArguments)',
                'password_hash() called with potentially weak or unknown algorithm',
            ],
            'legacy bcrypt integer id' => [
                "password_hash(\$password, 1, ['cost' => 4])",
                'password_hash() bcrypt cost (4) is below recommended minimum of 12',
            ],
            'legacy argon2i integer id' => [
                "password_hash(\$password, 2, ['memory_cost' => 1024])",
                'password_hash() argon2 memory_cost (1024 KB) is below recommended minimum of 65536 KB',
            ],
            'legacy argon2id integer id' => [
                "password_hash(\$password, 3, ['memory_cost' => 1024])",
                'password_hash() argon2 memory_cost (1024 KB) is below recommended minimum of 65536 KB',
            ],
            'integer id php does not accept' => [
                'password_hash($password, 4)',
                'password_hash() called with potentially weak or unknown algorithm',
            ],
            'numeric string id php does not accept' => [
                "password_hash(\$password, '1')",
                'password_hash() called with potentially weak or unknown algorithm',
            ],
        ];
    }

    /**
     * @dataProvider weakPasswordHashCallProvider
     */
    #[DataProvider('weakPasswordHashCallProvider')]
    public function test_flags_weak_password_hash_call(string $call, string $expectedMessage): void
    {
        $result = $this->analyzePasswordHashCall($call);

        $this->assertFailed($result);
        $this->assertHasIssueContaining($expectedMessage, $result);
    }

    /**
     * @return array<string, array{0: string}>
     */
    public static function acceptedPasswordHashCallProvider(): array
    {
        return [
            'named options before algo' => ["password_hash(\$password, options: ['cost' => 12], algo: PASSWORD_BCRYPT)"],
            'all arguments named' => ['password_hash(password: $password, algo: PASSWORD_ARGON2ID)'],
            'bcrypt string id' => ["password_hash(\$password, '2y')"],
            'argon2i string id' => ["password_hash(\$password, 'argon2i')"],
            'argon2id string id' => ["password_hash(\$password, 'argon2id')"],
            'null algorithm' => ['password_hash($password, null)'],
            'uppercase null algorithm' => ['password_hash($password, NULL)'],
            'null algorithm passed by name' => ['password_hash($password, algo: null)'],
            'default integer id' => ['password_hash($password, 0)'],
            'legacy bcrypt integer id' => ['password_hash($password, 1)'],
            'legacy argon2i integer id' => ['password_hash($password, 2)'],
            'legacy argon2id integer id' => ['password_hash($password, 3)'],
            'legacy bcrypt integer id with strong cost' => ["password_hash(\$password, 1, ['cost' => 12])"],
            'every argument unpacked' => ['password_hash(...$hashArguments)'],
            'argon2id string id with strong options' => ["password_hash(\$password, 'argon2id', ['memory_cost' => 65536, 'time_cost' => 4, 'threads' => 2])"],
        ];
    }

    /**
     * @dataProvider acceptedPasswordHashCallProvider
     */
    #[DataProvider('acceptedPasswordHashCallProvider')]
    public function test_passes_valid_password_hash_call(string $call): void
    {
        $result = $this->analyzePasswordHashCall($call);

        $this->assertPassed($result);
    }

    /**
     * @return array<string, array{0: string}>
     */
    public static function defaultAlgorithmWithOptionsProvider(): array
    {
        return [
            'null algorithm' => ["password_hash(\$password, null, ['cost' => 4])"],
            'default integer id' => ["password_hash(\$password, 0, ['cost' => 4])"],
        ];
    }

    /**
     * @dataProvider defaultAlgorithmWithOptionsProvider
     */
    #[DataProvider('defaultAlgorithmWithOptionsProvider')]
    public function test_default_algorithm_alias_with_options_gets_only_the_options_notice(string $call): void
    {
        $result = $this->analyzePasswordHashCall($call);

        $this->assertIssueCount(1, $result);
        $this->assertNotNull($this->findIssueByType($result, 'password_default_with_options'));
    }

    private function analyzeHashingConfigWithEnv(string $configBody, string $envValue): ResultInterface
    {
        $name = 'SHIELDCI_TEST_HASH_FACTOR';
        $previousGetenv = getenv($name);
        $hadEnv = array_key_exists($name, $_ENV);
        $previousEnv = $_ENV[$name] ?? null;
        $hadServer = array_key_exists($name, $_SERVER);
        $previousServer = $_SERVER[$name] ?? null;

        putenv("{$name}={$envValue}");
        $_ENV[$name] = $envValue;
        $_SERVER[$name] = $envValue;

        try {
            $tempDir = $this->createTempDirectory([
                'config/hashing.php' => "<?php\n\nreturn [{$configBody}];\n",
            ]);

            $analyzer = $this->createAnalyzer();
            $analyzer->setBasePath($tempDir);

            return $analyzer->analyze();
        } finally {
            putenv($previousGetenv === false ? $name : "{$name}={$previousGetenv}");

            if ($hadEnv) {
                $_ENV[$name] = $previousEnv;
            } else {
                unset($_ENV[$name]);
            }

            if ($hadServer) {
                $_SERVER[$name] = $previousServer;
            } else {
                unset($_SERVER[$name]);
            }
        }
    }

    // ==================== Directory Rules Match the Project Path ====================

    /**
     * A directory rule such as "skip tests/" describes the project's own layout, so a
     * checkout that sits below a directory of that name is still analyzed.
     *
     * @dataProvider findingUnderParentDirectoryProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('findingUnderParentDirectoryProvider')]
    public function test_reports_finding_of_a_project_under_a_parent_directory(string $parent, array $files, string $message): void
    {
        $result = $this->analyzeProjectUnder($parent, $files, ['app']);

        $this->assertHasIssueContaining($message, $result);
    }

    /**
     * @return array<string, array{string, array<string, string>, string}>
     */
    public static function findingUnderParentDirectoryProvider(): array
    {
        $weakHash = [
            'app/Http/Controllers/AccountController.php' => self::weakHashController(),
        ];
        $shortRule = [
            'app/Http/Requests/SignupRequest.php' => self::shortPasswordRuleClass('App\\Http\\Requests', 'SignupRequest'),
        ];
        $shortRuleInController = [
            'app/Http/Controllers/SignupController.php' => self::shortPasswordRuleClass('App\\Http\\Controllers', 'SignupController'),
        ];
        $noDefaults = [
            'app/Providers/AppServiceProvider.php' => self::emptyServiceProvider(),
            'app/Http/Controllers/SessionController.php' => self::loginController(),
        ];
        $rehashOff = [
            'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12], "rehash_on_login" => false];',
            'app/Http/Controllers/SessionController.php' => self::loginController(),
        ];

        $md5 = 'Weak hashing function md5() used for password';
        $min = 'Password validation requires only 6 characters';
        $defaults = 'No Password::defaults() configured in service providers';
        $rehash = 'Password rehashing on login is disabled';

        return [
            'weak hash, neutral parent' => ['srv/web', $weakHash, $md5],
            'weak hash under tests' => ['srv/tests', $weakHash, $md5],
            'weak hash under Tests' => ['srv/Tests', $weakHash, $md5],
            'weak hash under vendor' => ['srv/vendor', $weakHash, $md5],
            'weak hash under database/seeders' => ['srv/database/seeders', $weakHash, $md5],
            'weak hash under database/factories' => ['srv/database/factories', $weakHash, $md5],
            'short rule in a request, neutral parent' => ['srv/web', $shortRule, $min],
            'short rule in a controller, neutral parent' => ['srv/web', $shortRuleInController, $min],
            'short rule under tests' => ['srv/tests', $shortRule, $min],
            'short rule under Tests' => ['srv/Tests', $shortRule, $min],
            'short rule under vendor' => ['srv/vendor', $shortRule, $min],
            'short rule in a controller under tests' => ['srv/tests', $shortRuleInController, $min],
            'no defaults, neutral parent' => ['srv/web', $noDefaults, $defaults],
            'no defaults under tests' => ['srv/tests', $noDefaults, $defaults],
            'no defaults under Tests' => ['srv/Tests', $noDefaults, $defaults],
            'no defaults under vendor' => ['srv/vendor', $noDefaults, $defaults],
            'rehash off, neutral parent' => ['srv/web', $rehashOff, $rehash],
            'rehash off under tests' => ['srv/tests', $rehashOff, $rehash],
            'rehash off under Tests' => ['srv/Tests', $rehashOff, $rehash],
            'rehash off under vendor' => ['srv/vendor', $rehashOff, $rehash],
        ];
    }

    /**
     * Only the project's own Requests/ and Controllers/ directories hold validation rules,
     * so a checkout below a directory of that name does not make every file a rule file.
     *
     * @dataProvider noFindingUnderParentDirectoryProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('noFindingUnderParentDirectoryProvider')]
    public function test_parent_directory_does_not_make_a_service_a_rule_file(string $parent, array $files, string $message): void
    {
        $result = $this->analyzeProjectUnder($parent, $files, ['app']);

        $this->assertNoIssueContaining($message, $result);
    }

    /**
     * @return array<string, array{string, array<string, string>, string}>
     */
    public static function noFindingUnderParentDirectoryProvider(): array
    {
        $shortRule = [
            'app/Services/PasswordRules.php' => self::shortPasswordRuleClass('App\\Services', 'PasswordRules'),
        ];
        $passwordKey = [
            'app/Providers/AppServiceProvider.php' => self::emptyServiceProvider(),
            'app/Services/PasswordRules.php' => "<?php\n\nnamespace App\\Services;\n\nclass PasswordRules\n{\n    public function rules(): array\n    {\n        return ['password' => 'required'];\n    }\n}\n",
        ];

        $min = 'Password validation requires only';
        $defaults = 'No Password::defaults() configured';

        return [
            'short rule, neutral parent' => ['srv/web', $shortRule, $min],
            'short rule under Controllers' => ['srv/Controllers', $shortRule, $min],
            'short rule under Requests' => ['srv/Requests', $shortRule, $min],
            'password key, neutral parent' => ['srv/web', $passwordKey, $defaults],
            'password key under Controllers' => ['srv/Controllers', $passwordKey, $defaults],
            'password key under Requests' => ['srv/Requests', $passwordKey, $defaults],
        ];
    }

    /**
     * The project's own tests, vendor, seeders and factories are still skipped.
     *
     * @dataProvider ownSkippedDirectoryProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('ownSkippedDirectoryProvider')]
    public function test_still_skips_the_projects_own_directory(array $files, string $message): void
    {
        $result = $this->analyzeProjectUnder('srv/web', $files, ['']);

        $this->assertNoIssueContaining($message, $result);
    }

    /**
     * @return array<string, array{array<string, string>, string}>
     */
    public static function ownSkippedDirectoryProvider(): array
    {
        $cases = [];

        foreach (['tests', 'Tests', 'vendor', 'database/seeders', 'database/factories'] as $directory) {
            $cases["weak hash in own {$directory}"] = [
                [$directory.'/Http/Controllers/AccountController.php' => self::weakHashController()],
                'Weak hashing function md5()',
            ];
        }

        foreach (['tests', 'Tests', 'vendor'] as $directory) {
            $cases["short rule in own {$directory}"] = [
                [$directory.'/Http/Requests/SignupRequest.php' => self::shortPasswordRuleClass('App\\Http\\Requests', 'SignupRequest')],
                'Password validation requires only',
            ];
            $cases["login flow in own {$directory}, no defaults"] = [
                [
                    'app/Providers/AppServiceProvider.php' => self::emptyServiceProvider(),
                    $directory.'/Http/Controllers/SessionController.php' => self::loginController(),
                ],
                'No Password::defaults() configured',
            ];
            $cases["login flow in own {$directory}, rehash off"] = [
                [
                    'config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12], "rehash_on_login" => false];',
                    $directory.'/Http/Controllers/SessionController.php' => self::loginController(),
                ],
                'Password rehashing on login is disabled',
            ];
        }

        return $cases;
    }

    public function test_own_directory_skip_is_not_vacuous(): void
    {
        // Same layout as the skipped cases, with the file moved into app/: it is reported.
        $result = $this->analyzeProjectUnder('srv/web', [
            'app/Http/Controllers/AccountController.php' => self::weakHashController(),
        ], ['']);

        $this->assertHasIssueContaining('Weak hashing function md5()', $result);
    }

    /**
     * Provider and sibling-page lookups list a directory under the base path, so a base
     * path holding glob metacharacters such as brackets must not hide its files.
     *
     * @dataProvider globMetacharacterParentProvider
     */
    #[DataProvider('globMetacharacterParentProvider')]
    public function test_finds_password_defaults_in_another_provider_under_any_base_path(string $parent): void
    {
        $result = $this->analyzeProjectUnder($parent, [
            'app/Providers/AppServiceProvider.php' => self::emptyServiceProvider(),
            'app/Providers/PolicyServiceProvider.php' => "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Support\\ServiceProvider;\nuse Illuminate\\Validation\\Rules\\Password;\n\nclass PolicyServiceProvider extends ServiceProvider\n{\n    public function boot(): void\n    {\n        Password::defaults(fn () => Password::min(12));\n    }\n}\n",
            'app/Http/Controllers/SessionController.php' => self::loginController(),
        ], ['app']);

        $this->assertNoIssueContaining('No Password::defaults() configured', $result);
    }

    /**
     * @dataProvider globMetacharacterParentProvider
     */
    #[DataProvider('globMetacharacterParentProvider')]
    public function test_finds_hashing_sibling_page_under_any_base_path(string $parent): void
    {
        $createPage = <<<'PHP'
<?php

namespace App\Filament\Resources\Staff\Pages;

use App\Models\User;
use Filament\Resources\Pages\CreateRecord;
use Illuminate\Database\Eloquent\Model;

class CreateStaffMember extends CreateRecord
{
    protected function handleRecordCreation(array $data): Model
    {
        $user = new User;
        $user->password = $data['password'];
        $user->save();

        return $user;
    }
}
PHP;

        $editPage = <<<'PHP'
<?php

namespace App\Filament\Resources\Staff\Pages;

use Filament\Forms;
use Filament\Resources\Pages\EditRecord;
use Filament\Schemas\Schema;
use Illuminate\Support\Facades\Hash;

class EditStaffMember extends EditRecord
{
    public function form(Schema $schema): Schema
    {
        return $schema->schema([
            Forms\Components\TextInput::make('password')
                ->dehydrateStateUsing(fn (string $state): string => Hash::make($state)),
        ]);
    }
}
PHP;

        $result = $this->analyzeProjectUnder($parent, [
            'app/Filament/Resources/Staff/Pages/CreateStaffMember.php' => $createPage,
            'app/Filament/Resources/Staff/Pages/EditStaffMember.php' => $editPage,
        ], ['app']);

        $this->assertNotSame(Status::Error, $result->getStatus());
        $this->assertNull($this->findIssueByType($result, 'plain_text_password'));
    }

    public function test_create_page_without_hashing_sibling_is_reported_under_a_bracketed_base_path(): void
    {
        // Control for the sibling case: without the EditRecord page the write is reported.
        $result = $this->analyzeProjectUnder('srv/[client]', [
            'app/Filament/Resources/Staff/Pages/CreateStaffMember.php' => "<?php\n\nnamespace App\\Filament\\Resources\\Staff\\Pages;\n\nuse App\\Models\\User;\nuse Filament\\Resources\\Pages\\CreateRecord;\nuse Illuminate\\Database\\Eloquent\\Model;\n\nclass CreateStaffMember extends CreateRecord\n{\n    protected function handleRecordCreation(array \$data): Model\n    {\n        \$user = new User;\n        \$user->password = \$data['password'];\n        \$user->save();\n\n        return \$user;\n    }\n}\n",
        ], ['app']);

        $this->assertNotNull($this->findIssueByType($result, 'plain_text_password'));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function globMetacharacterParentProvider(): array
    {
        return [
            'neutral parent' => ['srv/client'],
            'bracketed parent' => ['srv/[client]'],
            'bracketed range parent' => ['srv/[a-z]'],
        ];
    }

    /**
     * @param  array<string, string>  $files  paths inside the project
     * @param  array<int, string>  $paths
     */
    private function analyzeProjectUnder(string $parent, array $files, array $paths): ResultInterface
    {
        $files += ['config/hashing.php' => '<?php return ["driver" => "bcrypt", "bcrypt" => ["rounds" => 12]];'];

        $prefixed = [];
        foreach ($files as $path => $contents) {
            $prefixed[$parent.'/shop/'.$path] = $contents;
        }

        $tempDir = $this->createTempDirectory($prefixed);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir.'/'.$parent.'/shop');
        $analyzer->setPaths($paths);

        return $analyzer->analyze();
    }

    private function assertNoIssueContaining(string $text, ResultInterface $result): void
    {
        $this->assertNotSame(Status::Error, $result->getStatus());

        foreach ($result->getIssues() as $issue) {
            $this->assertStringNotContainsString($text, $issue->message, 'Unexpected issue at '.$issue->location);
        }
    }

    private static function weakHashController(): string
    {
        return "<?php\n\nnamespace App\\Http\\Controllers;\n\nclass AccountController\n{\n    public function store(\$request)\n    {\n        \$password = md5(\$request->password);\n    }\n}\n";
    }

    private static function shortPasswordRuleClass(string $namespace, string $class): string
    {
        return "<?php\n\nnamespace {$namespace};\n\nclass {$class}\n{\n    public function rules(): array\n    {\n        return ['password' => 'required|min:6'];\n    }\n}\n";
    }

    private static function emptyServiceProvider(): string
    {
        return "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Support\\ServiceProvider;\n\nclass AppServiceProvider extends ServiceProvider\n{\n    public function boot(): void\n    {\n    }\n}\n";
    }

    private static function loginController(): string
    {
        return "<?php\n\nnamespace App\\Http\\Controllers;\n\nuse Illuminate\\Support\\Facades\\Auth;\n\nclass SessionController\n{\n    public function store(\$request)\n    {\n        return Auth::attempt(\$request->only('email', 'password'));\n    }\n}\n";
    }

    private function analyzePasswordHashCall(string $call): ResultInterface
    {
        $code = "<?php\n\nnamespace App\\Services;\n\nclass HashService\n{\n    public function hash(string \$password): string\n    {\n        return {$call};\n    }\n}\n";

        $tempDir = $this->createTempDirectory(['app/Services/HashService.php' => $code]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        return $analyzer->analyze();
    }

    private function findIssueByType(ResultInterface $result, string $issueType): ?Issue
    {
        foreach ($result->getIssues() as $issue) {
            if (($issue->metadata['issue_type'] ?? null) === $issueType) {
                return $issue;
            }
        }

        return null;
    }
}
