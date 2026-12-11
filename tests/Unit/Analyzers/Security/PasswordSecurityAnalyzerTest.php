<?php

declare(strict_types=1);

namespace ShieldCI\Tests\Unit\Analyzers\Security;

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
        $password = $request->password; // reported
        $member->setAttribute('password', $password);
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
            $attributes['password'] = $request->password; // reported

            return DB::table('members')->insertGetId($attributes);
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
