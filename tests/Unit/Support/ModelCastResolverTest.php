<?php

declare(strict_types=1);

namespace ShieldCI\Tests\Unit\Support;

use PHPUnit\Framework\Attributes\DataProvider;
use ShieldCI\AnalyzersCore\Contracts\AnalyzerInterface;
use ShieldCI\AnalyzersCore\Support\AstParser;
use ShieldCI\Support\EloquentModelDetector;
use ShieldCI\Support\ModelCastResolver;
use ShieldCI\Tests\AnalyzerTestCase;

class ModelCastResolverTest extends AnalyzerTestCase
{
    protected function createAnalyzer(): AnalyzerInterface
    {
        throw new \LogicException('No analyzer under test.');
    }

    /**
     * @param  array<string, string>  $extraFiles
     */
    private function castFor(string $body, string $extends = 'Model', bool $readsCastsMethod = true, array $extraFiles = []): ?string
    {
        $model = <<<PHP
<?php

namespace App\\Models;

use Illuminate\\Database\\Eloquent\\Model;

class Account extends {$extends}
{
{$body}
}
PHP;

        $basePath = $this->createTempDirectory(['app/Models/Account.php' => $model, ...$extraFiles]);
        $parser = new AstParser;

        return (new ModelCastResolver(new EloquentModelDetector($parser)))
            ->castFor('App\\Models\\Account', 'secret', $basePath, $readsCastsMethod);
    }

    /**
     * @return array<string, array{string, string|null}>
     */
    public static function castDeclarationProvider(): array
    {
        return [
            'casts() method' => [
                "    protected function casts(): array { return ['secret' => 'hashed']; }",
                'hashed',
            ],
            '$casts property' => [
                "    protected \$casts = ['secret' => 'encrypted'];",
                'encrypted',
            ],
            'method key overrides the property' => [
                "    protected \$casts = ['secret' => 'string'];\n    protected function casts(): array { return ['secret' => 'hashed']; }",
                'hashed',
            ],
            'property applies when the method omits the key' => [
                "    protected \$casts = ['secret' => 'hashed'];\n    protected function casts(): array { return ['born_on' => 'date']; }",
                'hashed',
            ],
            'later duplicate key wins' => [
                "    protected \$casts = ['secret' => 'string', 'secret' => 'hashed'];",
                'hashed',
            ],
            'array_merge later argument wins' => [
                "    protected function casts(): array { return array_merge(['secret' => 'string'], ['secret' => 'hashed']); }",
                'hashed',
            ],
            'array_merge with parent::casts() first' => [
                "    protected function casts(): array { return array_merge(parent::casts(), ['secret' => 'hashed']); }",
                'hashed',
            ],
            'union left operand wins' => [
                "    protected function casts(): array { return ['secret' => 'hashed'] + ['secret' => 'string']; }",
                'hashed',
            ],
            'union reads the right operand for a key the left omits' => [
                "    protected function casts(): array { return ['born_on' => 'date'] + parent::casts() + ['secret' => 'hashed']; }",
                'hashed',
            ],
            'integer keys are skipped' => [
                "    protected \$casts = [0 => 'ignored', 'secret' => 'hashed'];",
                'hashed',
            ],
            'no cast declared' => [
                "    protected \$fillable = ['secret'];",
                null,
            ],
            'unreadable method body' => [
                "    protected function casts(): array { \$casts = ['secret' => 'hashed']; return \$casts; }",
                null,
            ],
            'conditional method' => [
                "    protected function casts(): array { if (true) { return []; } return ['secret' => 'hashed']; }",
                null,
            ],
            'spread after the key' => [
                "    protected function casts(): array { return ['secret' => 'hashed', ...static::extra()]; }",
                null,
            ],
            'computed key after the key' => [
                "    protected function casts(): array { return ['secret' => 'hashed', self::KEY => 'string']; }",
                null,
            ],
            'non-literal value' => [
                "    protected function casts(): array { return ['secret' => self::CAST]; }",
                null,
            ],
            'array_merge with an unreadable later argument' => [
                "    protected function casts(): array { return array_merge(['secret' => 'hashed'], static::extra()); }",
                null,
            ],
            'array_merge with a spread argument' => [
                "    protected function casts(): array { return array_merge(['secret' => 'hashed'], ...static::extra()); }",
                null,
            ],
            'unreadable property default' => [
                '    protected $casts = self::CASTS;',
                null,
            ],
            'static casts property is not the cast list' => [
                "    protected static \$casts = ['secret' => 'hashed'];",
                null,
            ],
        ];
    }

    /**
     * @dataProvider castDeclarationProvider
     */
    #[DataProvider('castDeclarationProvider')]
    public function test_reads_the_cast_a_model_declares(string $body, ?string $expected): void
    {
        $this->assertSame($expected, $this->castFor($body));
    }

    public function test_ignores_the_casts_method_when_laravel_does_not_read_it(): void
    {
        $body = "    protected \$casts = ['secret' => 'string'];\n    protected function casts(): array { return ['secret' => 'hashed']; }";

        $this->assertSame('string', $this->castFor($body, readsCastsMethod: false));
    }

    public function test_follows_project_parents_for_method_and_property(): void
    {
        $base = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Foundation\Auth\User as Authenticatable;

abstract class BaseAccount extends Authenticatable
{
    protected $casts = ['secret' => 'string'];

    protected function casts(): array
    {
        return ['secret' => 'hashed'];
    }
}
PHP;

        $files = ['app/Models/BaseAccount.php' => $base];

        $this->assertSame('hashed', $this->castFor('', 'BaseAccount', extraFiles: $files));
        $this->assertSame('hashed', $this->castFor("    protected function casts(): array { return parent::casts() + ['born_on' => 'date']; }", 'BaseAccount', extraFiles: $files));
        $this->assertSame('string', $this->castFor("    protected function casts(): array { return ['born_on' => 'date']; }", 'BaseAccount', extraFiles: $files));
    }

    public function test_returns_null_when_the_chain_leaves_the_project(): void
    {
        $body = "    protected function casts(): array { return ['secret' => 'hashed']; }";

        $this->assertNull($this->castFor($body, '\\Vendor\\Package\\BaseModel'));
        $this->assertNull($this->castFor($body, 'MissingParent'));
    }

    public function test_returns_null_for_a_class_that_is_not_a_model(): void
    {
        $model = <<<'PHP'
<?php

namespace App\Models;

class Account
{
    protected $casts = ['secret' => 'hashed'];
}
PHP;

        $basePath = $this->createTempDirectory(['app/Models/Account.php' => $model]);

        $this->assertNull((new ModelCastResolver(new EloquentModelDetector(new AstParser)))->castFor('App\\Models\\Account', 'secret', $basePath));
    }

    public function test_returns_null_for_a_cyclic_chain(): void
    {
        $other = <<<'PHP'
<?php

namespace App\Models;

class Other extends Account
{
}
PHP;

        $this->assertNull($this->castFor("    protected \$casts = ['secret' => 'hashed'];", 'Other', extraFiles: ['app/Models/Other.php' => $other]));
    }

    public function test_returns_null_for_a_class_outside_the_project(): void
    {
        $basePath = $this->createTempDirectory(['composer.json' => '{}']);

        $this->assertNull((new ModelCastResolver(new EloquentModelDetector(new AstParser)))->castFor('Vendor\\Models\\Account', 'secret', $basePath));
    }

    public function test_memoizes_the_answer(): void
    {
        $model = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Account extends Model
{
    protected $casts = ['secret' => 'hashed'];
}
PHP;

        $basePath = $this->createTempDirectory(['app/Models/Account.php' => $model]);
        $resolver = new ModelCastResolver(new EloquentModelDetector(new AstParser));

        $this->assertSame('hashed', $resolver->castFor('\\App\\Models\\Account', 'secret', $basePath));

        unlink($basePath.'/app/Models/Account.php');

        $this->assertSame('hashed', $resolver->castFor('App\\Models\\Account', 'secret', $basePath));
    }

    public function test_accepts_the_eloquent_alias_as_the_base_class(): void
    {
        $this->assertSame('hashed', $this->castFor("    protected \$casts = ['secret' => 'hashed'];", '\\Eloquent'));
    }

    /**
     * @return array<string, array{string, string, bool|null}>
     */
    public static function setMutatorProvider(): array
    {
        return [
            'set mutator method' => ['    public function setSecretKeyAttribute($value) {}', 'Model', true],
            'Attribute method' => ['    protected function secretKey() {}', 'Model', true],
            'method name compared without case' => ['    public function SETSECRETKEYATTRIBUTE($value) {}', 'Model', true],
            'accessor only' => ['    public function getSecretKeyAttribute($value) {}', 'Model', false],
            'no mutator' => ["    protected \$casts = ['secret_key' => 'hashed'];", 'Model', false],
            'mutator on a project parent' => ['', 'BaseAccount', true],
            'chain leaves the project' => ['', '\\Vendor\\Package\\BaseModel', null],
        ];
    }

    /**
     * @dataProvider setMutatorProvider
     */
    #[DataProvider('setMutatorProvider')]
    public function test_reports_a_set_mutator_declared_on_the_chain(string $body, string $extends, ?bool $expected): void
    {
        $model = <<<PHP
<?php

namespace App\\Models;

use Illuminate\\Database\\Eloquent\\Model;

class Account extends {$extends}
{
{$body}
}
PHP;

        $base = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

abstract class BaseAccount extends Model
{
    public function setSecretKeyAttribute($value): void
    {
        $this->attributes['secret_key'] = $value;
    }
}
PHP;

        $basePath = $this->createTempDirectory(['app/Models/Account.php' => $model, 'app/Models/BaseAccount.php' => $base]);

        $this->assertSame(
            $expected,
            (new ModelCastResolver(new EloquentModelDetector(new AstParser)))->declaresSetMutator('App\\Models\\Account', 'secret_key', $basePath),
        );
    }
}
