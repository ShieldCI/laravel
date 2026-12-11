<?php

declare(strict_types=1);

namespace ShieldCI\Tests\Unit\Support;

use PhpParser\Node\Expr;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Name;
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

    private const BASE_ACCOUNT = <<<'PHP'
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

abstract class BaseAccount extends Model
{
    public function setSecretAttribute($value): void
    {
        $this->attributes['secret'] = bcrypt($value);
    }
}
PHP;

    /**
     * @param  array<string, string>  $extraFiles
     * @return array{ModelCastResolver, string}
     */
    private function accountProject(string $body, string $extends = 'Model', array $extraFiles = []): array
    {
        $model = <<<PHP
<?php

namespace App\\Models;

use App\\Models\\Concerns\\SecretRules;
use Illuminate\\Database\\Eloquent\\Casts\\Attribute;
use Illuminate\\Database\\Eloquent\\Model;
use Illuminate\\Notifications\\Notifiable;

class Account extends {$extends}
{
{$body}
}
PHP;

        $basePath = $this->createTempDirectory([
            'app/Models/Account.php' => $model,
            'app/Models/BaseAccount.php' => self::BASE_ACCOUNT,
            ...$extraFiles,
        ]);

        return [new ModelCastResolver(new EloquentModelDetector(new AstParser)), $basePath];
    }

    private static function secretRules(string $body): string
    {
        return <<<PHP
<?php

namespace App\\Models\\Concerns;

trait SecretRules
{
{$body}
}
PHP;
    }

    /**
     * @return array<string, array{string, string, array<string, string>, bool|null}>
     */
    public static function hashingMutatorProvider(): array
    {
        $setter = fn (string $body, string $modifiers = 'public'): string => "    {$modifiers} function setSecretAttribute(\$value): void\n    {\n{$body}\n    }";
        $attribute = fn (string $body, string $type = ': Attribute'): string => "    protected function secret(){$type}\n    {\n{$body}\n    }";
        $hashing = "        \$this->attributes['secret'] = bcrypt(\$value);";
        $none = [];

        return [
            'no mutator' => ['', 'Model', $none, null],
            'setter hashing' => [$setter($hashing), 'Model', $none, true],
            'setter hashing inside a condition' => [$setter("        if (\$value !== null) {\n    {$hashing}\n        }"), 'Model', $none, true],
            'setter storing the value' => [$setter("        \$this->attributes['secret'] = \$value;"), 'Model', $none, false],
            'setter appending to the value' => [$setter("        \$this->attributes['secret'] .= bcrypt(\$value);"), 'Model', $none, false],
            'setter replacing every attribute' => [$setter("        \$this->attributes = ['secret' => bcrypt(\$value)];"), 'Model', $none, false],
            'setter writing another key' => [$setter("        \$this->attributes['other'] = bcrypt(\$value);"), 'Model', $none, false],
            'setter writing nothing' => [$setter('        $this->audit($value);'), 'Model', $none, false],
            'setter destructuring into the attributes' => [$setter("{$hashing}\n        [\$this->attributes['secret']] = [\$value];"), 'Model', $none, false],
            'setter reading the attributes' => [$setter("{$hashing}\n        \$this->audit(\$this->attributes);"), 'Model', $none, false],
            'setter writing a dynamic property' => [$setter("{$hashing}\n        \$this->{'attributes'}['secret'] = \$value;"), 'Model', $none, false],
            'setter calling a dynamic method' => [$setter("{$hashing}\n        \$this->{\$this->writer}(\$value);"), 'Model', $none, false],
            'setter calling setRawAttributes' => [$setter("{$hashing}\n        \$this->setRawAttributes(['secret' => \$value]);"), 'Model', $none, false],
            'setter calling parent::setAttribute' => [$setter("{$hashing}\n        parent::setAttribute('secret', \$value);"), 'Model', $none, false],
            'static setter' => [$setter('        static::$last = bcrypt($value);', 'public static'), 'Model', $none, false],
            'abstract setter' => ['    abstract public function setSecretAttribute($value): void;', 'Model', $none, false],
            'Attribute::make with a named set arrow function' => [$attribute('        return Attribute::make(set: fn ($value) => bcrypt($value));'), 'Model', $none, true],
            'Attribute::make with a positional set closure' => [$attribute("        return Attribute::make(null, function (\$value) {\n            return bcrypt(\$value);\n        });"), 'Model', $none, true],
            'Attribute::set with a hashing arrow function' => [$attribute('        return Attribute::set(fn ($value) => bcrypt($value));'), 'Model', $none, true],
            'nullable Attribute return type' => [$attribute('        return Attribute::make(set: fn ($value) => bcrypt($value));', ': ?Attribute'), 'Model', $none, true],
            'new Attribute with a set closure returning the value' => [$attribute("        return new Attribute(set: function (\$value) {\n            return \$value;\n        });"), 'Model', $none, false],
            'set closure that returns nothing' => [$attribute("        return Attribute::make(set: function (\$value) {\n            bcrypt(\$value);\n        });"), 'Model', $none, false],
            'Attribute::make with no set' => [$attribute('        return Attribute::make(get: fn ($value) => $value);'), 'Model', $none, null],
            'Attribute::make with a null set' => [$attribute('        return Attribute::make(fn ($value) => $value, null);'), 'Model', $none, null],
            'Attribute::get' => [$attribute('        return Attribute::get(fn ($value) => $value);'), 'Model', $none, null],
            'another Attribute factory' => [$attribute('        return Attribute::fake(fn ($value) => $value);'), 'Model', $none, false],
            'Attribute::make with a spread' => [$attribute('        return Attribute::make(...$this->parts());'), 'Model', $none, false],
            'a set that is not a closure' => [$attribute("        return Attribute::make(set: 'bcrypt');"), 'Model', $none, false],
            'more than a return' => [$attribute("        \$this->touch();\n\n        return Attribute::make(set: fn (\$value) => bcrypt(\$value));"), 'Model', $none, false],
            'returning another Attribute class' => [$attribute('        return \App\Support\Attribute::make(set: fn ($value) => bcrypt($value));'), 'Model', $none, false],
            'Attribute|null return type' => [$attribute('        return Attribute::make(set: fn ($value) => bcrypt($value));', ': Attribute|null'), 'Model', $none, true],
            'null|Attribute return type' => [$attribute('        return Attribute::make(set: fn ($value) => $value);', ': null|Attribute'), 'Model', $none, false],
            'union of Attribute and another class' => [$attribute('        return Attribute::make(set: fn ($value) => $value);', ': Attribute|\App\Support\Secret'), 'Model', $none, null],
            'union of Attribute, another class and null' => [$attribute('        return Attribute::make(set: fn ($value) => $value);', ': Attribute|\App\Support\Secret|null'), 'Model', $none, null],
            'no return type' => [$attribute('        return Attribute::make(set: fn ($value) => $value);', ''), 'Model', $none, null],
            'return type of another class' => [$attribute('        return Attribute::make(set: fn ($value) => $value);', ': \App\Support\Attribute'), 'Model', $none, null],
            'setter wins over the Attribute' => [
                $setter($hashing)."\n\n".$attribute('        return Attribute::make(set: fn ($value) => $value);'),
                'Model',
                $none,
                true,
            ],
            'inherited hashing setter' => ['', 'BaseAccount', $none, true],
            'own setter overriding the inherited one' => [$setter("        \$this->attributes['secret'] = \$value;"), 'BaseAccount', $none, false],
            'hashing setter in a trait' => ['    use SecretRules;', 'Model', ['app/Models/Concerns/SecretRules.php' => self::secretRules($setter($hashing))], true],
            'raw setter in a trait' => ['    use SecretRules;', 'Model', ['app/Models/Concerns/SecretRules.php' => self::secretRules($setter("        \$this->attributes['secret'] = \$value;"))], false],
            'trait using a trait with a raw setter' => ['    use SecretRules;', 'Model', [
                'app/Models/Concerns/SecretRules.php' => self::secretRules('    use LegacySecret;'),
                'app/Models/Concerns/LegacySecret.php' => str_replace('trait SecretRules', 'trait LegacySecret', self::secretRules($setter("        \$this->attributes['secret'] = \$value;"))),
            ], false],
            'own method over the trait' => [$setter($hashing)."\n\n    use SecretRules;", 'Model', ['app/Models/Concerns/SecretRules.php' => self::secretRules($setter("        \$this->attributes['secret'] = \$value;"))], true],
            'trait without the mutator' => ['    use SecretRules;', 'Model', ['app/Models/Concerns/SecretRules.php' => self::secretRules('')], null],
            'adaptation of another method' => ["    use SecretRules {\n        audit as protected;\n    }", 'Model', ['app/Models/Concerns/SecretRules.php' => self::secretRules('')], null],
            'visibility-only alias of the mutator' => ["    use SecretRules {\n        setSecretAttribute as protected;\n    }", 'Model', ['app/Models/Concerns/SecretRules.php' => self::secretRules($setter($hashing))], true],
            'insteadof in a later use picking the raw mutator' => ["    use SecretRules;\n    use Concerns\\LegacySecret {\n        Concerns\\LegacySecret::setSecretAttribute insteadof SecretRules;\n    }", 'Model', [
                'app/Models/Concerns/SecretRules.php' => self::secretRules($setter($hashing)),
                'app/Models/Concerns/LegacySecret.php' => str_replace('trait SecretRules', 'trait LegacySecret', self::secretRules($setter("        \$this->attributes['secret'] = \$value;"))),
            ], false],
            'one trait mutator reached through two traits' => ['    use SecretRules, Concerns\\LegacySecret;', 'Model', [
                'app/Models/Concerns/SecretRules.php' => self::secretRules($setter($hashing)),
                'app/Models/Concerns/LegacySecret.php' => str_replace('trait SecretRules', 'trait LegacySecret', self::secretRules('    use SecretRules;')),
            ], true],
            'only an abstract mutator' => ['    use SecretRules;', 'Model', ['app/Models/Concerns/SecretRules.php' => self::secretRules('    abstract public function setSecretAttribute($value): void;')], false],
            'an abstract mutator beside a hashing one' => ['    use SecretRules, Concerns\\LegacySecret;', 'Model', [
                'app/Models/Concerns/SecretRules.php' => self::secretRules('    abstract public function setSecretAttribute($value): void;'),
                'app/Models/Concerns/LegacySecret.php' => str_replace('trait SecretRules', 'trait LegacySecret', self::secretRules($setter($hashing))),
            ], true],
            'two traits supplying the mutator' => ['    use SecretRules, Concerns\LegacySecret;', 'Model', [
                'app/Models/Concerns/SecretRules.php' => self::secretRules($setter($hashing)),
                'app/Models/Concerns/LegacySecret.php' => str_replace('trait SecretRules', 'trait LegacySecret', self::secretRules($setter($hashing))),
            ], false],
            'alias of a named trait method to the mutator' => ["    use SecretRules {\n        SecretRules::hashSecret as setSecretAttribute;\n    }", 'Model', ['app/Models/Concerns/SecretRules.php' => self::secretRules(str_replace('setSecretAttribute', 'hashSecret', $setter($hashing)))], true],
            'alias of a method no trait has' => ["    use SecretRules {\n        missingSecret as setSecretAttribute;\n    }", 'Model', ['app/Models/Concerns/SecretRules.php' => self::secretRules('')], false],
            'alias from a trait that cannot be read' => ["    use SecretRules {\n        legacySecret as setSecretAttribute;\n    }", 'Model', $none, false],
            'alias naming the mutator' => ["    use SecretRules {\n        legacySecret as setSecretAttribute;\n    }", 'Model', ['app/Models/Concerns/SecretRules.php' => self::secretRules('')], false],
            'trait declared in the model file' => ['    use LocalSecret;', 'Model', ['app/Models/Account.php' => "<?php\n\nnamespace App\\Models;\n\nuse Illuminate\\Database\\Eloquent\\Model;\n\ntrait LocalSecret\n{\n".$setter($hashing)."\n}\n\nclass Account extends Model\n{\n    use LocalSecret;\n}\n"], true],
            'setter assigning $this to a local' => [$setter("{$hashing}\n        \$self = \$this;"), 'Model', $none, false],
            'setter passing $this on' => [$setter("{$hashing}\n        event(\$this);"), 'Model', $none, false],
            'trait that uses itself' => ['    use SecretRules;', 'Model', ['app/Models/Concerns/SecretRules.php' => self::secretRules('    use SecretRules;')], false],
            'project trait that cannot be read' => ['    use SecretRules;', 'Model', $none, false],
            'loaded vendor trait without the mutator' => ['    use Notifiable;', 'Model', $none, null],
            'unloadable first-party trait' => ['    use \Laravel\Passport\HasApiTokens;', 'Model', $none, null],
            'unloadable third-party trait' => ['    use \Vendor\Package\HasSecret;', 'Model', $none, false],
            'chain leaving the project' => ['', '\Vendor\Package\Account', $none, false],
        ];
    }

    /**
     * @dataProvider hashingMutatorProvider
     *
     * @param  array<string, string>  $extraFiles
     */
    #[DataProvider('hashingMutatorProvider')]
    public function test_proves_the_set_mutator_hashes_the_value(string $body, string $extends, array $extraFiles, ?bool $expected): void
    {
        [$resolver, $basePath] = $this->accountProject($body, $extends, $extraFiles);
        $isHashed = static fn (Expr $value): bool => $value instanceof FuncCall
            && $value->name instanceof Name
            && $value->name->toLowerString() === 'bcrypt';

        $this->assertSame($expected, $resolver->setMutatorsHash('App\\Models\\Account', 'secret', $basePath, $isHashed));
    }

    /**
     * @return array<string, array{string, string, array<string, string>, bool, bool}>
     */
    public static function storedValueProvider(): array
    {
        $none = [];

        return [
            'neither cast nor accessor' => ["    protected \$casts = ['born_on' => 'date'];", 'Model', $none, true, true],
            'cast in the property' => ["    protected \$casts = ['secret' => 'encrypted'];", 'Model', $none, true, false],
            'cast in casts()' => ["    protected function casts(): array { return ['secret' => 'encrypted']; }", 'Model', $none, true, false],
            'casts() Laravel does not read' => ["    protected function casts(): array { return ['secret' => 'encrypted']; }", 'Model', $none, false, true],
            'casts() that cannot be read' => ['    protected function casts(): array { return $this->secretCasts(); }', 'Model', $none, true, false],
            'get accessor method' => ['    public function getSecretAttribute($value) { return decrypt($value); }', 'Model', $none, true, false],
            'getAttribute override' => ['    public function getAttribute($key) { return parent::getAttribute($key); }', 'Model', $none, true, false],
            'Attribute with a get' => ["    protected function secret(): Attribute\n    {\n        return Attribute::make(get: fn (\$value) => decrypt(\$value));\n    }", 'Model', $none, true, false],
            'Attribute|null with a get' => ["    protected function secret(): Attribute|null\n    {\n        return Attribute::make(get: fn (\$value) => decrypt(\$value));\n    }", 'Model', $none, true, false],
            'Attribute with only a set' => ["    protected function secret(): Attribute\n    {\n        return Attribute::set(fn (\$value) => bcrypt(\$value));\n    }", 'Model', $none, true, true],
            'Attribute that cannot be read' => ["    protected function secret(): Attribute\n    {\n        return \$this->secretAttribute();\n    }", 'Model', $none, true, false],
            'get accessor in a trait' => ['    use SecretRules;', 'Model', ['app/Models/Concerns/SecretRules.php' => self::secretRules('    public function getSecretAttribute($value) { return $value; }')], true, false],
            'project trait that cannot be read' => ['    use SecretRules;', 'Model', $none, true, false],
            'project parent with the setter only' => ['', 'BaseAccount', $none, true, true],
            'chain leaving the project' => ['', '\Vendor\Package\Account', $none, true, false],
        ];
    }

    /**
     * @dataProvider storedValueProvider
     *
     * @param  array<string, string>  $extraFiles
     */
    #[DataProvider('storedValueProvider')]
    public function test_proves_reading_the_attribute_returns_the_stored_value(string $body, string $extends, array $extraFiles, bool $readsCastsMethod, bool $expected): void
    {
        [$resolver, $basePath] = $this->accountProject($body, $extends, $extraFiles);

        $this->assertSame($expected, $resolver->readsStoredValue('App\\Models\\Account', 'secret', $basePath, $readsCastsMethod));
    }

    public function test_finds_a_project_trait_by_name(): void
    {
        $basePath = $this->createTempDirectory([
            'app/Models/Concerns/SecretRules.php' => self::secretRules(''),
            'app/Models/Concerns/Unparsable.php' => "<?php\n\ntrait Unparsable {\n",
        ]);
        $detector = new EloquentModelDetector(new AstParser);

        $this->assertNotNull($detector->findProjectTrait('\\App\\Models\\Concerns\\SecretRules', $basePath));
        $this->assertNull($detector->findProjectTrait('App\\Models\\Concerns\\Missing', $basePath));
        $this->assertNull($detector->findProjectTrait('App\\Models\\Concerns\\Unparsable', $basePath));
        $this->assertNull($detector->findProjectTrait('Vendor\\Concerns\\SecretRules', $basePath));
    }
}
