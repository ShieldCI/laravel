<?php

declare(strict_types=1);

namespace ShieldCI\Tests\Unit\Analyzers\CodeQuality;

use Illuminate\Config\Repository;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use ShieldCI\Analyzers\CodeQuality\MethodLengthAnalyzer;
use ShieldCI\AnalyzersCore\Contracts\AnalyzerInterface;
use ShieldCI\AnalyzersCore\Contracts\ResultInterface;
use ShieldCI\AnalyzersCore\Enums\Severity;
use ShieldCI\Tests\AnalyzerTestCase;

class MethodLengthAnalyzerTest extends AnalyzerTestCase
{
    /**
     * @param  array<string, mixed>  $config
     */
    protected function createAnalyzer(array $config = []): AnalyzerInterface
    {
        $configRepo = new Repository([
            'shieldci' => [
                'analyzers' => [
                    'code-quality' => $config,
                ],
            ],
        ]);

        return new MethodLengthAnalyzer($this->parser, $configRepo);
    }

    /** @test */
    #[Test]
    public function test_detects_long_methods(): void
    {
        $statements = str_repeat('        $var = "value";'."\n", 60);

        $code = <<<PHP
<?php

namespace App\Services;

class DataProcessor
{
    public function processData(\$input)
    {
{$statements}
        return \$var;
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/DataProcessor.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('lines', $result);
    }

    /** @test */
    #[Test]
    public function test_passes_with_short_methods(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class UserService
{
    public function getName($user)
    {
        return $user->name ?? 'Unknown';
    }

    public function getEmail($user)
    {
        return $user->email;
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/UserService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    /** @test */
    #[Test]
    public function test_excludes_simple_getter_methods(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class DataService
{
    private $user;

    // Simple getter should be excluded (< 10 lines)
    public function getUser()
    {
        return $this->user;
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/DataService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Should pass because simple getters are excluded
        $this->assertPassed($result);
    }

    /** @test */
    #[Test]
    public function test_flags_large_getter_methods(): void
    {
        $statements = str_repeat('        $var = "value";'."\n", 60);

        $code = <<<PHP
<?php

namespace App\Services;

class DataService
{
    // Large "getter" should NOT be excluded (> 10 lines)
    public function getUsersWithComplexFiltering()
    {
{$statements}
        return \$var;
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/DataService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Should fail because large methods are not excluded, even if they start with "get"
        $this->assertWarning($result);
        $this->assertHasIssueContaining('getUsersWithComplexFiltering', $result);
    }

    /** @test */
    #[Test]
    public function test_excludes_simple_setter_methods(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class DataService
{
    private $config;

    // Simple setter should be excluded (< 10 lines)
    public function setConfig($config)
    {
        $this->config = $config;
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/DataService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Should pass because simple setters are excluded
        $this->assertPassed($result);
    }

    /** @test */
    #[Test]
    public function test_excludes_simple_is_methods(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class ValidationService
{
    private $valid;

    // Simple is* method should be excluded (< 10 lines)
    public function isValid()
    {
        return $this->valid === true;
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/ValidationService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Should pass because simple is* methods are excluded
        $this->assertPassed($result);
    }

    /** @test */
    #[Test]
    public function test_excludes_simple_has_methods(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

class UserService
{
    private $permissions = [];

    // Simple has* method should be excluded (< 10 lines)
    public function hasPermission($permission)
    {
        return in_array($permission, $this->permissions);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/UserService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Should pass because simple has* methods are excluded
        $this->assertPassed($result);
    }

    /** @test */
    #[Test]
    public function test_flags_large_methods_matching_exclude_patterns(): void
    {
        $statements = str_repeat('        $var = "value";'."\n", 60);

        $code = <<<PHP
<?php

namespace App\Services;

class FeatureService
{
    // Large methods should NOT be excluded, even if they match patterns
    public function setConfigurationFromMultipleSources(\$sources)
    {
{$statements}
        return true;
    }

    public function isOrderValidForProcessing(\$order)
    {
{$statements}
        return true;
    }

    public function hasAdvancedPermissions(\$user)
    {
{$statements}
        return true;
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/FeatureService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Should fail because these methods are too large to be simple accessors
        $this->assertWarning($result);
        $this->assertHasIssueContaining('setConfigurationFromMultipleSources', $result);
        $this->assertHasIssueContaining('isOrderValidForProcessing', $result);
        $this->assertHasIssueContaining('hasAdvancedPermissions', $result);
    }

    /** @test */
    #[Test]
    public function test_method_at_exact_threshold_passes(): void
    {
        // Exactly 50 physical lines (at threshold, not over)
        // Method declaration + 47 statements + closing brace = 50 lines
        $statements = str_repeat('        $var = "value";'."\n", 47);

        $code = <<<PHP
<?php

namespace App\Services;

class Service
{
    public function process()
    {
{$statements}    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/Service.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Should pass because we're at threshold, not over
        $this->assertPassed($result);
    }

    /** @test */
    #[Test]
    public function test_method_at_threshold_plus_one_fails(): void
    {
        // 51 physical lines (threshold + 1)
        // Method declaration + 48 statements + closing brace = 51 lines
        $statements = str_repeat('        $var = "value";'."\n", 48);

        $code = <<<PHP
<?php

namespace App\Services;

class Service
{
    public function process()
    {
{$statements}    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/Service.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Should fail because we're over threshold
        $this->assertWarning($result);
    }

    /** @test */
    #[Test]
    public function test_severity_is_low_for_moderate_length(): void
    {
        // 60 lines (1.2x threshold)
        $statements = str_repeat('        $var = "value";'."\n", 60);

        $code = <<<PHP
<?php

namespace App\Services;

class Service
{
    public function process()
    {
{$statements}
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/Service.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertSame(Severity::Low, $issues[0]->severity);
    }

    /** @test */
    #[Test]
    public function test_severity_is_medium_for_excessive_length(): void
    {
        // 100 lines (2x threshold)
        $statements = str_repeat('        $var = "value";'."\n", 100);

        $code = <<<PHP
<?php

namespace App\Services;

class Service
{
    public function process()
    {
{$statements}
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/Service.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertSame(Severity::Medium, $issues[0]->severity);
    }

    /** @test */
    #[Test]
    public function test_detects_long_standalone_functions(): void
    {
        $statements = str_repeat('    $var = "value";'."\n", 60);

        $code = <<<PHP
<?php

namespace App\Helpers;

function processHelper(\$data)
{
{$statements}
    return \$var;
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Helpers/helpers.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('processHelper', $result);
    }

    /** @test */
    #[Test]
    public function test_handles_abstract_methods(): void
    {
        $code = <<<'PHP'
<?php

namespace App\Services;

abstract class BaseService
{
    // Abstract method has no body, should not be flagged
    abstract public function process($data);

    public function helper()
    {
        return 'test';
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/BaseService.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Should pass because abstract method has no statements
        $this->assertPassed($result);
    }

    /** @test */
    #[Test]
    public function test_detects_multiple_long_methods_in_one_file(): void
    {
        $statements = str_repeat('        $var = "value";'."\n", 60);

        $code = <<<PHP
<?php

namespace App\Services;

class Service
{
    public function firstMethod()
    {
{$statements}
        return \$var;
    }

    public function secondMethod()
    {
{$statements}
        return \$var;
    }

    public function shortMethod()
    {
        return 'short';
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/Service.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $issues = $result->getIssues();
        $this->assertCount(2, $issues);
        $this->assertHasIssueContaining('firstMethod', $result);
        $this->assertHasIssueContaining('secondMethod', $result);
    }

    /** @test */
    #[Test]
    public function test_includes_correct_metadata(): void
    {
        $statements = str_repeat('        $var = "value";'."\n", 60);

        $code = <<<PHP
<?php

namespace App\Services;

class Service
{
    public function process()
    {
{$statements}
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/Service.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $issues = $result->getIssues();
        $this->assertCount(1, $issues);

        $metadata = $issues[0]->metadata;
        $this->assertArrayHasKey('name', $metadata);
        $this->assertArrayHasKey('type', $metadata);
        $this->assertArrayHasKey('lines', $metadata);
        $this->assertArrayHasKey('threshold', $metadata);
        $this->assertSame('process', $metadata['name']);
        $this->assertSame('method', $metadata['type']);
        $this->assertSame(50, $metadata['threshold']);
    }

    /** @test */
    #[Test]
    public function test_recommendation_uses_configured_threshold(): void
    {
        $statements = str_repeat('        $var = "value";'."\n", 80);

        $code = <<<PHP
<?php

namespace App\Services;

class Service
{
    public function process()
    {
{$statements}
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/Service.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer([
            'method-length' => [
                'threshold' => 75,
            ],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $issues = $result->getIssues();
        $this->assertCount(1, $issues);

        // Verify recommendation includes the configured threshold (75), not hardcoded "30-50 lines"
        $this->assertStringContainsString('Maximum recommended length: 75 lines', $issues[0]->recommendation);
    }

    /** @test */
    #[Test]
    public function test_recommendation_uses_default_threshold(): void
    {
        $statements = str_repeat('        $var = "value";'."\n", 60);

        $code = <<<PHP
<?php

namespace App\Services;

class Service
{
    public function process()
    {
{$statements}
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/Service.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $issues = $result->getIssues();
        $this->assertCount(1, $issues);

        // Verify recommendation includes the default threshold (50 lines)
        $this->assertStringContainsString('Maximum recommended length: 50 lines', $issues[0]->recommendation);
    }

    /** @test */
    #[Test]
    public function test_differentiates_functions_from_methods(): void
    {
        $statements = str_repeat('    $var = "value";'."\n", 60);

        // Test with a global function
        $code = <<<PHP
<?php

function processData(\$data)
{
{$statements}
}

class Service
{
    public function processOrder(\$order)
    {
{$statements}
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/helpers.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $issues = $result->getIssues();
        $this->assertCount(2, $issues);

        // Check global function uses "Function" wording
        $functionIssue = collect($issues)->first(fn ($issue) => $issue->metadata['type'] === 'function');
        $this->assertNotNull($functionIssue);
        $this->assertStringContainsString("Function 'processData'", $functionIssue->message);
        $this->assertStringContainsString('This function has', $functionIssue->recommendation);

        // Check class method uses "Method" wording
        $methodIssue = collect($issues)->first(fn ($issue) => $issue->metadata['type'] === 'method');
        $this->assertNotNull($methodIssue);
        $this->assertStringContainsString("Method 'processOrder'", $methodIssue->message);
        $this->assertStringContainsString('This method has', $methodIssue->recommendation);
    }

    /** @test */
    #[Test]
    public function test_respects_custom_simple_accessor_max_lines_configuration(): void
    {
        // Create a getter with 8 physical lines (method declaration to closing brace)
        $code = <<<'PHP'
<?php

namespace App\Services;

class UserService
{
    private $user;

    public function getUser()
    {
        // Some comment
        $value = $this->user;
        // Another comment

        return $value;
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/UserService.php' => $code,
        ]);

        // Test with low main threshold (5) and strict accessor threshold (3)
        // The 8-line getter should be flagged (exceeds main threshold and accessor threshold)
        $analyzer = $this->createAnalyzer([
            'method-length' => [
                'threshold' => 5,
                'simple_accessor_max_lines' => 3,
            ],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('getUser', $result);

        // Test with low main threshold (5) but lenient accessor threshold (10)
        // The 8-line getter should be excluded (matches pattern and <= 10 lines)
        $analyzer = $this->createAnalyzer([
            'method-length' => [
                'threshold' => 5,
                'simple_accessor_max_lines' => 10,
            ],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    /** @test */
    #[Test]
    public function test_has_correct_analyzer_metadata(): void
    {
        $analyzer = $this->createAnalyzer();
        $metadata = $analyzer->getMetadata();

        $this->assertSame('method-length', $metadata->id);
        $this->assertSame('Method Length Analyzer', $metadata->name);
        $this->assertContains('maintainability', $metadata->tags);
    }

    /** @test */
    #[Test]
    public function test_excludes_filament_form_builder_chain(): void
    {
        // A Filament resource form() is a single return of a builder chain whose
        // length reflects the number of UI fields, not code complexity.
        $fields = str_repeat("            TextInput::make('field')->required()->maxLength(255),\n", 60);

        $code = <<<PHP
<?php

namespace App\Filament\Resources;

use Filament\Forms\Components\TextInput;
use Filament\Forms\Form;

class UserResource
{
    public function form(Form \$form): Form
    {
        return \$form
            ->schema([
{$fields}
            ]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Filament/Resources/UserResource.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // Should pass: a single-expression builder chain is declarative, not complex.
        $this->assertPassed($result);
    }

    /** @test */
    #[Test]
    public function test_excludes_filament_table_builder_chain(): void
    {
        $columns = str_repeat("                TextColumn::make('column')->sortable()->searchable(),\n", 30);
        $actions = str_repeat("                Action::make('do')->icon('heroicon-o-eye'),\n", 30);

        $code = <<<PHP
<?php

namespace App\Filament\Resources;

use Filament\Tables\Columns\TextColumn;
use Filament\Tables\Actions\Action;
use Filament\Tables\Table;

class UserResource
{
    public function table(Table \$table): Table
    {
        return \$table
            ->columns([
{$columns}
            ])
            ->actions([
{$actions}
            ]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Filament/Resources/UserResource.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    /** @test */
    #[Test]
    public function test_excludes_migration_schema_builder(): void
    {
        // Migration up() is a single Schema::create() expression; the closure body
        // (column definitions) must not count as method-level control flow.
        $columns = str_repeat("            \$table->string('column')->nullable();\n", 60);

        $code = <<<PHP
<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('users', function (Blueprint \$table) {
            \$table->id();
{$columns}
            \$table->timestamps();
        });
    }
};
PHP;

        $tempDir = $this->createTempDirectory([
            'database/migrations/2024_01_01_000000_create_users.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['database']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    /** @test */
    #[Test]
    public function test_still_flags_long_imperative_method_without_control_flow(): void
    {
        // Regression guard: many separate scalar-assignment statements are NOT a
        // declarative builder and must remain flagged even with no control flow.
        $statements = str_repeat('        $var = "value";'."\n", 60);

        $code = <<<PHP
<?php

namespace App\Services;

class DataProcessor
{
    public function processData(\$input)
    {
{$statements}
        return \$var;
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Services/DataProcessor.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('processData', $result);
    }

    /** @test */
    #[Test]
    public function test_fluent_chain_exclusion_can_be_disabled_via_config(): void
    {
        $fields = str_repeat("            TextInput::make('field')->required()->maxLength(255),\n", 60);

        $code = <<<PHP
<?php

namespace App\Filament\Resources;

use Filament\Forms\Components\TextInput;
use Filament\Forms\Form;

class UserResource
{
    public function form(Form \$form): Form
    {
        return \$form
            ->schema([
{$fields}
            ]);
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Filament/Resources/UserResource.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer([
            'method-length' => [
                'ignore_fluent_chains' => false,
            ],
        ]);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        // With the exclusion disabled, the long builder method is flagged again.
        $this->assertWarning($result);
        $this->assertHasIssueContaining('form', $result);
    }

    /** @test */
    #[Test]
    public function test_excludes_seeder_files(): void
    {
        // A seeder's run() is a data dump (huge insert arrays / JSON); its length
        // measures data volume, not code complexity, so it must not be flagged.
        $statements = str_repeat('        $var = "value";'."\n", 60);

        $code = <<<PHP
<?php

namespace Database\Seeders;

use Illuminate\Database\Seeder;

class BankSeeder extends Seeder
{
    public function run(): void
    {
{$statements}
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'database/seeders/BankSeeder.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['database']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    /** @test */
    #[Test]
    public function test_excludes_migration_files(): void
    {
        // A migration's up() is schema definition; length reflects table/column count,
        // not branching complexity.
        $statements = str_repeat('        $var = "value";'."\n", 60);

        $code = <<<PHP
<?php

use Illuminate\Database\Migrations\Migration;

return new class extends Migration
{
    public function up(): void
    {
{$statements}
    }
};
PHP;

        $tempDir = $this->createTempDirectory([
            'database/migrations/2024_01_01_000000_create_things.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['database']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    /** @test */
    #[Test]
    public function test_excludes_factory_files(): void
    {
        $statements = str_repeat('        $var = "value";'."\n", 60);

        $code = <<<PHP
<?php

namespace Database\Factories;

use Illuminate\Database\Eloquent\Factories\Factory;

class UserFactory extends Factory
{
    public function definition(): array
    {
{$statements}
        return [];
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'database/factories/UserFactory.php' => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['database']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    /**
     * Analyse a single fixture file and return the result.
     *
     * @param  array<string, mixed>  $config
     */
    private function analyzeFixture(string $relativePath, string $code, array $config = []): ResultInterface
    {
        $tempDir = $this->createTempDirectory([$relativePath => $code]);

        $analyzer = $this->createAnalyzer($config);
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        return $analyzer->analyze();
    }

    /** @test */
    #[Test]
    public function test_declarative_array_stays_exempt_after_a_narrowing_assignment(): void
    {
        // A resource's toArray() is declarative: its length tracks how many fields it
        // declares, not branching logic. Prefixing the return with the type-narrowing
        // assignment that static analysis at level 9 obliges you to write must not
        // change that. Before the fix, the leading PropertyFetch defeated the
        // exemption and the method was flagged.
        $entries = str_repeat("            'key' => \$this->value,\n", 60);

        $code = <<<PHP
<?php

namespace App\Http\Resources;

use Illuminate\Http\Resources\Json\JsonResource;

class OrderResource extends JsonResource
{
    public function toArray(\$request): array
    {
        /** @var \Illuminate\Support\Carbon|null \$placedAt */
        \$placedAt = \$this->placed_at;

        return [
            'placed_at' => \$placedAt?->toIso8601String(),
{$entries}
        ];
    }
}
PHP;

        $path = 'app/Http/Resources/OrderResource.php';

        $this->assertPassed($this->analyzeFixture($path, $code));

        // Re-run with the exemption switched off. Passing on its own would also be the
        // result if the fixture were never analysed, so proving the method is flagged
        // without the exemption is what shows the exemption is doing the work.
        $withoutExemption = $this->analyzeFixture($path, $code, [
            'method-length' => ['ignore_fluent_chains' => false],
        ]);

        $this->assertWarning($withoutExemption);
        $this->assertHasIssueContaining('toArray', $withoutExemption);
    }

    /** @test */
    #[Test]
    public function test_declarative_builder_is_exempt_regardless_of_statement_count(): void
    {
        // Six RateLimiter::for() blocks are no less declarative than five. The old
        // hard cap of five statements meant a shorter six-statement method was
        // flagged while a longer five-statement one was exempt.
        $block = <<<'PHP'
        RateLimiter::for('%s', function (Request $request) {
            return Limit::perMinute(60)
                ->by($request->user()?->id ?: $request->ip())
                ->response(function () {
                    return response(
                        'Too many requests',
                        429,
                        ['Retry-After' => 60]
                    );
                });
        });

PHP;

        $blocks = '';
        foreach (['api', 'web', 'uploads', 'reports', 'exports', 'webhooks'] as $name) {
            $blocks .= sprintf($block, $name);
        }

        $code = <<<PHP
<?php

namespace App\Providers;

use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\ServiceProvider;

class AppServiceProvider extends ServiceProvider
{
    public function boot(): void
    {
{$blocks}
    }
}
PHP;

        $path = 'app/Providers/AppServiceProvider.php';

        $this->assertPassed($this->analyzeFixture($path, $code));

        $withoutExemption = $this->analyzeFixture($path, $code, [
            'method-length' => ['ignore_fluent_chains' => false],
        ]);

        $this->assertWarning($withoutExemption);
        $this->assertHasIssueContaining('boot', $withoutExemption);
    }

    /** @test */
    #[Test]
    public function test_still_flags_a_long_imperative_call_sequence(): void
    {
        // Regression guard for the statement-count bound. Every statement here is a
        // method call, so each one looks like a builder, and the array argument makes
        // the method carry the fluent-DSL signature. Nothing in the per-statement
        // checks separates this from configuration: only the count does.
        $statements = '';
        for ($i = 0; $i < 55; $i++) {
            $statements .= "        \$this->log('step', ['index' => {$i}]);\n";
        }

        $code = <<<PHP
<?php

namespace App\Services;

class ReportBuilder
{
    public function buildReport(\$input)
    {
{$statements}
    }
}
PHP;

        $result = $this->analyzeFixture('app/Services/ReportBuilder.php', $code);

        $this->assertWarning($result);
        $this->assertHasIssueContaining('buildReport', $result);
    }

    /** @test */
    #[Test]
    public function test_trailing_comment_does_not_defeat_the_exemption(): void
    {
        // A comment parses as Stmt\Nop, which is neither a Return_ nor an Expression.
        // Without filtering it out, a note written after the return disqualifies the
        // method while the same note written above it does not.
        $fields = str_repeat("                TextInput::make('field')->required(),\n", 60);

        $code = <<<PHP
<?php

namespace App\Filament\Resources;

use Filament\Forms\Components\TextInput;
use Filament\Forms\Form;

class UserResource
{
    public function form(Form \$form): Form
    {
        return \$form
            ->schema([
{$fields}
            ]);

        // TODO: add the archived-at column once the migration lands
    }
}
PHP;

        $path = 'app/Filament/Resources/UserResource.php';

        $this->assertPassed($this->analyzeFixture($path, $code));

        $withoutExemption = $this->analyzeFixture($path, $code, [
            'method-length' => ['ignore_fluent_chains' => false],
        ]);

        $this->assertWarning($withoutExemption);
        $this->assertHasIssueContaining('form', $withoutExemption);
    }

    /** @test */
    #[Test]
    public function test_setup_statements_are_budgeted_not_unlimited(): void
    {
        // Three locals before the declaration are allowed; a fourth means the method is
        // built from setup rather than carrying a little, so it stays flagged. Nothing
        // else in the suite is sensitive to MAX_SETUP_STATEMENTS: the sixty-scalar
        // fixture is rejected for having no array or chain at all, at any budget.
        $entries = str_repeat("            'key' => \$this->value,\n", 60);

        $fixture = function (int $locals) use ($entries): string {
            $setup = '';
            for ($i = 0; $i < $locals; $i++) {
                $setup .= "        \$local{$i} = \$this->attributes['field{$i}'];\n";
            }

            return <<<PHP
<?php

namespace App\Http\Resources;

use Illuminate\Http\Resources\Json\JsonResource;

class InvoiceResource extends JsonResource
{
    public function toArray(\$request): array
    {
{$setup}
        return [
{$entries}
        ];
    }
}
PHP;
        };

        $path = 'app/Http/Resources/InvoiceResource.php';

        $this->assertPassed($this->analyzeFixture($path, $fixture(3)));

        $overBudget = $this->analyzeFixture($path, $fixture(4));

        $this->assertWarning($overBudget);
        $this->assertHasIssueContaining('toArray', $overBudget);
    }

    /**
     * Files are classified by their path inside the project, so a checkout under a directory
     * named like a tests or seeder folder is still measured (#732).
     *
     * @dataProvider ancestorDirectoryProvider
     */
    #[DataProvider('ancestorDirectoryProvider')]
    public function test_directories_above_the_base_path_do_not_classify_the_project(string $ancestor): void
    {
        $result = $this->analyzeLongMethodIn($ancestor, 'app/Services/ReportBuilder.php');

        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining("'build'", $result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function ancestorDirectoryProvider(): array
    {
        return [
            'tests' => ['srv/tests/storefront'],
            'Tests' => ['srv/Tests/storefront'],
            'test' => ['srv/test/storefront'],
            'Test' => ['srv/Test/storefront'],
            'seeders' => ['srv/database/seeders/storefront'],
            'migrations' => ['srv/database/migrations/storefront'],
            'factories' => ['srv/database/factories/storefront'],
        ];
    }

    /**
     * @dataProvider skippedProjectDirectoryProvider
     */
    #[DataProvider('skippedProjectDirectoryProvider')]
    public function test_a_test_or_database_directory_inside_the_project_is_still_skipped(string $path): void
    {
        $this->assertPassed($this->analyzeLongMethodIn('srv/storefront', $path));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function skippedProjectDirectoryProvider(): array
    {
        return [
            'tests' => ['tests/Support/ReportBuilder.php'],
            'seeders' => ['database/seeders/ReportBuilder.php'],
            'migrations' => ['database/migrations/ReportBuilder.php'],
            'factories' => ['database/factories/ReportBuilder.php'],
            'pre-Laravel 8 seeds' => ['database/seeds/ReportBuilder.php'],
            'module seeder' => ['Modules/Blog/Database/Seeders/BlogSeeder.php'],
            'module factory' => ['Modules/Blog/Database/Factories/BlogFactory.php'],
            'module migration' => ['Modules/Blog/Database/Migrations/2024_01_01_000000_create_posts.php'],
            'module tests' => ['Modules/Blog/Tests/Unit/BlogTest.php'],
            'test case' => ['tests/Unit/BlogTest.php'],
            'singular test at the root' => ['test/Unit/BlogTest.php'],
            'upper-case singular Test at the root' => ['Test/Feature/BlogTest.php'],
            'package migration' => ['packages/acme/blog/database/migrations/2024_01_01_000000_create_posts.php'],
            'app-modules tests' => ['app-modules/blog/tests/Unit/Blog.php'],
            'package tests' => ['packages/acme/blog/tests/Blog.php'],
            'upper-case tests under app' => ['app/Services/TESTS/Runner.php'],
            'tests under controllers' => ['app/Http/Controllers/Tests/ResultController.php'],
            'tests under a module app' => ['Modules/Blog/app/Tests/Runner.php'],
            'tests in an app module' => ['app/Modules/Shop/Tests/Feature/CartTest.php'],
            'database migrations under app' => ['app/Database/Migrations/Runner.php'],
            'database factories under app' => ['app/Support/Database/Factories/ConnectionResolver.php'],
            'database seeds under app' => ['app/Domain/Database/Seeds/Runner.php'],
            'database seeders under a module app' => ['Modules/Blog/app/Database/Seeders/Runner.php'],
            'migrations in an app module' => ['app/Modules/Shop/Database/Migrations/2024_01_01_000000_backfill_carts.php'],
            'lower-case migrations in an app module' => ['app/Modules/Shop/database/migrations/2024_01_01_000000_create_carts.php'],
        ];
    }

    /**
     * Only a singular test directory at the project root holds tests; one deeper down, or a
     * root directory or file merely named like one, is application code and still measured (#928).
     *
     * @dataProvider reportedTestLikePathProvider
     */
    #[DataProvider('reportedTestLikePathProvider')]
    public function test_a_test_like_path_outside_a_root_test_directory_is_application_code(string $path): void
    {
        $result = $this->analyzeLongMethodIn('srv/storefront', $path);

        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining("'build'", $result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function reportedTestLikePathProvider(): array
    {
        return [
            'Test under controllers' => ['app/Http/Controllers/Test/ReportBuilder.php'],
            'test in an app module' => ['app/Modules/Shop/Test/ReportBuilder.php'],
            'testing at the root' => ['testing/ReportBuilder.php'],
            'tests-legacy at the root' => ['tests-legacy/ReportBuilder.php'],
            'test.php at the root' => ['test.php'],
        ];
    }

    public function test_a_root_test_directory_named_in_paths_is_skipped(): void
    {
        $statements = str_repeat('        $var = "value";'."\n", 60);

        $tempDir = $this->createTempDirectory([
            'test/Unit/InvoiceTest.php' => "<?php\n\nclass InvoiceTest\n{\n    public function test_totals(): void\n    {\n{$statements}    }\n}\n",
            'app/Services/Invoice.php' => "<?php\n\nclass Invoice\n{\n    public function total(): void\n    {\n{$statements}    }\n}\n",
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app', 'test']);

        $result = $analyzer->analyze();

        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining("'total'", $result);
    }

    /**
     * A scan root that reaches the root test directory through a parent segment still names
     * a file in it (#928).
     */
    public function test_a_root_test_directory_reached_through_a_parent_segment_is_skipped(): void
    {
        $statements = str_repeat('        $var = "value";'."\n", 60);

        $tempDir = $this->createTempDirectory([
            'storefront/test/Unit/InvoiceTest.php' => "<?php\n\nclass InvoiceTest\n{\n    public function test_totals(): void\n    {\n{$statements}    }\n}\n",
            'storefront/app/.keep' => '',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir.'/storefront');
        $analyzer->setPaths(['app/../test']);

        $this->assertPassed($analyzer->analyze());
    }

    /**
     * A scan root is read with its parent segments resolved, so one that climbs out of the base
     * path and back in still reaches the root test directory, one that steps through a tests
     * directory and out again does not, and the base path's own name never classifies the
     * project (#928).
     *
     * @dataProvider parentSegmentScanRootProvider
     */
    #[DataProvider('parentSegmentScanRootProvider')]
    public function test_a_scan_root_is_read_with_its_parent_segments_resolved(string $base, string $scanRoot, string $path, int $expected): void
    {
        $statements = str_repeat('        $var = "value";'."\n", 60);

        $tempDir = $this->createTempDirectory([
            "{$base}/{$path}" => "<?php\n\nclass Invoice\n{\n    public function total(): void\n    {\n{$statements}    }\n}\n",
            "{$base}/tests/.keep" => '',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir.'/'.$base);
        $analyzer->setPaths([$scanRoot]);

        $this->assertIssueCount($expected, $analyzer->analyze());
    }

    /**
     * @return array<string, array{string, string, string, int}>
     */
    public static function parentSegmentScanRootProvider(): array
    {
        return [
            'out of the base path and back into its test directory' => ['storefront', '../storefront/test', 'test/Unit/InvoiceTest.php', 0],
            'out of the base path and back into its tests directory' => ['storefront', '../storefront/tests', 'tests/Unit/InvoiceTest.php', 0],
            'through a tests directory and out again' => ['storefront', 'tests/../app', 'app/Services/Invoice.php', 1],
            'a base path named tests' => ['tests', '../tests/app', 'app/Services/Invoice.php', 1],
        ];
    }

    /**
     * A scan root outside the base path is read relative to it, so neither the directories
     * above the base path nor a tests directory a .. stepped through classify its files (#928).
     *
     * @dataProvider scanRootOutsideTheBasePathProvider
     */
    #[DataProvider('scanRootOutsideTheBasePathProvider')]
    public function test_a_scan_root_outside_the_base_path_is_not_classified_by_its_ancestors(string $base, string $scanRoot, string $path): void
    {
        $statements = str_repeat('        $var = "value";'."\n", 60);

        $tempDir = $this->createTempDirectory([
            $path => "<?php\n\nclass Invoice\n{\n    public function total(): void\n    {\n{$statements}    }\n}\n",
            "{$base}/app/.keep" => '',
            "{$base}/tests/.keep" => '',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir.'/'.$base);
        $analyzer->setPaths([$scanRoot]);

        $this->assertIssueCount(1, $analyzer->analyze());
    }

    /**
     * @return array<string, array{string, string, string}>
     */
    public static function scanRootOutsideTheBasePathProvider(): array
    {
        return [
            'a sibling under a tests ancestor' => ['tests/storefront', '../shared', 'tests/shared/Invoice.php'],
            'a sibling under a seeders ancestor' => ['database/seeders/storefront', '../shared', 'database/seeders/shared/InvoiceSeeder.php'],
            'a sibling under a commands ancestor' => ['Console/Commands/storefront', '../shared', 'Console/Commands/shared/Invoice.php'],
            'through a tests directory and out of the base path' => ['storefront', 'tests/../../shared', 'shared/Invoice.php'],
            'through an app directory and out of the base path' => ['storefront', 'app/../../shared', 'shared/Invoice.php'],
        ];
    }

    /**
     * A test directory above the base path does not classify the project, whichever part of
     * it is scanned (#928).
     */
    public function test_a_test_directory_above_the_base_path_does_not_classify_a_scanned_app_directory(): void
    {
        $statements = str_repeat('        $var = "value";'."\n", 60);

        $tempDir = $this->createTempDirectory([
            'test/storefront/app/Services/Invoice.php' => "<?php\n\nclass Invoice\n{\n    public function total(): void\n    {\n{$statements}    }\n}\n",
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir.'/test/storefront');
        $analyzer->setPaths(['app']);

        $this->assertIssueCount(1, $analyzer->analyze());
    }

    /**
     * The root test rule reads the path relative to the base path, so a file outside it is
     * not classified by the directories its full path starts with, and a Windows-spelled
     * path inside it still is (#928).
     *
     * @dataProvider rootTestClassificationProvider
     */
    #[DataProvider('rootTestClassificationProvider')]
    public function test_the_root_test_rule_reads_the_path_relative_to_the_base_path(string $basePath, string $file, bool $expected): void
    {
        $analyzer = $this->createAnalyzer();
        $this->assertInstanceOf(MethodLengthAnalyzer::class, $analyzer);
        $analyzer->setBasePath($basePath);

        $method = new \ReflectionMethod($analyzer, 'isTestFile');
        $method->setAccessible(true);

        $this->assertSame($expected, $method->invoke($analyzer, $file));
    }

    /**
     * @return array<string, array{string, string, bool}>
     */
    public static function rootTestClassificationProvider(): array
    {
        return [
            'inside the base path' => ['/srv/storefront', '/srv/storefront/test/Unit/InvoiceTest.php', true],
            'base path with a trailing slash' => ['/srv/storefront/', '/srv/storefront/test/Unit/InvoiceTest.php', true],
            'Windows separators' => ['C:\\srv\\storefront', 'C:\\srv\\storefront\\test\\Unit\\InvoiceTest.php', true],
            'outside the base path, under a root test directory' => ['/srv/storefront', '/test/Unit/InvoiceTest.php', false],
            'outside the base path, Windows separators' => ['C:\\srv\\storefront', 'C:\\test\\Unit\\InvoiceTest.php', false],
            'the test directory of a sibling project' => ['/srv/storefront', '/srv/storefront-admin/test/Unit/InvoiceTest.php', false],
            'a dot base path' => ['.', './test/Unit/InvoiceTest.php', true],
            'a dot base path and an absolute file' => ['.', '/test/Unit/InvoiceTest.php', false],
            'a parent segment into the test directory' => ['/srv/storefront', '/srv/storefront/app/../test/Unit/InvoiceTest.php', true],
            'a dot segment before the test directory' => ['/srv/storefront', '/srv/storefront/./test/Unit/InvoiceTest.php', true],
            'a parent segment out of the test directory' => ['/srv/storefront', '/srv/storefront/test/../app/Invoice.php', false],
            'parent segments that climb above the base path' => ['/srv/storefront', '/srv/storefront/app/../../test/Unit/InvoiceTest.php', false],
            'a root file named test' => ['/srv/storefront', '/srv/storefront/test', false],
            'a drive letter in another case' => ['C:\\srv\\storefront', 'c:\\srv\\storefront\\test\\Unit\\InvoiceTest.php', false],
            'a drive letter in another case, under tests' => ['C:\\srv\\storefront', 'c:\\srv\\storefront\\tests\\Unit\\InvoiceTest.php', true],
        ];
    }

    /**
     * A class extending Laravel's Factory, Seeder or Migration, or a base factory or seeder
     * named like one, is a development file wherever it sits, with the parent read through
     * the file's imports, an alias or a fully qualified name.
     *
     * @dataProvider developmentParentProvider
     */
    #[DataProvider('developmentParentProvider')]
    public function test_a_class_extending_laravel_scaffolding_is_a_development_file(string $path, string $imports, string $extends): void
    {
        $this->assertPassed($this->analyzeLongMethodIn('srv/storefront', $path, $imports, $extends));
    }

    /**
     * @return array<string, array{string, string, string}>
     */
    public static function developmentParentProvider(): array
    {
        return [
            'imported factory' => ['app/Domain/Blog/Factories/PostFactory.php', 'use Illuminate\Database\Eloquent\Factories\Factory;', 'extends Factory'],
            'aliased seeder' => ['app/Domain/Catalog/CatalogSeeder.php', 'use Illuminate\Database\Seeder as BaseSeeder;', 'extends BaseSeeder'],
            'fully qualified seeder' => ['Modules/Blog/app/Seeding/BlogSeeder.php', '', 'extends \Illuminate\Database\Seeder'],
            'factory extending a base factory' => ['app/Domain/Blog/PostFactory.php', '', 'extends BaseFactory'],
            'seeder extending a base seeder' => ['app/Domain/Catalog/CatalogSeeder.php', 'use App\Support\Seeding\CatalogBaseSeeder;', 'extends CatalogBaseSeeder'],
            'migration outside a migrations directory' => ['packages/acme/billing/src/migrations/2024_01_01_000000_create_invoices.php', 'use Illuminate\Database\Migrations\Migration;', 'extends Migration'],
        ];
    }

    /**
     * Only Laravel's own Factory, Seeder and Migration, or a base named like a factory or
     * seeder, count: a parent of the same bare short name from another namespace, a parent
     * named like neither, or a Migration parent in a file not named like a migration leaves
     * the class application code.
     *
     * @dataProvider unrelatedParentProvider
     */
    #[DataProvider('unrelatedParentProvider')]
    public function test_a_class_extending_another_parent_is_application_code(string $path, string $imports, string $extends): void
    {
        $result = $this->analyzeLongMethodIn('srv/storefront', $path, $imports, $extends);

        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining("'build'", $result);
    }

    /**
     * @return array<string, array{string, string, string}>
     */
    public static function unrelatedParentProvider(): array
    {
        return [
            'factory imported from another namespace' => ['app/Services/ClientFactory.php', 'use App\Support\Factory;', 'extends Factory'],
            'factory resolved against the own namespace' => ['app/Services/ClientFactory.php', '', 'extends Factory'],
            'seeder imported from another namespace' => ['app/Services/CatalogSeeder.php', 'use Acme\Seeding\Seeder;', 'extends Seeder'],
            'factory extending a class not named like a factory' => ['app/Services/ClientFactory.php', '', 'extends Client'],
            'seeder extending a class not named like a seeder' => ['app/Services/CatalogSeeder.php', '', 'extends Something'],
            'migration-named file extending another class' => ['packages/acme/billing/src/migrations/2024_01_01_000000_create_invoices.php', 'use App\Support\Runner;', 'extends Runner'],
            'migration parent in a file not named like a migration' => ['packages/acme/billing/src/InvoiceTable.php', 'use Illuminate\Database\Migrations\Migration;', 'extends Migration'],
        ];
    }

    /**
     * A class named like a factory, test or seeder is application code unless it sits in a
     * tests or database directory or, for a factory or seeder, extends Laravel's Factory or
     * Seeder or a base named like one.
     *
     * @dataProvider fixtureNamedApplicationFileProvider
     */
    #[DataProvider('fixtureNamedApplicationFileProvider')]
    public function test_a_class_named_like_a_fixture_outside_its_directory_is_application_code(string $path): void
    {
        $result = $this->analyzeLongMethodIn('srv/storefront', $path);

        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining("'build'", $result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function fixtureNamedApplicationFileProvider(): array
    {
        return [
            'factory suffix' => ['app/Services/InvoiceFactory.php'],
            'test suffix' => ['app/Services/RetryTest.php'],
            'seeder suffix' => ['app/Services/CatalogSeeder.php'],
        ];
    }

    /**
     * A method over the default threshold, at $path inside a project whose base path is
     * $base below the temp directory.
     * $imports, when given, is written above the class and $extends onto its declaration.
     */
    private function analyzeLongMethodIn(string $base, string $path, string $imports = '', string $extends = ''): ResultInterface
    {
        $statements = str_repeat('        $var = "value";'."\n", 60);

        $code = <<<PHP
<?php

namespace App\Services;

class ReportBuilder
{
    public function build(): void
    {
{$statements}
    }
}
PHP;

        $code = str_replace("\nclass ReportBuilder\n", "\n".($imports === '' ? '' : $imports."\n\n").'class ReportBuilder'.($extends === '' ? '' : ' '.$extends)."\n", $code);

        $tempDir = $this->createTempDirectory([
            "{$base}/{$path}" => $code,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir.'/'.$base);
        $analyzer->setPaths(['.']);

        return $analyzer->analyze();
    }

    /** @test */
    #[Test]
    public function test_metadata_file_is_relative_to_the_base_path(): void
    {
        $statements = str_repeat('        $var = "value";'."\n", 60);
        $tempDir = $this->createTempDirectory([
            'app/Services/DataProcessor.php' => "<?php\n\nnamespace App\\Services;\n\nclass DataProcessor\n{\n    public function processData(\$input)\n    {\n{$statements}        return \$var;\n    }\n}\n",
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $issue = $analyzer->analyze()->getIssues()[0];

        $this->assertSame('app/Services/DataProcessor.php', $issue->metadata['file']);
        $this->assertSame('app/Services/DataProcessor.php', $issue->location?->file);
        $this->assertStringNotContainsString($tempDir, $issue->message);
    }
}
