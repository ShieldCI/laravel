<?php

declare(strict_types=1);

namespace ShieldCI\Tests\Unit\Concerns;

use PhpParser\Node;
use PhpParser\Node\Expr\FuncCall;
use PHPUnit\Framework\Attributes\Test;
use ShieldCI\AnalyzersCore\Support\AstParser;
use ShieldCI\AnalyzersCore\ValueObjects\ParseFailure;
use ShieldCI\Concerns\InspectsCode;
use ShieldCI\Tests\TestCase;

class InspectsCodeTest extends TestCase
{
    /** @test */
    #[Test]
    public function it_finds_function_calls_in_fixture_files(): void
    {
        $inspector = new ConcreteInspectsCode;
        $inspector->setFixturePath(__DIR__.'/../../Fixtures/inspects-code');

        $results = $inspector->publicFindFunctionCalls('env');

        $this->assertNotEmpty($results);
        $this->assertCount(2, $results); // env('APP_KEY') and env('APP_DEBUG', 'false')
        $this->assertArrayHasKey('file', $results[0]);
        $this->assertArrayHasKey('node', $results[0]);
        $this->assertArrayHasKey('args', $results[0]);
    }

    /** @test */
    #[Test]
    public function it_extracts_string_arguments(): void
    {
        $inspector = new ConcreteInspectsCode;
        $inspector->setFixturePath(__DIR__.'/../../Fixtures/inspects-code');

        $results = $inspector->publicFindFunctionCalls('env');

        // First call: env('APP_KEY') — string argument
        $this->assertEquals('APP_KEY', $results[0]['args'][0]);
    }

    /** @test */
    #[Test]
    public function it_extracts_multiple_arguments_including_string_default(): void
    {
        $inspector = new ConcreteInspectsCode;
        $inspector->setFixturePath(__DIR__.'/../../Fixtures/inspects-code');

        $results = $inspector->publicFindFunctionCalls('env');

        // Second call: env('APP_DEBUG', 'false') — two string arguments
        $this->assertEquals('APP_DEBUG', $results[1]['args'][0]);
        $this->assertEquals('false', $results[1]['args'][1]);
    }

    /** @test */
    #[Test]
    public function it_extracts_integer_arguments(): void
    {
        $inspector = new ConcreteInspectsCode;
        $inspector->setFixturePath(__DIR__.'/../../Fixtures/inspects-code');

        $results = $inspector->publicFindFunctionCalls('config');

        // config('app.port', 8080) — integer argument
        $portCall = null;
        foreach ($results as $result) {
            if (isset($result['args'][0]) && $result['args'][0] === 'app.port') {
                $portCall = $result;
                break;
            }
        }

        $this->assertNotNull($portCall);
        $this->assertEquals(8080, $portCall['args'][1]);
    }

    /** @test */
    #[Test]
    public function it_extracts_const_fetch_arguments(): void
    {
        $inspector = new ConcreteInspectsCode;
        $inspector->setFixturePath(__DIR__.'/../../Fixtures/inspects-code');

        $results = $inspector->publicFindFunctionCalls('config');

        // config('app.flag', true) — ConstFetch argument
        $flagCall = null;
        foreach ($results as $result) {
            if (isset($result['args'][0]) && $result['args'][0] === 'app.flag') {
                $flagCall = $result;
                break;
            }
        }

        $this->assertNotNull($flagCall);
        $this->assertEquals('true', $flagCall['args'][1]);
    }

    /** @test */
    #[Test]
    public function it_returns_null_for_complex_arguments(): void
    {
        $inspector = new ConcreteInspectsCode;
        $inspector->setFixturePath(__DIR__.'/../../Fixtures/inspects-code');

        $results = $inspector->publicFindFunctionCalls('config');

        // config(getenv('APP_CONFIG_KEY')) — complex expression
        $complexCall = null;
        foreach ($results as $result) {
            if (array_key_exists(0, $result['args']) && $result['args'][0] === null) {
                $complexCall = $result;
                break;
            }
        }

        $this->assertNotNull($complexCall);
        $this->assertNull($complexCall['args'][0]);
    }

    /** @test */
    #[Test]
    public function it_returns_empty_when_function_not_found(): void
    {
        $inspector = new ConcreteInspectsCode;
        $inspector->setFixturePath(__DIR__.'/../../Fixtures/inspects-code');

        $results = $inspector->publicFindFunctionCalls('nonExistentFunction');

        $this->assertEmpty($results);
    }

    /** @test */
    #[Test]
    public function it_excludes_files_matching_exclude_paths(): void
    {
        $inspector = new ConcreteInspectsCode;
        $inspector->setFixturePath(__DIR__.'/../../Fixtures/inspects-code');

        // Exclude the inspects-code directory itself
        $results = $inspector->publicFindFunctionCalls('env', ['.'], ['/inspects-code/']);

        $this->assertEmpty($results);
    }

    /** @test */
    #[Test]
    public function it_returns_empty_for_files_without_matching_functions(): void
    {
        $inspector = new ConcreteInspectsCode;
        $inspector->setFixturePath(__DIR__.'/../../Fixtures/inspects-code');

        // strlen exists in fixture but only once
        $results = $inspector->publicFindFunctionCalls('strlen');

        $this->assertCount(1, $results);
    }

    /** @test */
    #[Test]
    public function it_skips_variadic_placeholder_arguments(): void
    {
        $inspector = new ConcreteInspectsCode;
        $inspector->setFixturePath(__DIR__.'/../../Fixtures/inspects-code');

        // strtoupper(...) is a first-class callable — its only "argument" is a
        // VariadicPlaceholder, which has no value and must be skipped.
        $results = $inspector->publicFindFunctionCalls('strtoupper');

        $this->assertCount(1, $results);
        $this->assertSame([], $results[0]['args']);
    }

    /** @test */
    #[Test]
    public function it_skips_files_that_throw_during_parsing(): void
    {
        $inspector = new ConcreteInspectsCode;
        $inspector->setFixturePath(__DIR__.'/../../Fixtures/inspects-code');

        // Inject a mock parser that throws on parseFile to trigger the catch block
        $mockParser = new class extends AstParser
        {
            /** @return array<Node> */
            public function parseFile(string $filePath): array
            {
                // Throw for any file to exercise the catch block
                throw new \RuntimeException('Simulated parser failure');
            }
        };

        $reflection = new \ReflectionProperty($inspector, 'parser');
        $reflection->setAccessible(true);
        $reflection->setValue($inspector, $mockParser);

        $results = $inspector->publicFindFunctionCalls('env');

        // All files should be skipped due to parser throwing
        $this->assertEmpty($results);
    }

    /** @test */
    #[Test]
    public function it_handles_empty_directory(): void
    {
        $tempDir = $this->uniqueTempPath('inspects-code-test-');
        mkdir($tempDir);

        try {
            $inspector = new ConcreteInspectsCode;
            $inspector->setFixturePath($tempDir);

            $results = $inspector->publicFindFunctionCalls('env');

            $this->assertEmpty($results);
        } finally {
            rmdir($tempDir);
        }
    }

    /** @test */
    #[Test]
    public function it_initializes_parser_only_once(): void
    {
        $inspector = new ConcreteInspectsCode;
        $inspector->setFixturePath(__DIR__.'/../../Fixtures/inspects-code');

        // Call twice to verify parser initialization is idempotent
        $results1 = $inspector->publicFindFunctionCalls('env');
        $results2 = $inspector->publicFindFunctionCalls('env');

        $this->assertEquals(count($results1), count($results2));
    }

    /** @test */
    #[Test]
    public function parse_config_array_extracts_string_int_float_bool_null_values(): void
    {
        $inspector = new ConcreteInspectsCode;
        $result = $inspector->publicParseConfigArray(__DIR__.'/../../Fixtures/inspects-code-config/config_standard.php');

        $this->assertArrayHasKey('name', $result);
        $this->assertSame('MyApp', $result['name']['value']);
        $this->assertFalse($result['name']['isEnvCall']);

        $this->assertArrayHasKey('debug', $result);
        $this->assertFalse($result['debug']['value']);

        $this->assertArrayHasKey('port', $result);
        $this->assertSame(8080, $result['port']['value']);

        $this->assertArrayHasKey('rate', $result);
        $this->assertSame(1.5, $result['rate']['value']);

        $this->assertArrayHasKey('nullable', $result);
        $this->assertNull($result['nullable']['value']);
    }

    /** @test */
    #[Test]
    public function parse_config_array_detects_env_calls_without_default(): void
    {
        $inspector = new ConcreteInspectsCode;
        $result = $inspector->publicParseConfigArray(__DIR__.'/../../Fixtures/inspects-code-config/config_standard.php');

        $this->assertArrayHasKey('key', $result);
        $this->assertTrue($result['key']['isEnvCall']);
        $this->assertNull($result['key']['value']);
        $this->assertNull($result['key']['envDefault']);
    }

    /** @test */
    #[Test]
    public function parse_config_array_detects_env_calls_with_default(): void
    {
        $inspector = new ConcreteInspectsCode;
        $result = $inspector->publicParseConfigArray(__DIR__.'/../../Fixtures/inspects-code-config/config_standard.php');

        $this->assertArrayHasKey('debug_env', $result);
        $this->assertTrue($result['debug_env']['isEnvCall']);
        $this->assertNull($result['debug_env']['value']);
        $this->assertFalse($result['debug_env']['envDefault']);

        $this->assertArrayHasKey('url', $result);
        $this->assertTrue($result['url']['isEnvCall']);
        $this->assertSame('http://localhost', $result['url']['envDefault']);
    }

    /** @test */
    #[Test]
    public function parse_config_array_returns_null_for_complex_expressions(): void
    {
        $inspector = new ConcreteInspectsCode;
        $result = $inspector->publicParseConfigArray(__DIR__.'/../../Fixtures/inspects-code-config/config_standard.php');

        $this->assertArrayHasKey('complex', $result);
        $this->assertNull($result['complex']['value']);
        $this->assertFalse($result['complex']['isEnvCall']);
    }

    /** @test */
    #[Test]
    public function parse_config_array_returns_empty_for_unparseable_file(): void
    {
        $inspector = new ConcreteInspectsCode;
        $result = $inspector->publicParseConfigArray(__DIR__.'/../../Fixtures/inspects-code-config/syntax_error.php');

        $this->assertSame([], $result);
    }

    /** @test */
    #[Test]
    public function parse_config_array_records_an_unparseable_file_on_the_shared_parser(): void
    {
        $path = __DIR__.'/../../Fixtures/inspects-code-config/syntax_error.php';

        (new ConcreteInspectsCode)->publicParseConfigArray($path);

        // The shared log is what the report reads. A parser of our own would have recorded
        // this where no report could reach it, and the empty result would read as "no keys".
        $this->assertTrue(app(AstParser::class)->hasFailure($path));
    }

    /** @test */
    #[Test]
    public function parse_config_array_returns_empty_when_no_return_statement(): void
    {
        $inspector = new ConcreteInspectsCode;
        $result = $inspector->publicParseConfigArray(__DIR__.'/../../Fixtures/inspects-code-config/config_no_return.php');

        $this->assertSame([], $result);
    }

    /** @test */
    #[Test]
    public function parse_config_array_skips_integer_keyed_items(): void
    {
        $inspector = new ConcreteInspectsCode;
        $result = $inspector->publicParseConfigArray(__DIR__.'/../../Fixtures/inspects-code-config/config_mixed_keys.php');

        // String keys should be present
        $this->assertArrayHasKey('named_key', $result);
        $this->assertArrayHasKey('another', $result);
        $this->assertArrayHasKey('last', $result);

        // Integer key (0) should be skipped
        $this->assertCount(3, $result);
    }

    /** @test */
    #[Test]
    public function parse_config_array_skips_spread_operator_items(): void
    {
        $inspector = new ConcreteInspectsCode;
        $result = $inspector->publicParseConfigArray(__DIR__.'/../../Fixtures/inspects-code-config/config_with_spread.php');

        // Spread operator items (...$defaults) are ArrayItem with unpack=true, so they
        // pass the instanceof check but their key is null (not String_), skipped at line 122
        $this->assertArrayHasKey('name', $result);
        $this->assertArrayHasKey('debug', $result);
        $this->assertCount(2, $result);
    }

    /** @test */
    #[Test]
    public function parse_config_array_delegates_to_config_file_helper(): void
    {
        // parseConfigArray() now delegates to ConfigFileHelper::parseConfigArray()
        // in analyzers-core. Verify the delegation works with a real fixture.
        $inspector = new ConcreteInspectsCode;

        $result = $inspector->publicParseConfigArray(
            __DIR__.'/../../Fixtures/inspects-code-config/config_standard.php'
        );

        $this->assertNotEmpty($result);
        $this->assertArrayHasKey('name', $result);
        $this->assertSame('MyApp', $result['name']['value']);
        $this->assertFalse($result['name']['isEnvCall']);
    }

    /** @test */
    #[Test]
    public function resolve_config_value_returns_literal_for_non_env_entries(): void
    {
        $inspector = new ConcreteInspectsCode;

        $this->assertSame('lax', $inspector->publicResolveConfigValue([
            'value' => 'lax', 'line' => 1, 'isEnvCall' => false, 'envDefault' => null, 'envHasDefault' => false, 'isLiteral' => true, 'envDefaultIsLiteral' => false,
        ]));
        $this->assertFalse($inspector->publicResolveConfigValue([
            'value' => false, 'line' => 1, 'isEnvCall' => false, 'envDefault' => null, 'envHasDefault' => false, 'isLiteral' => true, 'envDefaultIsLiteral' => false,
        ]));
        $this->assertNull($inspector->publicResolveConfigValue([
            'value' => null, 'line' => 1, 'isEnvCall' => false, 'envDefault' => null, 'envHasDefault' => false, 'isLiteral' => true, 'envDefaultIsLiteral' => false,
        ]));
    }

    /** @test */
    #[Test]
    public function resolve_config_value_returns_env_default_for_env_entries(): void
    {
        $inspector = new ConcreteInspectsCode;

        $this->assertSame('lax', $inspector->publicResolveConfigValue([
            'value' => null, 'line' => 1, 'isEnvCall' => true, 'envDefault' => 'lax', 'envHasDefault' => true, 'isLiteral' => false, 'envDefaultIsLiteral' => true,
        ]));
        $this->assertFalse($inspector->publicResolveConfigValue([
            'value' => null, 'line' => 1, 'isEnvCall' => true, 'envDefault' => false, 'envHasDefault' => true, 'isLiteral' => false, 'envDefaultIsLiteral' => true,
        ]));
        $this->assertTrue($inspector->publicResolveConfigValue([
            'value' => null, 'line' => 1, 'isEnvCall' => true, 'envDefault' => true, 'envHasDefault' => true, 'isLiteral' => false, 'envDefaultIsLiteral' => true,
        ]));
    }

    /** @test */
    #[Test]
    public function resolve_config_value_returns_null_for_env_without_default(): void
    {
        $inspector = new ConcreteInspectsCode;

        $this->assertNull($inspector->publicResolveConfigValue([
            'value' => null, 'line' => 1, 'isEnvCall' => true, 'envDefault' => null, 'envHasDefault' => false, 'isLiteral' => false, 'envDefaultIsLiteral' => false,
        ]));
    }

    /** @test */
    #[Test]
    public function parse_config_array_includes_line_numbers(): void
    {
        $inspector = new ConcreteInspectsCode;
        $result = $inspector->publicParseConfigArray(__DIR__.'/../../Fixtures/inspects-code-config/config_standard.php');

        foreach ($result as $entry) {
            $this->assertArrayHasKey('line', $entry);
            $this->assertIsInt($entry['line']);
            $this->assertGreaterThan(0, $entry['line']);
        }
    }

    /** @test */
    #[Test]
    public function it_parses_through_the_shared_container_parser(): void
    {
        $inspector = new ConcreteInspectsCode;
        $inspector->setFixturePath(__DIR__.'/../../Fixtures/inspects-code');

        $inspector->publicFindFunctionCalls('env');

        $property = new \ReflectionProperty(ConcreteInspectsCode::class, 'parser');

        $this->assertTrue($property->isInitialized($inspector));
        $this->assertSame(
            app(AstParser::class),
            $property->getValue($inspector),
            'The trait must parse through the container singleton, not a private instance.'
        );
    }

    /** @test */
    #[Test]
    public function clear_ast_parser_cache_is_a_no_op_that_leaves_the_shared_parser_in_place(): void
    {
        $inspector = new ConcreteInspectsCode;
        $inspector->setFixturePath(__DIR__.'/../../Fixtures/inspects-code');

        $inspector->publicFindFunctionCalls('env');

        $property = new \ReflectionProperty(ConcreteInspectsCode::class, 'parser');
        $this->assertSame(app(AstParser::class), $property->getValue($inspector));

        // Retained as public API for callers outside this package. It must not unset the
        // property: the parser is the container singleton now, so releasing it here would
        // free nothing and only force another lookup. Draining the shared AST cache is
        // AnalyzerManager::clearParserCache()'s job.
        $inspector->clearAstParserCache();

        $this->assertTrue($property->isInitialized($inspector), 'The no-op must not unset the shared parser.');
        $this->assertSame(app(AstParser::class), $property->getValue($inspector));
    }

    /** @test */
    #[Test]
    public function it_keeps_a_parser_that_was_injected_before_parsing(): void
    {
        $injected = new AstParser;

        $inspector = new ConcreteInspectsCode;
        $inspector->injectParser($injected);
        $inspector->setFixturePath(__DIR__.'/../../Fixtures/inspects-code');

        $inspector->publicFindFunctionCalls('env');

        $property = new \ReflectionProperty(ConcreteInspectsCode::class, 'parser');

        $this->assertSame($injected, $property->getValue($inspector));
        $this->assertNotSame(app(AstParser::class), $property->getValue($inspector));
    }

    /**
     * The point of the consolidation: a file the trait could not parse is skipped exactly
     * as before, but the skip is now recorded on the parser a run reads back, instead of
     * disappearing into an instance owned by one analyzer.
     */
    /** @test */
    #[Test]
    public function a_file_it_cannot_parse_is_recorded_on_the_shared_parser(): void
    {
        $shared = app(AstParser::class);

        $fixtures = __DIR__.'/../../Fixtures/inspects-code';

        $inspector = new ConcreteInspectsCode;
        $inspector->setFixturePath($fixtures);

        // The unparseable fixture yields no calls and no error: the trait skips it silently.
        $results = $inspector->publicFindFunctionCalls('env');
        $this->assertCount(2, $results);

        $failedPaths = array_map(
            static fn (ParseFailure $failure): string => $failure->path === null
                ? ''
                : (string) (realpath($failure->path) ?: $failure->path),
            $shared->failures()
        );

        $this->assertContains(
            (string) realpath($fixtures.'/syntax_error.php'),
            $failedPaths,
            'The skipped file must be visible on the shared parser after the run.'
        );
    }
}

/**
 * Concrete implementation of InspectsCode trait for testing.
 */
class ConcreteInspectsCode
{
    use InspectsCode;

    private string $fixturePath = '';

    /** @var array<int, string> @phpstan-ignore property.onlyWritten */
    private array $currentPaths = [];

    public function setFixturePath(string $path): void
    {
        $this->fixturePath = $path;
    }

    /**
     * Stand in for the constructor injection real analyzers use: the trait must leave a
     * parser it was handed alone rather than resolving one over the top of it.
     */
    public function injectParser(AstParser $parser): void
    {
        $this->parser = $parser;
    }

    /**
     * @param  array<int, string>  $paths
     * @param  array<int, string>  $excludePaths
     * @return array<int, array{file: string, node: FuncCall, args: array<int, mixed>}>
     */
    public function publicFindFunctionCalls(
        string $functionName,
        array $paths = ['.'],
        array $excludePaths = ['/config/']
    ): array {
        return $this->findFunctionCalls($functionName, $paths, $excludePaths);
    }

    /**
     * @return array<string, array{value: mixed, line: int, isEnvCall: bool, envDefault: mixed, envHasDefault: bool, isLiteral: bool, envDefaultIsLiteral: bool}>
     */
    public function publicParseConfigArray(string $filePath): array
    {
        return $this->parseConfigArray($filePath);
    }

    /**
     * @param  array{value: mixed, line: int, isEnvCall: bool, envDefault: mixed, envHasDefault: bool, isLiteral: bool, envDefaultIsLiteral: bool}  $entry
     */
    public function publicResolveConfigValue(array $entry): mixed
    {
        return $this->resolveConfigValue($entry);
    }

    /**
     * @param  array<int, string>  $paths
     */
    protected function setPaths(array $paths): void
    {
        $this->currentPaths = $paths;
    }

    /**
     * @return \Generator<int, \SplFileInfo>
     */
    protected function getPhpFiles(): \Generator
    {
        $searchPath = $this->fixturePath;

        if (! is_dir($searchPath)) {
            return;
        }

        $iterator = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($searchPath, \RecursiveDirectoryIterator::SKIP_DOTS)
        );

        foreach ($iterator as $file) {
            if ($file instanceof \SplFileInfo && $file->getExtension() === 'php') {
                yield $file;
            }
        }
    }
}
