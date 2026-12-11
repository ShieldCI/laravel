<?php

declare(strict_types=1);

namespace ShieldCI\Tests\Unit\Support;

use PhpParser\Node;
use PHPUnit\Framework\TestCase;
use ShieldCI\AnalyzersCore\Support\AstParser;
use ShieldCI\Support\FunctionScopeIndex;

class FunctionScopeIndexTest extends TestCase
{
    private const CODE = <<<'PHP'
<?php

namespace App\Support;

use function App\Helpers\audit;

function digest($value)
{
    return $value;
}

audit('signed in');
digest('secret');
trim(' secret ');
PHP;

    /**
     * @return array{FunctionScopeIndex, array<string, Node\Name>}
     */
    private function indexWithCalls(): array
    {
        $ast = (new AstParser)->parseCode(self::CODE);
        $index = new FunctionScopeIndex($ast);

        $calls = [];
        foreach ((new AstParser)->findNodes($ast, Node\Expr\FuncCall::class) as $call) {
            if ($call instanceof Node\Expr\FuncCall && $call->name instanceof Node\Name) {
                $calls[$call->name->toString()] = $call->name;
            }
        }

        return [$index, $calls];
    }

    public function test_follows_a_function_import(): void
    {
        [$index, $calls] = $this->indexWithCalls();

        $this->assertSame('app\helpers\audit', $index->resolvedFunctionName($calls['audit']));
    }

    public function test_resolves_an_unqualified_call_to_a_function_the_file_declares_in_its_namespace(): void
    {
        [$index, $calls] = $this->indexWithCalls();

        $this->assertSame('app\support\digest', $index->resolvedFunctionName($calls['digest']));
    }

    public function test_falls_back_to_the_global_function_when_the_namespace_declares_none(): void
    {
        [$index, $calls] = $this->indexWithCalls();

        $this->assertSame('trim', $index->resolvedFunctionName($calls['trim']));
    }

    public function test_answers_null_for_a_name_outside_the_indexed_ast(): void
    {
        [$index] = $this->indexWithCalls();
        $foreign = new Node\Name('audit');

        $this->assertNull($index->resolvedFunctionName($foreign));
        $this->assertNull($index->resolvedClassName($foreign));
        $this->assertNull($index->scopeOf($foreign));
    }
}
