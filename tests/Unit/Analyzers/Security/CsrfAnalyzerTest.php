<?php

declare(strict_types=1);

namespace ShieldCI\Tests\Unit\Analyzers\Security;

use DateTimeImmutable;
use Illuminate\Foundation\Application as LaravelApplication;
use PHPUnit\Framework\Attributes\DataProvider;
use ShieldCI\Analyzers\Security\CsrfAnalyzer;
use ShieldCI\AnalyzersCore\Contracts\ResultInterface;
use ShieldCI\AnalyzersCore\Enums\Severity;
use ShieldCI\Tests\AnalyzerTestCase;
use ShieldCI\ValueObjects\AnalysisReport;

class CsrfAnalyzerTest extends AnalyzerTestCase
{
    private const APP_VERIFY_CSRF_TOKEN = "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass VerifyCsrfToken extends \\Illuminate\\Foundation\\Http\\Middleware\\VerifyCsrfToken\n{\n}\n";

    protected function createAnalyzer(): CsrfAnalyzer
    {
        return new CsrfAnalyzer($this->parser);
    }

    // ==================== Blade Form CSRF Tests (10 tests) ====================

    public function test_passes_with_csrf_token_in_form(): void
    {
        $blade = <<<'BLADE'
<form method="POST">
    @csrf
    <input type="text" name="name">
    <button type="submit">Submit</button>
</form>
BLADE;

        $tempDir = $this->createTempDirectory(['resources/views/form.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_form_without_csrf(): void
    {
        $blade = <<<'BLADE'
<form method="POST">
    <input type="text" name="name">
    <button type="submit">Submit</button>
</form>
BLADE;

        $tempDir = $this->createTempDirectory(['resources/views/form.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('CSRF', $result);
    }

    public function test_ignores_get_forms(): void
    {
        $blade = <<<'BLADE'
<form method="GET">
    <input type="text" name="search">
    <button type="submit">Search</button>
</form>
BLADE;

        $tempDir = $this->createTempDirectory(['resources/views/search.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_csrf_field_helper(): void
    {
        $blade = <<<'BLADE'
<form method="POST" action="/submit">
    {{ csrf_field() }}
    <input type="text" name="email">
</form>
BLADE;

        $tempDir = $this->createTempDirectory(['resources/views/form.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_token_input(): void
    {
        $blade = <<<'BLADE'
<form method="POST">
    <input type="hidden" name="_token" value="token">
    <input type="text" name="username">
</form>
BLADE;

        $tempDir = $this->createTempDirectory(['resources/views/form.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_put_form_without_csrf(): void
    {
        $blade = <<<'BLADE'
<form method="PUT" action="/users/1">
    <input type="text" name="name">
</form>
BLADE;

        $tempDir = $this->createTempDirectory(['resources/views/edit.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('CSRF', $result);
    }

    public function test_detects_patch_form_without_csrf(): void
    {
        $blade = <<<'BLADE'
<form method="PATCH" action="/profile">
    <input type="email" name="email">
</form>
BLADE;

        $tempDir = $this->createTempDirectory(['resources/views/profile.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('CSRF', $result);
    }

    public function test_detects_delete_form_without_csrf(): void
    {
        $blade = <<<'BLADE'
<form method="DELETE" action="/posts/1">
    <button type="submit">Delete</button>
</form>
BLADE;

        $tempDir = $this->createTempDirectory(['resources/views/delete.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('CSRF', $result);
    }

    public function test_passes_with_csrf_on_different_line(): void
    {
        $blade = <<<'BLADE'
<form method="POST" action="/login">
    <input type="text" name="username">
    @csrf
    <input type="password" name="password">
</form>
BLADE;

        $tempDir = $this->createTempDirectory(['resources/views/login.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_handles_multiple_forms_in_file(): void
    {
        $blade = <<<'BLADE'
<form method="POST" action="/form1">
    @csrf
    <input type="text" name="field1">
</form>

<form method="POST" action="/form2">
    <input type="text" name="field2">
</form>
BLADE;

        $tempDir = $this->createTempDirectory(['resources/views/multiple.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues()); // Only second form should fail
    }

    public function test_passes_with_csrf_parentheses(): void
    {
        $blade = <<<'BLADE'
<form method="POST" action="/submit">
    @csrf()
    <input type="text" name="email">
</form>
BLADE;

        $tempDir = $this->createTempDirectory(['resources/views/form.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_csrf_component_self_closing(): void
    {
        $blade = <<<'BLADE'
<form method="POST" action="/update">
    <x-csrf />
    <input type="text" name="username">
</form>
BLADE;

        $tempDir = $this->createTempDirectory(['resources/views/form.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_csrf_component_non_self_closing(): void
    {
        $blade = <<<'BLADE'
<form method="POST" action="/create">
    <x-csrf>
    <input type="text" name="title">
</form>
BLADE;

        $tempDir = $this->createTempDirectory(['resources/views/form.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_scans_beyond_10_lines_for_csrf_token(): void
    {
        $blade = <<<'BLADE'
<form method="POST" action="/long-form">
    <div class="form-group">
        <label>Field 1</label>
        <input type="text" name="field1">
    </div>
    <div class="form-group">
        <label>Field 2</label>
        <input type="text" name="field2">
    </div>
    <div class="form-group">
        <label>Field 3</label>
        <input type="text" name="field3">
    </div>
    <div class="form-group">
        @csrf
        <label>Field 4</label>
        <input type="text" name="field4">
    </div>
    <button type="submit">Submit</button>
</form>
BLADE;

        $tempDir = $this->createTempDirectory(['resources/views/long-form.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_form_without_csrf_after_many_lines(): void
    {
        $blade = <<<'BLADE'
<form method="POST" action="/long-form-no-csrf">
    <div class="form-group">
        <label>Field 1</label>
        <input type="text" name="field1">
    </div>
    <div class="form-group">
        <label>Field 2</label>
        <input type="text" name="field2">
    </div>
    <div class="form-group">
        <label>Field 3</label>
        <input type="text" name="field3">
    </div>
    <button type="submit">Submit</button>
</form>
BLADE;

        $tempDir = $this->createTempDirectory(['resources/views/long-form-no-csrf.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('CSRF', $result);
    }

    /**
     * @dataProvider unprotectedFormProvider
     */
    #[DataProvider('unprotectedFormProvider')]
    public function test_reports_unprotected_form_at_its_opening_line(string $blade, int $line, string $method): void
    {
        $result = $this->analyzeBladeForm($blade);

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $issue = $result->getIssues()[0];
        $this->assertSame('Form without CSRF protection - missing @csrf directive', $issue->message);
        $this->assertSame(Severity::High, $issue->severity);
        $this->assertSame($line, $issue->location?->line);
        $this->assertSame($method, $issue->metadata['form_method']);
    }

    /**
     * @return array<string, array{string, int, string}>
     */
    public static function unprotectedFormProvider(): array
    {
        return [
            'one-line tag' => [
                "<div>\n<form action=\"/widgets\" method=\"POST\">\n    <button>Save</button>\n</form>\n</div>",
                2,
                'POST',
            ],
            'tag with attributes on separate lines' => [
                "<div>\n<form\n    action=\"/widgets\"\n    method=\"POST\"\n>\n    <button>Save</button>\n</form>\n</div>",
                2,
                'POST',
            ],
            'method on a later line than other attributes' => [
                "<form action=\"/widgets/1\"\n      class=\"inline\"\n      method=\"put\">\n    <button>Save</button>\n</form>",
                1,
                'PUT',
            ],
            'method spoofing inside a multi-line POST tag' => [
                "<form\n    action=\"/widgets/1\"\n    method=\"POST\">\n    @method('DELETE')\n    <button>Remove</button>\n</form>",
                1,
                'POST',
            ],
            'arrow inside a quoted action before a multi-line method' => [
                "<form\n    action=\"{{ route('widgets.update', \$widget->id) }}\"\n    method=\"POST\"\n>\n    <button>Save</button>\n</form>",
                1,
                'POST',
            ],
            'array arrow inside a quoted action on one line' => [
                "<form action=\"{{ route('widgets.index', ['page' => 1]) }}\" method=\"POST\">\n    <button>Save</button>\n</form>",
                1,
                'POST',
            ],
            'comparison inside a bound attribute' => [
                "<form\n    :class=\"{ wide: count > 1 }\"\n    method=\"PATCH\">\n    <button>Save</button>\n</form>",
                1,
                'PATCH',
            ],
            'live form after a commented-out one' => [
                "{{-- <form method=\"POST\"> --}}\n<form\n    method=\"POST\">\n    <button>Save</button>\n</form>",
                2,
                'POST',
            ],
            'unquoted method value' => [
                "<form action=\"/widgets\" method=post>\n    <button>Save</button>\n</form>",
                1,
                'POST',
            ],
            'csrf directive only inside a Blade comment' => [
                "<form method=\"POST\">\n    {{-- @csrf --}}\n</form>",
                1,
                'POST',
            ],
            'unprotected form sharing a line with a protected one' => [
                '<form method="POST">@csrf</form><form method="DELETE" action="/widgets"></form>',
                1,
                'DELETE',
            ],
            'upper-case closing tag before a protected form' => [
                "<FORM METHOD=\"POST\">\n    <button>Save</button>\n</FORM>\n<form method=\"POST\">\n    @csrf\n</form>",
                1,
                'POST',
            ],
            'escaped quote inside an echo before method' => [
                "<form title=\"{{ \"9\\\" panel\" }}\" method=\"POST\">\n    <button>Save</button>\n</form>",
                1,
                'POST',
            ],
            'form after an empty HTML comment' => [
                "<!-->\n<form method=\"POST\">\n    <button>Save</button>\n</form>\n<!-- note -->",
                2,
                'POST',
            ],
            'form after an empty HTML comment with a dash' => [
                "<!--->\n<form method=\"PUT\">\n    <button>Save</button>\n</form>\n<!-- note -->",
                2,
                'PUT',
            ],
            'echo holding an apostrophe inside a quoted attribute before method' => [
                "<form title=\"{{ __(\"It's saved\") }}\" method=\"POST\" action=\"/widgets\">\n    <p>Owner's note</p>\n</form>",
                1,
                'POST',
            ],
            'raw echo holding an apostrophe inside a quoted attribute before method' => [
                "<form data-labels=\"{!! json_encode(['one' => \"it's\"]) !!}\" method=\"PATCH\">\n    <p>Owner's note</p>\n</form>",
                1,
                'PATCH',
            ],
            'unquoted attribute bag echo with an arrow before method' => [
                "<form {{ \$attributes->merge(['class' => 'wide']) }} method=\"POST\">\n    <button>Save</button>\n</form>",
                1,
                'POST',
            ],
            'form after an HTML comment closed with --!>' => [
                "<!-- note --!>\n<form method=\"POST\" action=\"/widgets\">\n</form>\n<!-- footer -->",
                2,
                'POST',
            ],
        ];
    }

    /**
     * @dataProvider protectedOrSafeFormProvider
     */
    #[DataProvider('protectedOrSafeFormProvider')]
    public function test_passes_protected_or_safe_form(string $blade): void
    {
        $this->assertPassed($this->analyzeBladeForm($blade));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function protectedOrSafeFormProvider(): array
    {
        return [
            'csrf directive after a multi-line tag' => [
                "<form\n    action=\"/widgets\"\n    method=\"POST\"\n>\n    @csrf\n    <button>Save</button>\n</form>",
            ],
            'csrf_field helper after a multi-line tag' => [
                "<form\n    method=\"PATCH\"\n    action=\"/widgets/1\">\n    {{ csrf_field() }}\n</form>",
            ],
            'multi-line GET tag' => [
                "<form\n    action=\"/widgets\"\n    method=\"GET\"\n>\n    <input name=\"q\">\n</form>",
            ],
            'multi-line tag without a method' => [
                "<form\n    action=\"/widgets\"\n>\n    <input name=\"q\">\n</form>",
            ],
            'tag never closed before the end of the file' => [
                "<form\n    action=\"/widgets\"\n    method=\"POST\"",
            ],
            'multi-line form inside a Blade comment' => [
                "{{--\n<form\n    action=\"/widgets\"\n    method=\"POST\"\n>\n    <button>Save</button>\n</form>\n--}}",
            ],
            'multi-line form inside an HTML comment' => [
                "<!--\n<form\n    action=\"/widgets\"\n    method=\"POST\"\n>\n</form>\n-->",
            ],
            'one-line form inside a Blade comment' => [
                '{{-- <form method="POST" action="/widgets"></form> --}}',
            ],
            'one-line form inside an HTML comment' => [
                '<!-- <form method="DELETE" action="/widgets/1"></form> -->',
            ],
            'element whose name only starts with form' => [
                "<formation method=\"POST\">\n</formation>",
            ],
            'hyphenated component whose name starts with form' => [
                "<form-wizard\n    method=\"POST\">\n</form-wizard>",
            ],
            'method named only inside a quoted value of a GET form' => [
                "<form action=\"/widgets?method='post'\" method=\"GET\">\n</form>",
            ],
            'data-method on a later line of a GET form' => [
                "<form\n    data-method=\"DELETE\"\n    method=\"GET\">\n    <input name=\"q\">\n</form>",
            ],
            'data-method on a one-line GET form' => [
                "<form data-method=\"DELETE\" method=\"GET\">\n</form>",
            ],
            'formmethod on a GET form' => [
                "<form formmethod=\"post\" method=\"get\">\n</form>",
            ],
            'bound method attribute on a GET form' => [
                "<form x-bind:method=\"post\" method=\"get\">\n</form>",
            ],
            'two protected forms joined on one line' => [
                "<form method=\"POST\">\n    @csrf\n</form><form method=\"POST\">\n    @csrf\n</form>",
            ],
            'closing tag only inside a Blade comment' => [
                "<form method=\"POST\">\n    {{-- </form> --}}\n    @csrf\n</form>",
            ],
            'echo holding an apostrophe inside a quoted attribute of a protected form' => [
                "<form method=\"POST\" action=\"/widgets\" title=\"{{ __(\"It's saved\") }}\">\n    @csrf\n    <p>{{ \$owner->name }}'s widget</p>\n</form>",
            ],
        ];
    }

    public function test_reports_only_the_unprotected_one_of_two_multi_line_forms(): void
    {
        $blade = <<<'BLADE'
<form
    action="/widgets"
    method="POST"
>
    @csrf
</form>

<form
    action="/gadgets"
    method="DELETE"
>
    <button>Remove</button>
</form>
BLADE;

        $result = $this->analyzeBladeForm($blade);

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame(8, $result->getIssues()[0]->location?->line);
        $this->assertSame('DELETE', $result->getIssues()[0]->metadata['form_method']);
    }

    public function test_unbalanced_quote_does_not_swallow_the_next_form(): void
    {
        $blade = <<<'BLADE'
<form method="POST" title='unclosed>
</form>
<form method="DELETE" title='also unclosed>
</form>
BLADE;

        $result = $this->analyzeBladeForm($blade);

        $this->assertCount(2, $result->getIssues());
        $this->assertSame(1, $result->getIssues()[0]->location?->line);
        $this->assertSame(3, $result->getIssues()[1]->location?->line);
    }

    /**
     * @param  array<string, string>  $views  Each view's path under resources/views and its contents.
     * @param  list<array{string, int}>  $expected  The file under resources/views and the line of each issue.
     *
     * @dataProvider bladeViewSetProvider
     */
    #[DataProvider('bladeViewSetProvider')]
    public function test_judges_forms_across_components_and_included_views(array $views, array $expected): void
    {
        $result = $this->analyzeBladeViews($views);

        // A crash would also leave no issues, so the status is asserted as well
        $expected === [] ? $this->assertPassed($result) : $this->assertFailed($result);

        $reported = array_map(
            static fn ($issue): array => [(string) $issue->location?->file, (int) $issue->location?->line],
            $result->getIssues(),
        );
        $expected = array_map(
            static fn (array $issue): array => ['resources/views/'.$issue[0], $issue[1]],
            $expected,
        );

        $this->assertSame($expected, $reported);

        foreach ($result->getIssues() as $issue) {
            $this->assertSame('Form without CSRF protection - missing @csrf directive', $issue->message);
            $this->assertSame(Severity::High, $issue->severity);
        }
    }

    /**
     * @return array<string, array{array<string, string>, list<array{string, int}>}>
     */
    public static function bladeViewSetProvider(): array
    {
        $slotForm = "<form method=\"POST\" {{ \$attributes }}>\n    {{ \$slot }}\n</form>";
        $partial = "<div>\n    @csrf\n</div>";

        return [
            'component form echoing the slot, caller holds the token' => [
                [
                    'components/form.blade.php' => $slotForm,
                    'profile.blade.php' => "<x-form action=\"/profile\">\n    @csrf\n    <button>Save</button>\n</x-form>",
                ],
                [],
            ],
            'component form echoing the slot, caller lacks the token' => [
                [
                    'components/form.blade.php' => $slotForm,
                    'profile.blade.php' => "<div>\n    <x-form action=\"/profile\">\n        <button>Save</button>\n    </x-form>\n</div>",
                ],
                [['profile.blade.php', 2]],
            ],
            'component form echoing a raw slot with spacing, one caller of two lacks the token' => [
                [
                    'components/form.blade.php' => "<form method=\"PUT\">\n    {!!\$slot!!}\n</form>",
                    'a.blade.php' => "<x-form>\n    @csrf\n</x-form>\n<x-form>\n    <button>Save</button>\n</x-form>",
                ],
                [['a.blade.php', 4]],
            ],
            'self-closing usage of a component form echoing the slot' => [
                [
                    'components/form.blade.php' => $slotForm,
                    'profile.blade.php' => "<p>Edit</p>\n<x-form action=\"/profile\" />",
                ],
                [['profile.blade.php', 2]],
            ],
            'unused component form echoing the slot' => [
                ['components/form.blade.php' => $slotForm],
                [['components/form.blade.php', 1]],
            ],
            'component form holding its own token and the slot' => [
                [
                    'components/form.blade.php' => "<form method=\"POST\">\n    @csrf\n    {{ \$slot }}\n</form>",
                    'profile.blade.php' => "<x-form>\n    <button>Save</button>\n</x-form>",
                ],
                [],
            ],
            'longer component name starting with the slot component name' => [
                [
                    'components/form.blade.php' => $slotForm,
                    'profile.blade.php' => "<x-form-input name=\"email\">\n    <span>Email</span>\n</x-form-input>\n<x-form-input name=\"phone\" />",
                ],
                [['components/form.blade.php', 1]],
            ],
            'slot echoed only inside a Blade comment' => [
                [
                    'components/form.blade.php' => "<form method=\"POST\">\n    {{-- {{ \$slot }} --}}\n</form>",
                    'profile.blade.php' => "<x-form>\n    @csrf\n</x-form>",
                ],
                [['components/form.blade.php', 1]],
            ],
            'slot form outside the components directory' => [
                ['partials/form.blade.php' => $slotForm],
                [['partials/form.blade.php', 1]],
            ],
            'nested component name with a dot' => [
                [
                    'components/forms/post.blade.php' => $slotForm,
                    'a.blade.php' => "<x-forms.post>\n    @csrf\n</x-forms.post>\n<x-forms.post>\n</x-forms.post>\n<x-forms>\n</x-forms>",
                ],
                [['a.blade.php', 4]],
            ],
            'directory index component' => [
                [
                    'components/forms/index.blade.php' => $slotForm,
                    'a.blade.php' => "<x-forms>\n    @csrf\n</x-forms>\n<x-forms.post>\n</x-forms.post>\n<x-forms />",
                ],
                [['a.blade.php', 6]],
            ],
            'directory component named after its directory' => [
                [
                    'components/forms/forms.blade.php' => $slotForm,
                    'a.blade.php' => "<x-forms>\n</x-forms>\n<x-forms>\n    @csrf\n</x-forms>",
                ],
                [['a.blade.php', 1]],
            ],
            'view named after the tag shadows a directory index' => [
                [
                    'components/forms.blade.php' => '<div>{{ $slot }}</div>',
                    'components/forms/index.blade.php' => $slotForm,
                    'a.blade.php' => "<x-forms>\n</x-forms>",
                ],
                [['components/forms/index.blade.php', 1]],
            ],
            'usage that is never closed' => [
                [
                    'components/form.blade.php' => $slotForm,
                    'a.blade.php' => "<x-form>\n    @csrf",
                ],
                [['a.blade.php', 1]],
            ],
            'usage inside a Blade comment' => [
                [
                    'components/form.blade.php' => $slotForm,
                    'a.blade.php' => "{{-- <x-form></x-form> --}}\n<x-form>\n    @csrf\n</x-form>",
                ],
                [],
            ],
            'caller slot including a partial that holds the token' => [
                [
                    'components/form.blade.php' => $slotForm,
                    'partials/token.blade.php' => $partial,
                    'profile.blade.php' => "<x-form>\n    @include('partials.token')\n</x-form>",
                ],
                [],
            ],
            'token held in an included partial' => [
                [
                    'partials/token.blade.php' => $partial,
                    'orders.blade.php' => "<form method=\"POST\" action=\"/orders\">\n    @include('partials.token')\n    <button>Order</button>\n</form>",
                ],
                [],
            ],
            'token held in a partial included with double quotes and data' => [
                [
                    'partials/token.blade.php' => $partial,
                    'orders.blade.php' => "<form method=\"POST\">\n    @include( \"partials.token\", ['a' => 1])\n</form>",
                ],
                [],
            ],
            'token held in a partial included with includeIf' => [
                [
                    'partials/token.blade.php' => $partial,
                    'orders.blade.php' => "<form method=\"POST\">\n    @includeIf('partials.token')\n</form>",
                ],
                [],
            ],
            'token held in a nested include' => [
                [
                    'partials/outer.blade.php' => "<div>\n    @include('partials.inner')\n</div>",
                    'partials/inner.blade.php' => '<input type="hidden" name="_token" value="{{ csrf_token() }}">',
                    'orders.blade.php' => "<form method=\"POST\">\n    @include('partials.outer')\n</form>",
                ],
                [],
            ],
            'included partial without a token' => [
                [
                    'partials/fields.blade.php' => '<input name="qty">',
                    'orders.blade.php' => "<form method=\"POST\">\n    @include('partials.fields')\n</form>",
                ],
                [['orders.blade.php', 1]],
            ],
            'included view that does not exist' => [
                ['orders.blade.php' => "<form method=\"POST\">\n    @include('partials.token')\n</form>"],
                [['orders.blade.php', 1]],
            ],
            'include of a partial holding the token, commented out' => [
                [
                    'partials/token.blade.php' => $partial,
                    'orders.blade.php' => "<form method=\"POST\">\n    {{-- @include('partials.token') --}}\n</form>",
                ],
                [['orders.blade.php', 1]],
            ],
            'included partial whose token is commented out' => [
                [
                    'partials/token.blade.php' => "{{-- @csrf --}}\n<!-- <input name=\"_token\"> -->",
                    'orders.blade.php' => "<form method=\"POST\">\n    @include('partials.token')\n</form>",
                ],
                [['orders.blade.php', 1]],
            ],
            'include of a namespaced view' => [
                [
                    'partials/token.blade.php' => $partial,
                    'orders.blade.php' => "<form method=\"POST\">\n    @include('shop::partials.token')\n</form>",
                ],
                [['orders.blade.php', 1]],
            ],
            'partials that include each other without a token' => [
                [
                    'partials/a.blade.php' => "@include('partials.b')",
                    'partials/b.blade.php' => "@include('partials.a')",
                    'orders.blade.php' => "<form method=\"POST\">\n    @include('partials.a')\n</form>",
                ],
                [['orders.blade.php', 1]],
            ],
            'partials that include each other, one including the token' => [
                [
                    'partials/a.blade.php' => "@include('partials.b')\n@include('partials.token')",
                    'partials/b.blade.php' => "@include('partials.a')",
                    'partials/token.blade.php' => $partial,
                    'orders.blade.php' => "<form method=\"POST\">\n    @include('partials.b')\n</form>\n<form method=\"POST\">\n    @include('partials.a')\n</form>",
                ],
                [],
            ],
            'upper-case csrf directive' => [
                ['orders.blade.php' => "<form method=\"POST\">\n    @CSRF\n</form>\n<form method=\"POST\">\n    @Csrf()\n</form>"],
                [],
            ],
            'token input with an arrow inside a quoted attribute' => [
                ['orders.blade.php' => "<form method=\"POST\">\n    <input data-x=\"a>b\" type=\"hidden\" name=\"_token\" value=\"{{ csrf_token() }}\">\n</form>"],
                [],
            ],
            'token named only inside another attribute value' => [
                ['orders.blade.php' => "<form method=\"POST\">\n    <input data-x=\"a>name='_token'\" name=\"qty\">\n</form>"],
                [['orders.blade.php', 1]],
            ],
            'closing tag inside an echo before the token' => [
                ['orders.blade.php' => "<form method=\"POST\">{{ '</form>' }} @csrf</form>"],
                [],
            ],
            'closing tag inside an echo, no token' => [
                ['orders.blade.php' => "<form method=\"POST\">{{ '</form>' }}</form>"],
                [['orders.blade.php', 1]],
            ],
            'slot forwarded through a wrapper component, caller holds the token' => [
                [
                    'components/form.blade.php' => "<form method=\"POST\">\n    {{ \$slot }}\n</form>",
                    'components/modal-form.blade.php' => "<div class=\"modal\">\n<x-form>\n{{ \$slot }}\n</x-form>\n</div>",
                    'a.blade.php' => "<x-modal-form>\n@csrf\n</x-modal-form>",
                ],
                [],
            ],
            'slot forwarded through a wrapper component, caller lacks the token' => [
                [
                    'components/form.blade.php' => "<form method=\"POST\">\n    {{ \$slot }}\n</form>",
                    'components/modal-form.blade.php' => "<div class=\"modal\">\n<x-form>\n{{ \$slot }}\n</x-form>\n</div>",
                    'a.blade.php' => "<x-modal-form>\n<button>Save</button>\n</x-modal-form>",
                ],
                [['a.blade.php', 1]],
            ],
            'components forwarding the slot to each other' => [
                [
                    'components/ping.blade.php' => "<x-pong>\n{{ \$slot }}\n</x-pong>",
                    'components/pong.blade.php' => "<x-ping>\n{{ \$slot }}\n</x-ping>",
                    'a.blade.php' => "<x-ping>\n</x-ping>",
                ],
                [],
            ],
            'token supplied by a component inside the slot' => [
                [
                    'components/form.blade.php' => $slotForm,
                    'components/token.blade.php' => '@csrf',
                    'a.blade.php' => "<x-form>\n<x-token />\n</x-form>",
                ],
                [],
            ],
            'token supplied by a component inside the form body' => [
                [
                    'components/token.blade.php' => '@csrf',
                    'a.blade.php' => '<form method="POST"><x-token/></form>',
                ],
                [],
            ],
            'component without a token inside the form body' => [
                [
                    'components/field.blade.php' => '<input name="qty">',
                    'a.blade.php' => '<form method="POST"><x-field/></form>',
                ],
                [['a.blade.php', 1]],
            ],
            'colon spelling of a usage that lacks the token' => [
                [
                    'components/form.blade.php' => $slotForm,
                    'a.blade.php' => "<x:form>\n</x:form>",
                ],
                [['a.blade.php', 1]],
            ],
            'colon spelling of a usage that holds the token' => [
                [
                    'components/form.blade.php' => $slotForm,
                    'a.blade.php' => "<x:form>\n@csrf\n</x-form>",
                ],
                [],
            ],
            'component directive block without a token' => [
                [
                    'components/form.blade.php' => $slotForm,
                    'a.blade.php' => "<p>Edit</p>\n@component('components.form')\n<button>Save</button>\n@endcomponent",
                ],
                [['a.blade.php', 2]],
            ],
            'component directive block holding the token' => [
                [
                    'components/form.blade.php' => $slotForm,
                    'a.blade.php' => "@component('components.form', ['a' => 1])\n@csrf\n@endcomponent",
                ],
                [],
            ],
            'include inside a verbatim block' => [
                [
                    'partials/token.blade.php' => $partial,
                    'orders.blade.php' => "<form method=\"POST\">\n@verbatim\n@include('partials.token')\n@endverbatim\n</form>",
                ],
                [['orders.blade.php', 1]],
            ],
            'include printed by an echo' => [
                [
                    'partials/token.blade.php' => $partial,
                    'orders.blade.php' => "<form method=\"POST\">\n{{ \"@include('partials.token')\" }}\n</form>",
                ],
                [['orders.blade.php', 1]],
            ],
            'escaped include directive' => [
                [
                    'partials/token.blade.php' => $partial,
                    'orders.blade.php' => "<form method=\"POST\">\n@@include('partials.token')\n</form>",
                ],
                [['orders.blade.php', 1]],
            ],
            'slot echo inside a verbatim block' => [
                [
                    'components/form.blade.php' => "<form method=\"POST\">\n@verbatim\n{{ \$slot }}\n@endverbatim\n</form>",
                    'a.blade.php' => "<x-form>\n@csrf\n</x-form>",
                ],
                [['components/form.blade.php', 1]],
            ],
            'escaped slot echo' => [
                [
                    'components/form.blade.php' => "<form method=\"POST\">\n@{{ \$slot }}\n</form>",
                    'a.blade.php' => "<x-form>\n@csrf\n</x-form>",
                ],
                [['components/form.blade.php', 1]],
            ],
            'closing tag printed by a raw echo before the token' => [
                ['orders.blade.php' => "<form method=\"POST\">{!! '</form>' !!}\n@csrf"],
                [['orders.blade.php', 1]],
            ],
            'token twelve includes deep' => [
                self::includeChain(12),
                [],
            ],
            'slot echo with a null-coalescing default' => [
                [
                    'components/form.blade.php' => "<form method=\"POST\">\n    {{ \$slot ?? '' }}\n</form>",
                    'a.blade.php' => "<x-form>\n@csrf\n</x-form>",
                ],
                [],
            ],
            'raw slot echo with a null-coalescing default' => [
                [
                    'components/form.blade.php' => "<form method=\"POST\">\n    {!! \$slot ?? '' !!}\n</form>",
                    'a.blade.php' => "<x-form>\n@csrf\n</x-form>",
                ],
                [],
            ],
            'token held in an included plain PHP view' => [
                [
                    'partials/token.php' => '<?php echo csrf_field(); ?>',
                    'orders.blade.php' => "<form method=\"POST\">\n    @include('partials.token')\n</form>",
                ],
                [],
            ],
            'token input with an attribute bag echo' => [
                ['orders.blade.php' => "<form method=\"POST\">\n    <input type=\"hidden\" {{ \$attributes->merge(['class' => 'x']) }} name=\"_token\" value=\"{{ csrf_token() }}\">\n</form>"],
                [],
            ],
            'first existing view of an includeFirst holds the token' => [
                [
                    'partials/token.blade.php' => $partial,
                    'orders.blade.php' => "<form method=\"POST\">\n    @includeFirst(['partials.missing', 'partials.token'])\n</form>",
                ],
                [],
            ],
            'first existing view of an includeFirst lacks the token' => [
                [
                    'partials/fields.blade.php' => '<input name="qty">',
                    'partials/token.blade.php' => $partial,
                    'orders.blade.php' => "<form method=\"POST\">\n    @includeFirst(['partials.fields', 'partials.token'])\n</form>",
                ],
                [['orders.blade.php', 1]],
            ],
            'csrf directive name inside an email address' => [
                ['orders.blade.php' => '<form method="POST"><p>admin@csrf.example.com</p></form>'],
                [['orders.blade.php', 1]],
            ],
            'longer directive name starting with csrf' => [
                ['orders.blade.php' => "<form method=\"POST\">\n    @csrfToken\n</form>\n<form method=\"POST\">\n    @csrf_token\n</form>"],
                [['orders.blade.php', 1], ['orders.blade.php', 4]],
            ],
            'escaped csrf directive' => [
                ['orders.blade.php' => "<form method=\"POST\">\n    @@csrf\n</form>"],
                [['orders.blade.php', 1]],
            ],
            'slot form used only through the dynamic component' => [
                [
                    'components/form.blade.php' => $slotForm,
                    'a.blade.php' => "<x-dynamic-component component=\"form\">\n<button>Save</button>\n</x-dynamic-component>",
                ],
                [['components/form.blade.php', 1]],
            ],
            'component directive naming a slot form view outside components, caller holds the token' => [
                [
                    'alert.blade.php' => $slotForm,
                    'a.blade.php' => "@component('alert')\n@csrf\n@endcomponent",
                ],
                [],
            ],
            'component directive naming a slot form view outside components, caller lacks the token' => [
                [
                    'alert.blade.php' => $slotForm,
                    'a.blade.php' => "@component('alert')\n<button>Save</button>\n@endcomponent",
                ],
                [['a.blade.php', 1]],
            ],
            'wrapper forwarding the slot with no callers of its own' => [
                [
                    'components/form.blade.php' => $slotForm,
                    'components/modal-form.blade.php' => "<div class=\"modal\">\n<x-form>\n{{ \$slot }}\n</x-form>\n</div>",
                ],
                [['components/modal-form.blade.php', 2]],
            ],
            'escaped verbatim directives around the token' => [
                ['orders.blade.php' => "<form method=\"POST\">\n<p>@@verbatim</p>\n@csrf\n<p>@@endverbatim</p>\n</form>"],
                [],
            ],
            'dynamic component directive nested in a literal one' => [
                [
                    'components/form.blade.php' => $slotForm,
                    'a.blade.php' => "@component('components.form')\n@component(\$name)\nx\n@endcomponent\n@csrf\n@endcomponent",
                ],
                [],
            ],
            'closing tag with whitespace after the slash' => [
                [
                    'components/form.blade.php' => $slotForm,
                    'a.blade.php' => "<x-form>\n@csrf\n</ x-form>",
                ],
                [],
            ],
            'component tag inside a php block' => [
                [
                    'components/form.blade.php' => $slotForm,
                    'a.blade.php' => "@php \$h = '<x-form />'; @endphp\n<p>hi</p>",
                    'b.blade.php' => "<x-form>\n@csrf\n</x-form>",
                ],
                [],
            ],
            'include inside a php block' => [
                [
                    'p/t.blade.php' => '@csrf',
                    'a.blade.php' => "<form method=\"POST\">@php /* @include('p.t') */ @endphp</form>",
                ],
                [['a.blade.php', 1]],
            ],
            'token forty includes deep' => [
                self::includeChain(40),
                [],
            ],
            'token input after a long run of attribute whitespace' => [
                ['orders.blade.php' => "<form method=\"POST\">\n<input data-x=\"a>b\"".str_repeat(' ', 120000)."name=\"_token\">\n</form>"],
                [],
            ],
            'self-closing usage with a directive attribute holding an arrow' => [
                [
                    'components/form.blade.php' => $slotForm,
                    'a.blade.php' => "<x-form @class(['wide' => \$wide]) />\n<x-form>\n@csrf\n</x-form>",
                ],
                [['a.blade.php', 1]],
            ],
            'self-closing usage with a conditional attribute holding an arrow' => [
                [
                    'components/form.blade.php' => $slotForm,
                    'a.blade.php' => "<x-form @if(\$a->b) disabled @endif />\n<x-form>\n@csrf\n</x-form>",
                ],
                [['a.blade.php', 1]],
            ],
            'closing tag printed by an escaped echo before the token' => [
                ['orders.blade.php' => "<form method=\"POST\">\n@{{ '</form>' }}\n@csrf\n</form>"],
                [['orders.blade.php', 1]],
            ],
            'componentFirst block nested in a component directive block' => [
                [
                    'components/form.blade.php' => $slotForm,
                    'components/card.blade.php' => '<div>{{ $slot }}</div>',
                    'a.blade.php' => "@component('components.form')\n@componentFirst(['components.card'])\n<p>Card</p>\n@endcomponent\n@csrf\n@endcomponent",
                ],
                [],
            ],
            'csrf directive text in an included plain PHP view' => [
                [
                    'partials/t.php' => '<p>Use @csrf in forms</p>',
                    'orders.blade.php' => "<form method=\"POST\">\n    @include('partials.t')\n</form>",
                ],
                [['orders.blade.php', 1]],
            ],
            'token input in an included plain PHP view' => [
                [
                    'partials/t.php' => '<input type="hidden" name="_token" value="<?php echo csrf_token(); ?>">',
                    'orders.blade.php' => "<form method=\"POST\">\n    @include('partials.t')\n</form>",
                ],
                [],
            ],
            'token a rendered component pushes to a stack' => [
                [
                    'components/delete-button.blade.php' => "<button type=\"button\" x-on:click=\"\$dispatch('open-modal','confirm-delete')\">Delete</button>\n@push('modals')\n<form method=\"POST\" action=\"{{ \$action }}\">@csrf @method('DELETE')<button>Confirm</button></form>\n@endpush",
                    'posts/edit.blade.php' => "<form method=\"POST\" action=\"/posts/1\"> @method('PUT') <input name=\"title\"> <x-delete-button action=\"/posts/1\" /> </form>",
                ],
                [['posts/edit.blade.php', 1]],
            ],
            'token a rendered component holds inside a template' => [
                [
                    'components/confirm-delete.blade.php' => "<template x-teleport=\"body\"><form method=\"POST\" action=\"{{ \$action }}\">@csrf @method('DELETE')<button>Go</button></form></template>",
                    'posts/show.blade.php' => "<form method=\"POST\" action=\"/posts/1\"> @method('PUT') <input name=\"title\"> <x-confirm-delete action=\"/posts/1\" /> </form>",
                ],
                [['posts/show.blade.php', 1]],
            ],
            'token a rendered component holds in a nested form' => [
                [
                    'components/user-menu.blade.php' => "<div>\n<form method=\"POST\" action=\"/logout\">@csrf<button>Log out</button></form>\n</div>",
                    'a.blade.php' => "<form method=\"POST\" action=\"/profile\">\n<x-user-menu/>\n</form>",
                ],
                [],
            ],
            'protected form inside a push block' => [
                ['a.blade.php' => "@push('modals')\n<form method=\"POST\">\n@csrf\n</form>\n@endpush"],
                [],
            ],
            'token only inside a template in the form body' => [
                ['a.blade.php' => "<form method=\"POST\"><template x-teleport=\"body\">@csrf</template></form>\n<form method=\"POST\"><template x-teleport=\"body\"><input type=\"hidden\" name=\"_token\" value=\"x\"></template></form>"],
                [['a.blade.php', 1], ['a.blade.php', 2]],
            ],
            'token only inside a section block in the form body' => [
                ['a.blade.php' => "<form method=\"POST\">\n@section('extra')\n@csrf\n@endsection\n</form>"],
                [],
            ],
            'inline section before the token in the form body' => [
                ['a.blade.php' => "<form method=\"POST\">\n@section('title', 'Edit')\n@csrf\n</form>"],
                [],
            ],
            'token call only inside a comment of an included plain PHP view' => [
                [
                    'partials/fields.php' => "<?php // TODO: echo csrf_field(); ?>\n<input name=\"qty\">",
                    'orders.blade.php' => "<form method=\"POST\">\n    @include('partials.fields')\n</form>",
                ],
                [['orders.blade.php', 1]],
            ],
            'token inside a section yielded in place in the form' => [
                ['layouts/form.blade.php' => "<form method=\"POST\" action=\"/save\">\n@section('fields')\n@csrf\n<input name=\"q\">\n@show\n</form>"],
                [],
            ],
            'token inside an x-if template in the form body' => [
                ['a.blade.php' => "<form method=\"POST\" x-data=\"{ ready: true }\">\n<template x-if=\"ready\">\n<div>@csrf<input name=\"q\"></div>\n</template>\n</form>"],
                [],
            ],
            'token inside x-for and inert templates in the form body' => [
                ['a.blade.php' => "<form method=\"POST\">\n<template x-for=\"i in items\"><span></span></template>\n<template>@csrf</template>\n</form>"],
                [],
            ],
            'teleport template named only inside a quoted attribute value' => [
                ['a.blade.php' => "<form method=\"POST\">\n<div x-data=\"{ tpl: '<template x-teleport=body>' }\"></div>\n@csrf\n</form>\n<div x-data><template x-for=\"i in items\"><span></span></template></div>"],
                [],
            ],
            'teleport template named only inside a quoted attribute value, then a stray closing tag' => [
                ['a.blade.php' => "<form method=\"POST\">\n<div x-data=\"{ tpl: '<template x-teleport=body>' }\"></div>\n@csrf\n</template>\n</form>"],
                [],
            ],
            'push block nested in a section block' => [
                ['a.blade.php' => "@extends('layouts.app')\n@section('content')\n<form method=\"POST\">\n@push('scripts')\n@csrf\n@endpush\n</form>\n@endsection"],
                [['a.blade.php', 3]],
            ],
            'template nested in a teleport template' => [
                ['a.blade.php' => '<form method="POST"><template x-teleport="body"><template id="u"></template>@csrf</template></form>'],
                [['a.blade.php', 1]],
            ],
            'token a pushed include renders' => [
                [
                    'partials/a.blade.php' => "@push('scripts')\n@include('partials.b')\n@endpush",
                    'partials/b.blade.php' => '@csrf',
                    'orders.blade.php' => "<form method=\"POST\">\n    @include('partials.a')\n</form>",
                ],
                [['orders.blade.php', 1]],
            ],
            'slot echoed only inside a push block of a component form' => [
                [
                    'components/post-form.blade.php' => "<form method=\"POST\">@push('modals'){{ \$slot }}@endpush</form>",
                    'a.blade.php' => '<x-post-form>@csrf</x-post-form>',
                ],
                [['components/post-form.blade.php', 1]],
            ],
            'token inside a pushIf block' => [
                ['orders.blade.php' => "<form method=\"POST\">\n@pushIf(true, 'scripts')\n@csrf\n@endPushIf\n</form>"],
                [['orders.blade.php', 1]],
            ],
            'token helper in an echo of an included plain PHP view' => [
                [
                    't.php' => '<div>{{ csrf_field() }}</div>',
                    'orders.blade.php' => "<form method=\"POST\">\n    @include('t')\n</form>",
                ],
                [['orders.blade.php', 1]],
            ],
            'token helper in a short echo tag of an included plain PHP view' => [
                [
                    't.php' => '<div><?= csrf_field() ?></div>',
                    'orders.blade.php' => "<form method=\"POST\">\n    @include('t')\n</form>",
                ],
                [],
            ],
            'inline push with its content as a second argument' => [
                ['a.blade.php' => "<form method=\"POST\" action=\"/save\">\n    @push('styles', '<link rel=\"stylesheet\" href=\"/css/form.css\">')\n    @csrf\n    <button>Save</button>\n</form>\n\n@push('scripts')\n<script src=\"/js/form.js\"></script>\n@endpush"],
                [],
            ],
            'inline prepend with its content as a second argument' => [
                ['a.blade.php' => "<form method=\"POST\">\n    @prepend('styles', '<style></style>')\n    @csrf\n</form>\n@prepend('scripts')\n<script></script>\n@endprepend"],
                [],
            ],
            'pushOnce with an id still opens a block' => [
                ['a.blade.php' => "<form method=\"POST\">\n@pushOnce('scripts', 'form-token')\n@csrf\n@endPushOnce\n</form>"],
                [['a.blade.php', 1]],
            ],
            'template named inside a script in a teleport template' => [
                ['a.blade.php' => "<template x-if=\"open\">\n<form method=\"POST\">\n    <template x-teleport=\"body\"><script>window.tpl = '<template x-if=\"y\">';</script></template>\n    @csrf\n</form>\n</template>"],
                [],
            ],
            'end of a push inside an HTML comment' => [
                ['a.blade.php' => "<form method=\"POST\">\n    @push('styles')<style></style><!-- @endpush -->\n    @csrf\n</form>\n@push('scripts')\n<script></script>\n@endpush"],
                [],
            ],
            'push and its end both inside an HTML comment' => [
                ['a.blade.php' => "<form method=\"POST\">\n<!-- @push('a') @endpush -->\n@csrf\n@push('b')\n<script></script>\n@endpush\n</form>"],
                [],
            ],
            'push nested in a push of the same kind' => [
                ['a.blade.php' => "<form method=\"POST\">\n  @push('modals')\n    @push('scripts') <script></script> @endpush\n    @csrf\n  @endpush\n</form>"],
                [['a.blade.php', 1]],
            ],
            'end of a push with no opener in a partial' => [
                [
                    'partials/scripts-tail.blade.php' => "<script>init()</script>\n@endpush\n",
                    'orders.blade.php' => "<form method=\"POST\">\n<input name=\"qty\">\n</form>",
                ],
                [['orders.blade.php', 1]],
            ],
            'push with an empty inline content argument' => [
                ['a.blade.php' => "@push('scripts', '')\n<script></script>\n@endpush\n<form method=\"POST\" action=\"/x\">\n<input>\n</form>\n"],
                [['a.blade.php', 4]],
            ],
            'push with a stack name taken from an array' => [
                ['a.blade.php' => "@push(['scripts', 'styles'][0])\n<script></script>\n@endpush\n<form method=\"POST\" action=\"/x\">\n<input>\n</form>\n"],
                [['a.blade.php', 4]],
            ],
            'push closed by an endprepend' => [
                ['a.blade.php' => "<form method=\"POST\">\n@push('a')\n@csrf\n@endprepend\n</form>"],
                [['a.blade.php', 1]],
            ],
            'pushed token whose stack renders inside the form' => [
                ['a.blade.php' => "<form method=\"POST\" action=\"/x\">\n@push('form-fields')\n@csrf\n@endpush\n@stack('form-fields')\n</form>"],
                [],
            ],
            'pushed token whose stack renders elsewhere' => [
                ['a.blade.php' => "<form method=\"POST\" action=\"/x\">\n@push('form-fields')\n@csrf\n@endpush\n@stack('scripts')\n</form>"],
                [['a.blade.php', 1]],
            ],
            'teleport to an element inside the form' => [
                ['a.blade.php' => "<form method=\"POST\" action=\"/x\">\n<div id=\"fields\"></div>\n<template x-teleport=\"#fields\">@csrf</template>\n</form>"],
                [],
            ],
            'teleport to an element outside the form' => [
                ['a.blade.php' => "<div id=\"fields\"></div>\n<form method=\"POST\" action=\"/x\">\n<template x-teleport=\"#fields\">@csrf</template>\n</form>"],
                [['a.blade.php', 2]],
            ],
            'teleport into the form by its own id' => [
                ['a.blade.php' => "<form id=\"profile\" method=\"POST\" action=\"/profile\">\n    <template x-teleport=\"#profile\"><input type=\"hidden\" name=\"_token\" value=\"{{ csrf_token() }}\"></template>\n</form>"],
                [],
            ],
            'push to a stack named by a variable' => [
                ['a.blade.php' => '<form method="POST" action="/profile">@push($stack) @csrf @endpush @stack($stack)</form>'],
                [],
            ],
            'pushIf to a stack named by a variable' => [
                ['a.blade.php' => "<form method=\"POST\">\n@pushIf(\$show, \$stack)\n@csrf\n@endPushIf\n</form>"],
                [],
            ],
            'component directive naming the slot view with slashes' => [
                [
                    'components/form.blade.php' => "<form method=\"POST\">\n    {{ \$slot }}\n</form>",
                    'a.blade.php' => "@component('components/form')\n@csrf\n@endcomponent",
                ],
                [],
            ],
            'slot form view included with an empty slot' => [
                [
                    'components/form.blade.php' => "<form method=\"POST\">\n{{ \$slot ?? '' }}\n</form>",
                    'page.blade.php' => "<x-form>\n@csrf\n</x-form>\n@include('components.form')",
                ],
                [['page.blade.php', 4]],
            ],
            'slot form view only ever included' => [
                [
                    'components/form.blade.php' => "<form method=\"POST\">\n{{ \$slot ?? '' }}\n</form>",
                    'page.blade.php' => "<div>\n@includeIf('components.form')\n</div>",
                ],
                [['page.blade.php', 2]],
            ],
            'caller slot teleporting into the component form by its id' => [
                [
                    'components/form.blade.php' => '<form method="POST" id="f">{{ $slot }}</form>',
                    'a.blade.php' => '<x-form><template x-teleport="#f"><input type="hidden" name="_token" value="x"></template></x-form>',
                ],
                [],
            ],
            'caller slot teleporting to the body' => [
                [
                    'components/form.blade.php' => '<form method="POST" id="f">{{ $slot }}</form>',
                    'a.blade.php' => '<x-form><template x-teleport="body"><input type="hidden" name="_token" value="x"></template></x-form>',
                ],
                [['a.blade.php', 1]],
            ],
            'slot form partial included by components rendered with a slot' => [
                [
                    'components/card-form.blade.php' => "<div class=\"card\">\n@include('partials.form-shell')\n</div>",
                    'components/modal-form.blade.php' => "<div class=\"modal\">\n@include('partials.form-shell')\n</div>",
                    'partials/form-shell.blade.php' => "<form method=\"POST\" {{ \$attributes }}>\n{{ \$slot }}\n</form>",
                    'page.blade.php' => "<x-card-form action=\"/a\">\n@csrf\n</x-card-form>\n<x-modal-form action=\"/b\">\n@csrf\n</x-modal-form>",
                ],
                [],
            ],
            'slot form partial included by a component whose caller lacks the token' => [
                [
                    'components/card-form.blade.php' => "<div class=\"card\">\n@include('partials.form-shell')\n</div>",
                    'partials/form-shell.blade.php' => "<form method=\"POST\" {{ \$attributes }}>\n{{ \$slot }}\n</form>",
                    'page.blade.php' => "<x-card-form action=\"/a\">\n<button>Save</button>\n</x-card-form>",
                ],
                [['page.blade.php', 1]],
            ],
            'slot form partial included with the slot passed as data' => [
                [
                    'components/card-form.blade.php' => "<div class=\"card\">\n@include('partials.form-shell', ['slot' => \$slot])\n</div>",
                    'partials/form-shell.blade.php' => "<form method=\"POST\">\n{{ \$slot }}\n</form>",
                    'page.blade.php' => "<x-card-form>\n@csrf\n</x-card-form>",
                ],
                [],
            ],
            'includeFirst stopping at a namespaced view' => [
                [
                    'vendor/theme/partials/token.blade.php' => '<span>no token</span>',
                    'partials/token.blade.php' => '@csrf',
                    'a.blade.php' => "<form method=\"POST\">\n@includeFirst(['theme::partials.token', 'partials.token'])\n</form>",
                ],
                [['a.blade.php', 1]],
            ],
            'csrf directive with parentheses and in upper case on one line' => [
                ['orders.blade.php' => '<form method="POST">@csrf()</form><form method="POST">@CSRF</form>'],
                [],
            ],
        ];
    }

    public function test_keeps_pushed_token_when_the_stack_scan_fails(): void
    {
        // An unterminated stack name runs the stack scan past the PCRE backtrack limit
        $blade = "<form method=\"POST\">\n<p>@stack('".str_repeat('x', 3000000)."\"</p>\n@push('fields') @csrf @endpush @stack('fields')\n</form>";

        $this->assertPassed($this->analyzeBladeViews(['a.blade.php' => $blade]));
    }

    public function test_slot_form_view_rendered_by_a_class_component_is_reported_in_place(): void
    {
        $tempDir = $this->createTempDirectory([
            'resources/views/components/forms/post.blade.php' => "<form method=\"POST\">\n{{ \$slot }}\n</form>",
            'resources/views/a.blade.php' => "<x-post-form>\n<button>Save</button>\n</x-post-form>",
            'app/View/Components/PostForm.php' => "<?php\n\nnamespace App\\View\\Components;\n\nuse Illuminate\\View\\Component;\n\nclass PostForm extends Component\n{\n    public function render()\n    {\n        return view('components.forms.post');\n    }\n}\n",
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources', 'app']);

        $result = $analyzer->analyze();

        $this->assertCount(1, $result->getIssues());
        $location = $result->getIssues()[0]->location;
        $this->assertNotNull($location);
        $this->assertSame('resources/views/components/forms/post.blade.php', $location->file);
        $this->assertSame(1, $location->line);
    }

    public function test_slot_form_whose_only_caller_is_excluded_is_reported_in_place(): void
    {
        $tempDir = $this->createTempDirectory([
            'resources/views/components/form.blade.php' => "<form method=\"POST\">\n{{ \$slot }}\n</form>",
            'resources/views/legacy/a.blade.php' => "<x-form>\n</x-form>",
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);
        $analyzer->setExcludePatterns(['resources/views/legacy/*']);

        $result = $analyzer->analyze();

        $this->assertCount(1, $result->getIssues());
        $location = $result->getIssues()[0]->location;
        $this->assertNotNull($location);
        $this->assertSame('resources/views/components/form.blade.php', $location->file);
        $this->assertSame(1, $location->line);
    }

    /**
     * A form that includes p.l0, each p.lN including the next, and the last holding the token.
     *
     * @return array<string, string>
     */
    private static function includeChain(int $depth): array
    {
        $views = ['orders.blade.php' => "<form method=\"POST\">\n    @include('p.l0')\n</form>"];
        for ($level = 0; $level < $depth - 1; $level++) {
            $views["p/l{$level}.blade.php"] = "@include('p.l".($level + 1)."')";
        }
        $views['p/l'.($depth - 1).'.blade.php'] = '@csrf';

        return $views;
    }

    /**
     * @param  array<string, string>  $views  Each view's path under resources/views and its contents.
     */
    private function analyzeBladeViews(array $views): ResultInterface
    {
        $files = [];
        foreach ($views as $path => $contents) {
            $files['resources/views/'.$path] = $contents;
        }

        $tempDir = $this->createTempDirectory($files);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        return $analyzer->analyze();
    }

    private function analyzeBladeForm(string $blade): ResultInterface
    {
        $tempDir = $this->createTempDirectory(['resources/views/widget.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        return $analyzer->analyze();
    }

    // ==================== Blade AJAX Tests (8 tests) ====================

    public function test_detects_jquery_ajax_post_without_csrf(): void
    {
        $blade = <<<'BLADE'
<script>
$.ajax({
    url: '/api/users',
    method: 'POST',
    data: { name: 'John' }
});
</script>
BLADE;

        $tempDir = $this->createTempDirectory(['resources/views/ajax.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('AJAX', $result);
    }

    public function test_passes_jquery_ajax_with_csrf_token(): void
    {
        $blade = <<<'BLADE'
<script>
$.ajax({
    url: '/api/users',
    method: 'POST',
    headers: { 'X-CSRF-TOKEN': $('meta[name="csrf-token"]').attr('content') },
    data: { name: 'John' }
});
</script>
BLADE;

        $tempDir = $this->createTempDirectory(['resources/views/ajax.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_fetch_post_without_csrf(): void
    {
        $blade = <<<'BLADE'
<script>
fetch('/api/posts', {
    method: 'POST',
    body: JSON.stringify({ title: 'New Post' })
});
</script>
BLADE;

        $tempDir = $this->createTempDirectory(['resources/views/fetch.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('AJAX', $result);
    }

    public function test_passes_fetch_with_csrf_token(): void
    {
        $blade = <<<'BLADE'
<script>
fetch('/api/posts', {
    method: 'POST',
    headers: { 'X-CSRF-TOKEN': document.querySelector('meta[name="csrf-token"]').content },
    body: JSON.stringify({ title: 'New Post' })
});
</script>
BLADE;

        $tempDir = $this->createTempDirectory(['resources/views/fetch.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_ajax_put_without_csrf(): void
    {
        $blade = <<<'BLADE'
<script>
$.ajax({
    url: '/users/1',
    method: 'PUT',
    data: { name: 'Updated' }
});
</script>
BLADE;

        $tempDir = $this->createTempDirectory(['resources/views/update.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('AJAX', $result);
    }

    public function test_passes_ajax_with_get_method(): void
    {
        $blade = <<<'BLADE'
<script>
$.ajax({
    url: '/api/users',
    method: 'GET'
});
</script>
BLADE;

        $tempDir = $this->createTempDirectory(['resources/views/get.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_handles_multiple_ajax_calls(): void
    {
        $blade = <<<'BLADE'
<script>
// With CSRF
$.ajax({
    url: '/api/users',
    method: 'POST',
    headers: { 'X-CSRF-TOKEN': token }
});

// Without CSRF
fetch('/api/posts', {
    method: 'POST',
    body: JSON.stringify({ title: 'Test' })
});
</script>
BLADE;

        $tempDir = $this->createTempDirectory(['resources/views/multi-ajax.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues()); // Only second call should fail
    }

    public function test_detects_ajax_delete_without_csrf(): void
    {
        $blade = <<<'BLADE'
<script>
$.ajax({
    url: '/posts/1',
    method: 'DELETE'
});
</script>
BLADE;

        $tempDir = $this->createTempDirectory(['resources/views/delete-ajax.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('AJAX', $result);
    }

    public function test_detects_ajax_patch_without_csrf(): void
    {
        $blade = <<<'BLADE'
<script>
$.ajax({
    url: '/posts/1',
    method: 'PATCH',
    data: { status: 'published' }
});
</script>
BLADE;

        $tempDir = $this->createTempDirectory(['resources/views/patch-ajax.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('AJAX', $result);
    }

    public function test_handles_ajax_spanning_many_lines(): void
    {
        $blade = <<<'BLADE'
<script>
$.ajax({
    url: '/api/complex',
    method: 'POST',
    data: {
        field1: 'value1',
        field2: 'value2',
        nested: {
            key1: 'val1',
            key2: 'val2'
        }
    },
    success: function(response) {
        console.log(response);
    },
    error: function(xhr) {
        console.error(xhr);
    }
});
</script>
BLADE;

        $tempDir = $this->createTempDirectory(['resources/views/complex-ajax.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('AJAX', $result);
    }

    public function test_passes_ajax_spanning_many_lines_with_csrf(): void
    {
        $blade = <<<'BLADE'
<script>
$.ajax({
    url: '/api/complex',
    method: 'POST',
    headers: {
        'X-CSRF-TOKEN': $('meta[name="csrf-token"]').attr('content')
    },
    data: {
        field1: 'value1',
        field2: 'value2',
        nested: {
            key1: 'val1',
            key2: 'val2'
        }
    },
    success: function(response) {
        console.log(response);
    }
});
</script>
BLADE;

        $tempDir = $this->createTempDirectory(['resources/views/complex-ajax.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    // ==================== JavaScript AJAX Tests (7 tests) ====================

    public function test_warns_fetch_in_js_without_csrf(): void
    {
        $js = <<<'JS'
fetch('/api/users', {
    method: 'POST',
    body: JSON.stringify({ name: 'John' })
});
JS;

        $tempDir = $this->createTempDirectory(['resources/js/app.js' => $js]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('JavaScript AJAX', $result);
    }

    public function test_passes_fetch_in_js_with_csrf(): void
    {
        $js = <<<'JS'
fetch('/api/users', {
    method: 'POST',
    headers: { 'X-CSRF-TOKEN': getCsrfToken() },
    body: JSON.stringify({ name: 'John' })
});
JS;

        $tempDir = $this->createTempDirectory(['resources/js/app.js' => $js]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_axios_post_without_explicit_csrf_token(): void
    {
        $js = <<<'JS'
axios.post('/api/posts', {
    title: 'New Post',
    content: 'Content here'
});
JS;

        $tempDir = $this->createTempDirectory(['resources/js/api.js' => $js]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_axios_with_csrf_header(): void
    {
        $js = <<<'JS'
axios.post('/api/posts', {
    title: 'New Post'
}, {
    headers: { 'X-CSRF-TOKEN': document.querySelector('meta[name="csrf-token"]').content }
});
JS;

        $tempDir = $this->createTempDirectory(['resources/js/api.js' => $js]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_warns_jquery_ajax_in_js_without_csrf(): void
    {
        $js = <<<'JS'
$.ajax({
    url: '/api/data',
    method: 'POST',
    data: { value: 123 }
});
JS;

        $tempDir = $this->createTempDirectory(['resources/js/jquery.js' => $js]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertHasIssueContaining('JavaScript AJAX', $result);
    }

    public function test_passes_axios_put_without_explicit_csrf_token(): void
    {
        $js = <<<'JS'
axios.put('/api/users/1', {
    name: 'Updated Name'
});
JS;

        $tempDir = $this->createTempDirectory(['resources/js/update.js' => $js]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_axios_delete_without_explicit_csrf_token(): void
    {
        $js = <<<'JS'
axios.delete('/api/posts/1');
JS;

        $tempDir = $this->createTempDirectory(['resources/js/delete.js' => $js]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_axios_patch_without_explicit_csrf_token(): void
    {
        $js = <<<'JS'
axios.patch('/api/users/1', {
    status: 'active'
});
JS;

        $tempDir = $this->createTempDirectory(['resources/js/patch.js' => $js]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_fetch_get_in_js(): void
    {
        $js = <<<'JS'
fetch('/api/users', {
    method: 'GET'
});
JS;

        $tempDir = $this->createTempDirectory(['resources/js/fetch-get.js' => $js]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_axios_get_in_js(): void
    {
        $js = <<<'JS'
axios.get('/api/users');
JS;

        $tempDir = $this->createTempDirectory(['resources/js/axios-get.js' => $js]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_fetch_without_method_in_js(): void
    {
        $js = <<<'JS'
fetch('/api/users').then(response => response.json());
JS;

        $tempDir = $this->createTempDirectory(['resources/js/fetch-default.js' => $js]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_multi_line_axios_post_with_config_in_js(): void
    {
        $js = <<<'JS'
export function saveWidget(widget) {
    return axios.post(
        '/widgets',
        { label: widget.label, size: widget.size },
        { headers: { Accept: 'application/json' } }
    );
}
JS;

        $tempDir = $this->createTempDirectory(['resources/js/widgets.js' => $js]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_fetch_post_with_xsrf_header_in_js(): void
    {
        $js = <<<'JS'
fetch('/widgets', {
    method: 'POST',
    headers: { 'X-XSRF-TOKEN': readWidgetCookie() },
    body: payload
});
JS;

        $tempDir = $this->createTempDirectory(['resources/js/widgets.js' => $js]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_fetch_post_with_lowercase_xsrf_header_in_js(): void
    {
        $js = <<<'JS'
fetch('/widgets', {
    method: 'POST',
    headers: { 'x-xsrf-token': readWidgetCookie() },
    body: payload
});
JS;

        $tempDir = $this->createTempDirectory(['resources/js/widgets.js' => $js]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_fetch_post_with_xsrf_header_in_blade(): void
    {
        $blade = <<<'BLADE'
<script>
fetch('/widgets', {
    method: 'POST',
    headers: { 'X-XSRF-TOKEN': readWidgetCookie() },
    body: payload
});
</script>
BLADE;

        $tempDir = $this->createTempDirectory(['resources/views/widgets.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_fetch_post_with_lowercase_xsrf_header_in_blade(): void
    {
        $blade = <<<'BLADE'
<script>
fetch('/widgets', {
    method: 'POST',
    headers: { 'x-xsrf-token': readWidgetCookie() },
    body: payload
});
</script>
BLADE;

        $tempDir = $this->createTempDirectory(['resources/views/widgets.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_fails_blade_fetch_post_without_token_with_high_severity(): void
    {
        $blade = <<<'BLADE'
<script>
fetch('/widgets', {
    method: 'POST',
    headers: { Accept: 'application/json' },
    body: payload
});
</script>
BLADE;

        $tempDir = $this->createTempDirectory(['resources/views/widgets.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('AJAX request without CSRF token', $result);
        $this->assertSame(Severity::High, $result->getIssues()[0]->severity);
    }

    public function test_warns_fetch_post_with_unrelated_header_in_js(): void
    {
        $js = <<<'JS'
fetch('/widgets', {
    method: 'POST',
    headers: { Accept: 'application/json' },
    body: payload
});
JS;

        $tempDir = $this->createTempDirectory(['resources/js/widgets.js' => $js]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('JavaScript AJAX request may be missing CSRF token', $result);
        $this->assertSame(Severity::Medium, $result->getIssues()[0]->severity);
    }

    public function test_passes_jquery_ajax_post_after_ajax_setup_csrf_header_in_same_blade(): void
    {
        $blade = <<<'BLADE'
<script>
$.ajaxSetup({
    headers: {
        'X-CSRF-TOKEN': $('meta[name="csrf-token"]').attr('content')
    }
});

$('#store').on('click', function () {
    $.ajax({
        url: '/widgets',
        method: 'POST',
        data: { label: $('#label').val() }
    });
});
</script>
BLADE;

        $tempDir = $this->createTempDirectory(['resources/views/widgets.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_jquery_ajax_posts_when_bootstrap_js_sets_up_csrf_header(): void
    {
        $bootstrap = <<<'JS'
window.$ = window.jQuery = jQuery;

$.ajaxSetup({
    headers: { 'X-CSRF-TOKEN': document.querySelector('meta[name="csrf-token"]').content }
});
JS;

        $blade = <<<'BLADE'
<script>
$.ajax({
    url: '/widgets',
    method: 'POST',
    data: { label: 'one' }
});
</script>
BLADE;

        $js = <<<'JS'
$.ajax({
    url: '/widgets/1',
    method: 'DELETE'
});
JS;

        $tempDir = $this->createTempDirectory([
            'resources/js/bootstrap.js' => $bootstrap,
            'resources/js/widgets.js' => $js,
            'resources/views/widgets.blade.php' => $blade,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_jquery_ajax_post_when_ajax_setup_sends_xsrf_header(): void
    {
        $bootstrap = <<<'JS'
$.ajaxSetup({
    headers: { 'X-XSRF-TOKEN': readWidgetCookie() }
});
JS;

        $js = <<<'JS'
$.ajax({
    url: '/widgets',
    method: 'POST',
    data: { label: 'one' }
});
JS;

        $tempDir = $this->createTempDirectory([
            'resources/js/bootstrap.js' => $bootstrap,
            'resources/js/widgets.js' => $js,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_ajax_setup_csrf_header_does_not_credit_fetch(): void
    {
        $bootstrap = <<<'JS'
$.ajaxSetup({
    headers: { 'X-CSRF-TOKEN': document.querySelector('meta[name="csrf-token"]').content }
});
JS;

        $blade = <<<'BLADE'
<script>
fetch('/widgets', {
    method: 'POST',
    body: payload
});
</script>
BLADE;

        $js = <<<'JS'
fetch('/widgets/1', {
    method: 'PATCH',
    body: payload
});
JS;

        $tempDir = $this->createTempDirectory([
            'resources/js/bootstrap.js' => $bootstrap,
            'resources/js/widgets.js' => $js,
            'resources/views/widgets.blade.php' => $blade,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertIssueCount(2, $result);

        $severities = [];
        foreach ($result->getIssues() as $issue) {
            $severities[$issue->message] = $issue->severity;
        }

        $this->assertSame(Severity::High, $severities['AJAX request without CSRF token'] ?? null);
        $this->assertSame(Severity::Medium, $severities['JavaScript AJAX request may be missing CSRF token'] ?? null);
    }

    public function test_ajax_setup_without_csrf_header_credits_nothing(): void
    {
        $bootstrap = <<<'JS'
$.ajaxSetup({
    cache: false
});
JS;

        $blade = <<<'BLADE'
<script>
$.ajax({
    url: '/widgets',
    method: 'POST',
    data: { label: 'one' }
});
</script>
BLADE;

        $tempDir = $this->createTempDirectory([
            'resources/js/bootstrap.js' => $bootstrap,
            'resources/views/widgets.blade.php' => $blade,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('AJAX request without CSRF token', $result);
    }

    public function test_passes_blade_fetch_posting_form_data_of_a_form(): void
    {
        $blade = <<<'BLADE'
<form id="widget" method="POST" action="/widgets">
    @csrf
    <input name="label">
</form>
<script>
document.getElementById('widget').addEventListener('submit', (e) => {
    e.preventDefault();
    fetch(e.target.action, { method: 'POST', body: new FormData(e.target) });
});
</script>
BLADE;

        $tempDir = $this->createTempDirectory(['resources/views/widgets.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_js_fetch_posting_form_data_of_a_form(): void
    {
        $js = <<<'JS'
document.getElementById('widget').addEventListener('submit', (e) => {
    e.preventDefault();
    fetch(e.target.action, { method: 'POST', body: new FormData(e.target) });
});
JS;

        $tempDir = $this->createTempDirectory(['resources/js/widgets.js' => $js]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_fails_blade_fetch_posting_empty_form_data(): void
    {
        $blade = <<<'BLADE'
<script>
const fd = new FormData();
fd.append('label', 'one');
fetch('/widgets', { method: 'POST', body: fd });
</script>
BLADE;

        $tempDir = $this->createTempDirectory(['resources/views/widgets.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame(Severity::High, $result->getIssues()[0]->severity);
    }

    public function test_warns_js_fetch_posting_empty_form_data(): void
    {
        $js = <<<'JS'
const fd = new FormData();
fd.append('label', 'one');
fetch('/widgets', { method: 'POST', body: fd });
JS;

        $tempDir = $this->createTempDirectory(['resources/js/widgets.js' => $js]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame(Severity::Medium, $result->getIssues()[0]->severity);
    }

    public function test_passes_jquery_ajax_when_unscanned_bootstrap_js_sets_up_csrf_header(): void
    {
        $tempDir = $this->createTempDirectory([
            'resources/js/bootstrap.js' => $this->ajaxSetupWithCsrfHeader(),
            'resources/views/widgets.blade.php' => $this->bladeJqueryPost(),
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app', 'config', 'database', 'routes', 'resources/views']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_jquery_ajax_when_unscanned_app_js_sets_up_csrf_header(): void
    {
        $tempDir = $this->createTempDirectory([
            'resources/js/app.js' => $this->ajaxSetupWithCsrfHeader(),
            'resources/views/widgets.blade.php' => $this->bladeJqueryPost(),
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app', 'config', 'database', 'routes', 'resources/views']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_excluded_bootstrap_js_gives_no_ajax_setup_credit(): void
    {
        $tempDir = $this->createTempDirectory([
            'resources/js/bootstrap.js' => $this->ajaxSetupWithCsrfHeader(),
            'resources/views/widgets.blade.php' => $this->bladeJqueryPost(),
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app', 'config', 'database', 'routes', 'resources/views']);
        $analyzer->setExcludePatterns(['resources/js/bootstrap.js']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame(Severity::High, $result->getIssues()[0]->severity);
    }

    public function test_passes_blade_fetch_posting_form_data_variable(): void
    {
        $blade = <<<'BLADE'
<form id="widget" method="POST" action="/widgets">
    @csrf
    <input name="label">
</form>
<script>
const form = document.getElementById('widget');
form.addEventListener('submit', (e) => {
    e.preventDefault();
    const payload = new FormData(form);
    fetch(form.action, { method: 'POST', body: payload });
});
</script>
BLADE;

        $tempDir = $this->createTempDirectory(['resources/views/widgets.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_blade_fetch_posting_form_data_variable_as_shorthand_body(): void
    {
        $blade = <<<'BLADE'
<script>
const form = document.getElementById('widget');
form.addEventListener('submit', (e) => {
    e.preventDefault();
    const body = new FormData(form);
    fetch(form.action, { method: 'POST', body });
});
</script>
BLADE;

        $tempDir = $this->createTempDirectory(['resources/views/widgets.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_js_fetch_posting_form_data_assigned_without_declaration(): void
    {
        $js = <<<'JS'
let payload;
payload = new FormData(document.getElementById('widget'));
fetch('/widgets', {
    method: 'POST',
    body: payload
});
JS;

        $tempDir = $this->createTempDirectory(['resources/js/widgets.js' => $js]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_js_jquery_ajax_posting_form_data_variable(): void
    {
        $js = <<<'JS'
const payload = new FormData(document.getElementById('widget'));
$.ajax({
    url: '/widgets',
    method: 'POST',
    data: payload,
    processData: false,
    contentType: false
});
JS;

        $tempDir = $this->createTempDirectory(['resources/js/widgets.js' => $js]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_fails_blade_fetch_posting_a_different_variable_than_the_form_data(): void
    {
        $blade = <<<'BLADE'
<script>
const first = new FormData(document.getElementById('widget'));
const second = JSON.stringify({ label: 'one' });
fetch('/widgets', { method: 'POST', body: second });
</script>
BLADE;

        $tempDir = $this->createTempDirectory(['resources/views/widgets.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame(Severity::High, $result->getIssues()[0]->severity);
    }

    public function test_warns_js_fetch_posting_a_different_variable_than_the_form_data(): void
    {
        $js = <<<'JS'
const first = new FormData(document.getElementById('widget'));
const second = JSON.stringify({ label: 'one' });
fetch('/widgets', { method: 'POST', body: second });
JS;

        $tempDir = $this->createTempDirectory(['resources/js/widgets.js' => $js]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame(Severity::Medium, $result->getIssues()[0]->severity);
    }

    private function ajaxSetupWithCsrfHeader(): string
    {
        return <<<'JS'
$.ajaxSetup({
    headers: { 'X-CSRF-TOKEN': document.querySelector('meta[name="csrf-token"]').content }
});
JS;
    }

    private function bladeJqueryPost(): string
    {
        return <<<'BLADE'
<script>
$.ajax({
    url: '/widgets',
    method: 'POST',
    data: { label: 'one' }
});
</script>
BLADE;
    }

    // ==================== CSRF Middleware Exception Tests (9 tests) ====================

    public function test_passes_when_no_csrf_middleware_file(): void
    {
        $tempDir = $this->createTempDirectory([
            'resources/views/form.blade.php' => '<form method="POST">@csrf</form>',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_empty_except_array(): void
    {
        $middleware = <<<'PHP'
<?php

namespace App\Http\Middleware;

use Illuminate\Foundation\Http\Middleware\VerifyCsrfToken as Middleware;

class VerifyCsrfToken extends Middleware
{
    protected $except = [];
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Middleware/VerifyCsrfToken.php' => $middleware,
            'resources/views/form.blade.php' => '<form method="POST">@csrf</form>',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app', 'resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_fails_critical_with_wildcard_asterisk(): void
    {
        $middleware = <<<'PHP'
<?php

class VerifyCsrfToken
{
    protected $except = [
        '*',
    ];
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Middleware/VerifyCsrfToken.php' => $middleware,
            'resources/views/form.blade.php' => '<form method="POST">@csrf</form>',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app', 'resources']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('wildcard', $result);
        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertEquals(Severity::Critical, $issues[0]->severity);
        $this->assertSame(5, $issues[0]->location?->line);
    }

    public function test_fails_when_single_line_except_lists_wildcard(): void
    {
        $result = $this->analyzeCsrfMiddlewareExcept("['*']");

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('All routes excluded from CSRF protection with wildcard', $result->getIssues()[0]->message);
        $this->assertEquals(Severity::Critical, $result->getIssues()[0]->severity);
        $this->assertSame(7, $result->getIssues()[0]->location?->line);
    }

    public function test_fails_when_wildcard_is_not_the_first_except_entry_on_its_line(): void
    {
        $result = $this->analyzeCsrfMiddlewareExcept("[\n        'paddle/*', '/*',\n    ]");

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('All routes excluded from CSRF protection with wildcard', $result->getIssues()[0]->message);
        $this->assertSame('/*', $result->getIssues()[0]->metadata['exception']);
    }

    public function test_fails_broad_exception_that_shares_a_line_with_another_entry(): void
    {
        $result = $this->analyzeCsrfMiddlewareExcept("[\n        'stripe/*', 'reports/*',\n    ]");

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('Broad CSRF exception pattern: reports/*', $result->getIssues()[0]->message);
        $this->assertEquals(Severity::High, $result->getIssues()[0]->severity);
    }

    public function test_fails_when_wildcard_follows_a_long_except_list(): void
    {
        $entries = '';
        for ($i = 1; $i <= 25; $i++) {
            $entries .= "        'service/hook-{$i}',\n";
        }

        $result = $this->analyzeCsrfMiddlewareExcept("[\n{$entries}        '*',\n    ]");

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('All routes excluded from CSRF protection with wildcard', $result->getIssues()[0]->message);
        $this->assertSame(7, $result->getIssues()[0]->location?->line);
    }

    public function test_passes_when_except_wildcard_is_only_in_a_comment(): void
    {
        $result = $this->analyzeCsrfMiddlewareExcept("[\n        // '*',\n        'stripe/*',\n    ]");

        $this->assertPassed($result);
    }

    // ==================== Every-Route Wildcard Patterns (#570) ====================

    /**
     * @dataProvider everyRouteWildcardProvider
     */
    #[DataProvider('everyRouteWildcardProvider')]
    public function test_fails_critical_when_except_pattern_matches_every_route(string $pattern): void
    {
        $result = $this->analyzeCsrfMiddlewareExcept("['{$pattern}']");

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $issue = $result->getIssues()[0];
        $this->assertSame('All routes excluded from CSRF protection with wildcard', $issue->message);
        $this->assertEquals(Severity::Critical, $issue->severity);
        $this->assertSame($pattern, $issue->metadata['exception']);
    }

    /**
     * @dataProvider everyRouteWildcardProvider
     */
    #[DataProvider('everyRouteWildcardProvider')]
    public function test_fails_critical_when_bootstrap_except_pattern_matches_every_route(string $pattern): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->validateCsrfTokens(except: ['{$pattern}']);"
        );

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $issue = $result->getIssues()[0];
        $this->assertSame('All routes excluded from CSRF protection in bootstrap/app.php', $issue->message);
        $this->assertEquals(Severity::Critical, $issue->severity);
        $this->assertSame($pattern, $issue->metadata['exception']);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function everyRouteWildcardProvider(): array
    {
        return [
            'single wildcard' => ['*'],
            'slash wildcard' => ['/*'],
            'double wildcard' => ['**'],
            'slash double wildcard' => ['/**'],
            'wildcard slash wildcard' => ['*/*'],
            'wildcard slash double wildcard' => ['*/**'],
            'double slash wildcard' => ['//*'],
            'wildcard trailing slash' => ['*/'],
            'wildcard double slash wildcard' => ['*//*'],
            'two slashes between three wildcards' => ['*/*/*'],
        ];
    }

    /**
     * @dataProvider patternsNotMatchingEveryRequestProvider
     */
    #[DataProvider('patternsNotMatchingEveryRequestProvider')]
    public function test_does_not_grade_every_route_when_pattern_spares_some_requests(string $pattern): void
    {
        $kernel = $this->analyzeCsrfMiddlewareExcept("['{$pattern}']");
        $bootstrap = $this->analyzeBootstrapMiddleware("\$middleware->validateCsrfTokens(except: ['{$pattern}']);");

        foreach ([...$kernel->getIssues(), ...$bootstrap->getIssues()] as $issue) {
            $this->assertStringNotContainsString('All routes excluded', $issue->message);
            $this->assertNotEquals(Severity::Critical, $issue->severity);
        }
    }

    /**
     * @return array<string, array{string}>
     */
    public static function patternsNotMatchingEveryRequestProvider(): array
    {
        return [
            'three adjacent slashes' => ['*///*'],
            'two double slashes' => ['*//*//*'],
            'three slashes spare the root url' => ['*/*/*/*'],
        ];
    }

    public function test_bootstrap_reports_every_route_wildcards_once_and_still_grades_broad_patterns(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->validateCsrfTokens(except: ['**', 'reports/*', '*/*']);"
        );

        $this->assertFailed($result);
        $messages = array_map(fn ($issue) => $issue->message, $result->getIssues());
        $this->assertSame([
            'All routes excluded from CSRF protection in bootstrap/app.php',
            'Broad CSRF exception pattern in bootstrap/app.php: reports/*',
        ], $messages);
        $this->assertSame('**', $result->getIssues()[0]->metadata['exception']);
    }

    public function test_reports_duplicate_every_route_except_entries_once(): void
    {
        $result = $this->analyzeCsrfMiddlewareExcept("['*', '/*']");

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $issue = $result->getIssues()[0];
        $this->assertSame('All routes excluded from CSRF protection with wildcard', $issue->message);
        $this->assertEquals(Severity::Critical, $issue->severity);
        $this->assertSame('*', $issue->metadata['exception']);
    }

    public function test_reports_several_every_route_except_entries_once_naming_the_first(): void
    {
        $result = $this->analyzeCsrfMiddlewareExcept("['/*', '**', '*/*']");

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $issue = $result->getIssues()[0];
        $this->assertSame('All routes excluded from CSRF protection with wildcard', $issue->message);
        $this->assertEquals(Severity::Critical, $issue->severity);
        $this->assertSame('/*', $issue->metadata['exception']);
    }

    public function test_every_route_except_entry_still_grades_broad_patterns_beside_it(): void
    {
        $result = $this->analyzeCsrfMiddlewareExcept("['*', 'reports/*']");

        $this->assertFailed($result);
        $issues = $result->getIssues();
        $this->assertSame([
            'All routes excluded from CSRF protection with wildcard',
            'Broad CSRF exception pattern: reports/*',
        ], array_map(fn ($issue) => $issue->message, $issues));
        $this->assertEquals(Severity::Critical, $issues[0]->severity);
        $this->assertSame('*', $issues[0]->metadata['exception']);
        $this->assertEquals(Severity::High, $issues[1]->severity);
        $this->assertSame('reports/*', $issues[1]->metadata['exception']);
    }

    public function test_reports_duplicate_broad_except_entries_once(): void
    {
        $result = $this->analyzeCsrfMiddlewareExcept("['admin/*', 'admin/*']");

        $this->assertCount(1, $result->getIssues());
        $this->assertSame('Broad CSRF exception pattern: admin/*', $result->getIssues()[0]->message);
    }

    public function test_bootstrap_reports_duplicate_broad_except_entries_once(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->validateCsrfTokens(except: ['admin/*', 'admin/*']);"
        );

        $this->assertCount(1, $result->getIssues());
        $this->assertSame('Broad CSRF exception pattern in bootstrap/app.php: admin/*', $result->getIssues()[0]->message);
    }

    public function test_reads_except_inherited_from_a_parent_class_in_the_middleware_file(): void
    {
        $this->assertEveryRouteExceptFiresFor(<<<'PHP'
<?php

namespace App\Http\Middleware;

use Illuminate\Foundation\Http\Middleware\VerifyCsrfToken as Middleware;

abstract class BaseCsrf extends Middleware
{
    protected $except = ['*'];
}

class VerifyCsrfToken extends BaseCsrf
{
}
PHP);
    }

    public function test_reads_except_from_a_trait_in_the_middleware_file(): void
    {
        $this->assertEveryRouteExceptFiresFor(<<<'PHP'
<?php

namespace App\Http\Middleware;

use Illuminate\Foundation\Http\Middleware\VerifyCsrfToken as Middleware;

trait ExcludesEverything
{
    protected $except = ['*'];
}

class VerifyCsrfToken extends Middleware
{
    use ExcludesEverything;
}
PHP);
    }

    private function assertEveryRouteExceptFiresFor(string $middleware): void
    {
        $tempDir = $this->createTempDirectory([
            'app/Http/Middleware/VerifyCsrfToken.php' => $middleware,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('All routes excluded from CSRF protection with wildcard', $result->getIssues()[0]->message);
        $this->assertEquals(Severity::Critical, $result->getIssues()[0]->severity);
        $this->assertSame(9, $result->getIssues()[0]->location?->line);
    }

    /**
     * @dataProvider exceptPatternsNotMatchingEveryRouteProvider
     */
    #[DataProvider('exceptPatternsNotMatchingEveryRouteProvider')]
    public function test_keeps_grading_patterns_that_do_not_match_every_route(string $pattern, ?string $message): void
    {
        $kernel = $this->analyzeCsrfMiddlewareExcept("['{$pattern}']");
        $bootstrap = $this->analyzeBootstrapMiddleware("\$middleware->validateCsrfTokens(except: ['{$pattern}']);");

        if ($message === null) {
            $this->assertPassed($kernel);
            $this->assertPassed($bootstrap);

            return;
        }

        $this->assertCount(1, $kernel->getIssues());
        $this->assertSame(sprintf('Broad CSRF exception pattern: %s', $message), $kernel->getIssues()[0]->message);
        $this->assertEquals(Severity::High, $kernel->getIssues()[0]->severity);
        $this->assertCount(1, $bootstrap->getIssues());
        $this->assertSame(sprintf('Broad CSRF exception pattern in bootstrap/app.php: %s', $message), $bootstrap->getIssues()[0]->message);
        $this->assertEquals(Severity::High, $bootstrap->getIssues()[0]->severity);
    }

    /**
     * @return array<string, array{string, string|null}>
     */
    public static function exceptPatternsNotMatchingEveryRouteProvider(): array
    {
        return [
            'single-segment wildcard stays broad' => ['reports/*', 'reports/*'],
            'api wildcard stays allowed' => ['api/*', null],
            'specific path passes' => ['service/webhooks/receive', null],
            'bare slash is not a wildcard' => ['/', null],
            'full url with a real path keeps its grading' => ['https://example.com/webhooks/*', null],
            'full url host wildcard is not every route' => ['https://example.com/*', null],
            'trailing space wildcard stays broad' => ['* ', '* '],
            'space padded wildcard stays broad' => [' * ', ' * '],
        ];
    }

    private function analyzeCsrfMiddlewareExcept(string $except): ResultInterface
    {
        $middleware = <<<PHP
<?php

namespace App\\Http\\Middleware;

class VerifyCsrfToken
{
    protected \$except = {$except};
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Middleware/VerifyCsrfToken.php' => $middleware,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        return $analyzer->analyze();
    }

    public function test_fails_critical_with_wildcard_slash_asterisk(): void
    {
        $middleware = <<<'PHP'
<?php

class VerifyCsrfToken
{
    protected $except = [
        '/*',
    ];
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Middleware/VerifyCsrfToken.php' => $middleware,
            'resources/views/form.blade.php' => '<form method="POST">@csrf</form>',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app', 'resources']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('wildcard', $result);
        $issues = $result->getIssues();
        $this->assertCount(1, $issues);
        $this->assertEquals(Severity::Critical, $issues[0]->severity);
    }

    public function test_fails_with_broad_admin_wildcard(): void
    {
        $middleware = <<<'PHP'
<?php

class VerifyCsrfToken
{
    protected $except = [
        'admin/*',
    ];
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Middleware/VerifyCsrfToken.php' => $middleware,
            'resources/views/form.blade.php' => '<form method="POST">@csrf</form>',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app', 'resources']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('Broad CSRF exception', $result);
    }

    public function test_passes_with_api_wildcard_exception(): void
    {
        $middleware = <<<'PHP'
<?php

class VerifyCsrfToken
{
    protected $except = [
        'api/*',
    ];
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Middleware/VerifyCsrfToken.php' => $middleware,
            'resources/views/form.blade.php' => '<form method="POST">@csrf</form>',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app', 'resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_specific_route_exception(): void
    {
        $middleware = <<<'PHP'
<?php

class VerifyCsrfToken
{
    protected $except = [
        'webhooks/stripe',
        'webhooks/github',
    ];
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Middleware/VerifyCsrfToken.php' => $middleware,
            'resources/views/form.blade.php' => '<form method="POST">@csrf</form>',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app', 'resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_handles_multiple_exceptions_with_wildcards(): void
    {
        $middleware = <<<'PHP'
<?php

class VerifyCsrfToken
{
    protected $except = [
        'webhooks/stripe',
        'admin/*',
        'api/*',
    ];
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Middleware/VerifyCsrfToken.php' => $middleware,
            'resources/views/form.blade.php' => '<form method="POST">@csrf</form>',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app', 'resources']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues()); // Only admin/* should fail
        $this->assertHasIssueContaining('admin/*', $result);
    }

    public function test_passes_with_sanctum_api_exception(): void
    {
        $middleware = <<<'PHP'
<?php

class VerifyCsrfToken
{
    protected $except = [
        'api/sanctum/*',
    ];
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Middleware/VerifyCsrfToken.php' => $middleware,
            'resources/views/form.blade.php' => '<form method="POST">@csrf</form>',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app', 'resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_known_webhook_service_stripe(): void
    {
        $middleware = <<<'PHP'
<?php

class VerifyCsrfToken
{
    protected $except = [
        'stripe/*',
    ];
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Middleware/VerifyCsrfToken.php' => $middleware,
            'resources/views/form.blade.php' => '<form method="POST">@csrf</form>',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app', 'resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_known_webhook_service_mailgun(): void
    {
        $middleware = <<<'PHP'
<?php

class VerifyCsrfToken
{
    protected $except = [
        'mailgun/*',
        'mailslurp/*',
    ];
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Middleware/VerifyCsrfToken.php' => $middleware,
            'resources/views/form.blade.php' => '<form method="POST">@csrf</form>',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app', 'resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_with_multi_segment_pattern(): void
    {
        $middleware = <<<'PHP'
<?php

class VerifyCsrfToken
{
    protected $except = [
        '/clock/switch/*',
        'api/external/callback/*',
    ];
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Middleware/VerifyCsrfToken.php' => $middleware,
            'resources/views/form.blade.php' => '<form method="POST">@csrf</form>',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app', 'resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_fails_with_broad_dashboard_wildcard(): void
    {
        $middleware = <<<'PHP'
<?php

class VerifyCsrfToken
{
    protected $except = [
        'dashboard/*',
    ];
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Middleware/VerifyCsrfToken.php' => $middleware,
            'resources/views/form.blade.php' => '<form method="POST">@csrf</form>',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app', 'resources']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('Broad CSRF exception', $result);
        $this->assertHasIssueContaining('dashboard/*', $result);
    }

    // ==================== Middleware Registration Tests (4 tests) ====================

    public function test_passes_when_verify_csrf_token_registered(): void
    {
        $kernel = <<<'PHP'
<?php

namespace App\Http;

use App\Http\Middleware\VerifyCsrfToken;

class Kernel
{
    protected $middlewareGroups = [
        'web' => [
            VerifyCsrfToken::class,
        ],
    ];
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Kernel.php' => $kernel,
            'resources/views/form.blade.php' => '<form method="POST">@csrf</form>',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app', 'resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_fails_when_verify_csrf_token_commented_out(): void
    {
        $kernel = <<<'PHP'
<?php

namespace App\Http;

class Kernel
{
    protected $middlewareGroups = [
        'web' => [
            // \App\Http\Middleware\VerifyCsrfToken::class,
        ],
    ];
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Kernel.php' => $kernel,
            'resources/views/form.blade.php' => '<form method="POST">@csrf</form>',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app', 'resources']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('commented out', $result);
    }

    public function test_checks_bootstrap_app_for_laravel_11(): void
    {
        $bootstrap = <<<'PHP'
<?php

use Illuminate\Foundation\Application;

return Application::configure(basePath: dirname(__DIR__))
    ->withMiddleware(function ($middleware) {
        // No CSRF middleware configured
    })
    ->create();
PHP;

        $tempDir = $this->createTempDirectory([
            'bootstrap/app.php' => $bootstrap,
            'resources/views/form.blade.php' => '<form method="POST">@csrf</form>',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['bootstrap', 'resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_when_with_middleware_only_decorates_web_group(): void
    {
        $bootstrap = <<<'PHP'
<?php

use Illuminate\Foundation\Application;
use Illuminate\Foundation\Configuration\Middleware;

return Application::configure(basePath: dirname(__DIR__))
    ->withMiddleware(function (Middleware $middleware): void {
        if (env('CACHE_STORE', 'database') === 'redis') {
            $middleware->throttleWithRedis();
        }

        $middleware->web(append: [
            \App\Http\Middleware\HandleInertiaRequests::class,
            \Illuminate\Http\Middleware\AddLinkHeadersForPreloadedAssets::class,
        ]);

        $middleware->alias([
            'api.token' => \App\Http\Middleware\ValidateApiToken::class,
        ]);
    })
    ->create();
PHP;

        $tempDir = $this->createTempDirectory([
            'bootstrap/app.php' => $bootstrap,
            'resources/views/form.blade.php' => '<form method="POST">@csrf</form>',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['bootstrap', 'resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_when_global_stack_customised_without_csrf_middleware(): void
    {
        // use() replaces the global stack; CSRF belongs to the web group, which use() does not touch
        $bootstrap = <<<'PHP'
<?php

use Illuminate\Foundation\Application;

return Application::configure(basePath: dirname(__DIR__))
    ->withMiddleware(function ($middleware) {
        $middleware->use([
            \Illuminate\Foundation\Http\Middleware\InvokeDeferredCallbacks::class,
            \Illuminate\Http\Middleware\TrustProxies::class,
            \Illuminate\Http\Middleware\HandleCors::class,
            \Illuminate\Foundation\Http\Middleware\PreventRequestsDuringMaintenance::class,
            \Illuminate\Http\Middleware\ValidatePostSize::class,
            \Illuminate\Foundation\Http\Middleware\TrimStrings::class,
            \Illuminate\Foundation\Http\Middleware\ConvertEmptyStringsToNull::class,
        ]);
    })
    ->create();
PHP;

        $tempDir = $this->createTempDirectory([
            'bootstrap/app.php' => $bootstrap,
            'resources/views/form.blade.php' => '<form method="POST">@csrf</form>',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['bootstrap', 'resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_fails_when_csrf_removed_from_web_group(): void
    {
        $this->skipUnlessDefaultWebGroupOf(12);

        $bootstrap = <<<'PHP'
<?php

use Illuminate\Foundation\Application;

return Application::configure(basePath: dirname(__DIR__))
    ->withMiddleware(function ($middleware) {
        $middleware->web(remove: [
            \Illuminate\Foundation\Http\Middleware\ValidateCsrfToken::class,
        ]);
    })
    ->create();
PHP;

        $tempDir = $this->createTempDirectory([
            'bootstrap/app.php' => $bootstrap,
            'resources/views/form.blade.php' => '<form method="POST">@csrf</form>',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['bootstrap', 'resources']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('ValidateCsrfToken removed from web middleware group', $result);
        $issues = $result->getIssues();
        $this->assertEquals(Severity::Critical, $issues[0]->severity);
    }

    public function test_passes_when_csrf_middleware_removed_from_global_stack(): void
    {
        // remove() edits the global stack only; CSRF middleware is in the web group, which it does not touch
        $bootstrap = <<<'PHP'
<?php

use Illuminate\Foundation\Application;

return Application::configure(basePath: dirname(__DIR__))
    ->withMiddleware(function ($middleware) {
        $middleware->remove(\Illuminate\Foundation\Http\Middleware\ValidateCsrfToken::class);
        $middleware->remove([\Illuminate\Foundation\Http\Middleware\PreventRequestForgery::class]);
    })
    ->create();
PHP;

        $tempDir = $this->createTempDirectory([
            'bootstrap/app.php' => $bootstrap,
            'resources/views/form.blade.php' => '<form method="POST">@csrf</form>',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['bootstrap', 'resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_fails_when_validate_csrf_tokens_excludes_all_with_wildcard(): void
    {
        $bootstrap = <<<'PHP'
<?php

use Illuminate\Foundation\Application;

return Application::configure(basePath: dirname(__DIR__))
    ->withMiddleware(function ($middleware) {
        $middleware->validateCsrfTokens(except: ['*']);
    })
    ->create();
PHP;

        $tempDir = $this->createTempDirectory([
            'bootstrap/app.php' => $bootstrap,
            'resources/views/form.blade.php' => '<form method="POST">@csrf</form>',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['bootstrap', 'resources']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('All routes excluded from CSRF protection', $result);
        $issues = $result->getIssues();
        $this->assertEquals(Severity::Critical, $issues[0]->severity);
    }

    public function test_passes_validate_csrf_tokens_with_known_webhook(): void
    {
        $bootstrap = <<<'PHP'
<?php

use Illuminate\Foundation\Application;

return Application::configure(basePath: dirname(__DIR__))
    ->withMiddleware(function ($middleware) {
        $middleware->validateCsrfTokens(except: [
            'stripe/*',
            'mailgun/*',
        ]);
    })
    ->create();
PHP;

        $tempDir = $this->createTempDirectory([
            'bootstrap/app.php' => $bootstrap,
            'resources/views/form.blade.php' => '<form method="POST">@csrf</form>',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['bootstrap', 'resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_passes_validate_csrf_tokens_with_multi_segment_pattern(): void
    {
        $bootstrap = <<<'PHP'
<?php

use Illuminate\Foundation\Application;

return Application::configure(basePath: dirname(__DIR__))
    ->withMiddleware(function ($middleware) {
        $middleware->validateCsrfTokens(except: [
            'api/webhooks/stripe',
            '/clock/switch/*',
        ]);
    })
    ->create();
PHP;

        $tempDir = $this->createTempDirectory([
            'bootstrap/app.php' => $bootstrap,
            'resources/views/form.blade.php' => '<form method="POST">@csrf</form>',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['bootstrap', 'resources']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_fails_validate_csrf_tokens_with_broad_exception(): void
    {
        $bootstrap = <<<'PHP'
<?php

use Illuminate\Foundation\Application;

return Application::configure(basePath: dirname(__DIR__))
    ->withMiddleware(function ($middleware) {
        $middleware->validateCsrfTokens(except: [
            'admin/*',
            'dashboard/*',
        ]);
    })
    ->create();
PHP;

        $tempDir = $this->createTempDirectory([
            'bootstrap/app.php' => $bootstrap,
            'resources/views/form.blade.php' => '<form method="POST">@csrf</form>',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['bootstrap', 'resources']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('Broad CSRF exception pattern in bootstrap/app.php', $result);
        $this->assertCount(2, $result->getIssues()); // Both admin/* and dashboard/*
    }

    // ==================== Laravel 13 PreventRequestForgery Tests ====================

    public function test_fails_when_prevent_request_forgery_excludes_all_with_wildcard(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->preventRequestForgery(except: ['*'], originOnly: true);"
        );

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertHasIssueContaining('All routes excluded from CSRF protection in bootstrap/app.php', $result);
        $this->assertEquals(Severity::Critical, $result->getIssues()[0]->severity);
    }

    public function test_fails_prevent_request_forgery_with_broad_exception(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->preventRequestForgery(except: [\n            'admin/*',\n            'stripe/*',\n        ]);"
        );

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertHasIssueContaining('Broad CSRF exception pattern in bootstrap/app.php: admin/*', $result);
        $this->assertEquals(Severity::High, $result->getIssues()[0]->severity);
    }

    public function test_passes_prevent_request_forgery_with_specific_exceptions(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->preventRequestForgery(except: ['stripe/*', 'service/hooks/*']);"
        );

        $this->assertPassed($result);
    }

    public function test_fails_when_prevent_request_forgery_removed_from_web_group(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->web(remove: [\n            \\Illuminate\\Foundation\\Http\\Middleware\\PreventRequestForgery::class,\n        ]);",
            13
        );

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertHasIssueContaining('PreventRequestForgery removed from web middleware group', $result);
        $this->assertEquals(Severity::Critical, $result->getIssues()[0]->severity);
    }

    public function test_passes_when_prevent_request_forgery_registered_in_kernel(): void
    {
        $result = $this->analyzeKernelWebGroup('\Illuminate\Foundation\Http\Middleware\PreventRequestForgery::class,');

        $this->assertPassed($result);
    }

    public function test_fails_when_prevent_request_forgery_commented_out_in_kernel(): void
    {
        $result = $this->analyzeKernelWebGroup('// \Illuminate\Foundation\Http\Middleware\PreventRequestForgery::class,');

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertHasIssueContaining('PreventRequestForgery middleware is commented out', $result);
        $this->assertEquals(Severity::Critical, $result->getIssues()[0]->severity);
    }

    public function test_prevent_request_forgery_findings_report_laravel_13(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->preventRequestForgery(except: ['*']);"
        );

        $this->assertFailed($result);
        $this->assertSame('13+', $result->getIssues()[0]->metadata['laravel_version']);
    }

    public function test_validate_csrf_token_findings_report_laravel_11(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->validateCsrfTokens(except: ['*']);"
        );

        $this->assertFailed($result);
        $this->assertSame('11+', $result->getIssues()[0]->metadata['laravel_version']);
    }

    public function test_fails_when_prevent_request_forgery_subclass_excludes_all_routes(): void
    {
        $middleware = <<<'PHP'
<?php

namespace App\Http\Middleware;

use Illuminate\Foundation\Http\Middleware\PreventRequestForgery as Middleware;

class PreventRequestForgery extends Middleware
{
    protected $except = [
        '*',
    ];
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Middleware/PreventRequestForgery.php' => $middleware,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertHasIssueContaining('All routes excluded from CSRF protection with wildcard', $result);
        $this->assertSame('PreventRequestForgery.php', $result->getIssues()[0]->metadata['file']);
    }

    public function test_fails_when_web_group_redefined_without_csrf_middleware(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->group('web', [\n            \\Illuminate\\Cookie\\Middleware\\EncryptCookies::class,\n            \\Illuminate\\Session\\Middleware\\StartSession::class,\n            \\Illuminate\\Routing\\Middleware\\SubstituteBindings::class,\n        ]);"
        );

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertHasIssueContaining('web middleware group redefined without CSRF middleware', $result);
        $this->assertEquals(Severity::High, $result->getIssues()[0]->severity);
    }

    public function test_passes_when_web_group_redefined_with_csrf_middleware(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->group('web', [\n            \\Illuminate\\Session\\Middleware\\StartSession::class,\n            \\App\\Http\\Middleware\\VerifyCsrfToken::class,\n        ]);"
        );

        $this->assertPassed($result);
    }

    public function test_passes_when_api_group_redefined_without_csrf_middleware(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->group('api', [\\Illuminate\\Routing\\Middleware\\SubstituteBindings::class]);"
        );

        $this->assertPassed($result);
    }

    public function test_fails_when_web_replace_swaps_out_csrf_middleware(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->web(append: [\n            \\App\\Http\\Middleware\\HandleInertiaRequests::class,\n        ], replace: [\n            \\Illuminate\\Foundation\\Http\\Middleware\\PreventRequestForgery::class => \\App\\Http\\Middleware\\NoopMiddleware::class,\n        ]);",
            13
        );

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertHasIssueContaining('PreventRequestForgery replaced in web middleware group', $result);
        $this->assertSame('13+', $result->getIssues()[0]->metadata['laravel_version']);
    }

    public function test_passes_when_web_replace_swaps_in_csrf_subclass(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->web(replace: [\n            \\Illuminate\\Foundation\\Http\\Middleware\\ValidateCsrfToken::class => \\App\\Http\\Middleware\\VerifyCsrfToken::class,\n        ]);"
        );

        $this->assertPassed($result);
    }

    public function test_fails_when_replace_in_group_swaps_out_csrf_middleware(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->replaceInGroup('web', \\Illuminate\\Foundation\\Http\\Middleware\\ValidateCsrfToken::class, \\App\\Http\\Middleware\\NoopMiddleware::class);",
            12
        );

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertHasIssueContaining('ValidateCsrfToken replaced in web middleware group', $result);
    }

    public function test_fails_when_csrf_middleware_removed_from_web_group_by_name(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->removeFromGroup('web', [\n            \\Illuminate\\Foundation\\Http\\Middleware\\PreventRequestForgery::class,\n        ]);",
            13
        );

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertHasIssueContaining('PreventRequestForgery removed from web middleware group', $result);
        $this->assertEquals(Severity::Critical, $result->getIssues()[0]->severity);
    }

    // ==================== bootstrap/app.php Read Through the AST (#540) ====================

    public function test_fails_when_wildcard_is_not_the_first_except_entry(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->preventRequestForgery(except: [\n            'paddle/*',\n            '*',\n        ]);"
        );

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $issue = $result->getIssues()[0];
        $this->assertSame('All routes excluded from CSRF protection in bootstrap/app.php', $issue->message);
        $this->assertEquals(Severity::Critical, $issue->severity);
        $this->assertSame(7, $issue->location?->line);
        $this->assertSame('*', $issue->metadata['exception']);
    }

    public function test_fails_when_except_lists_slash_wildcard(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->validateCsrfTokens(except: ['/*']);"
        );

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('All routes excluded from CSRF protection in bootstrap/app.php', $result->getIssues()[0]->message);
        $this->assertSame('/*', $result->getIssues()[0]->metadata['exception']);
    }

    public function test_fails_when_except_is_not_the_first_named_argument(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->preventRequestForgery(originOnly: true, except: ['*']);"
        );

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('All routes excluded from CSRF protection in bootstrap/app.php', $result->getIssues()[0]->message);
        $this->assertSame('13+', $result->getIssues()[0]->metadata['laravel_version']);
    }

    public function test_fails_broad_exception_when_except_is_not_the_first_named_argument(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->preventRequestForgery(allowSameSite: true, except: ['reports/*']);"
        );

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('Broad CSRF exception pattern in bootstrap/app.php: reports/*', $result->getIssues()[0]->message);
        $this->assertEquals(Severity::High, $result->getIssues()[0]->severity);
    }

    public function test_fails_when_except_is_passed_positionally(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->validateCsrfTokens(['*']);"
        );

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('All routes excluded from CSRF protection in bootstrap/app.php', $result->getIssues()[0]->message);
    }

    public function test_passes_when_except_is_not_a_literal_list(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->validateCsrfTokens(except: config('csrf.except'));"
        );

        $this->assertPassed($result);
    }

    public function test_single_line_wildcard_keeps_its_line(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->alias([]);\n        \$middleware->validateCsrfTokens(except: ['*']);"
        );

        $this->assertFailed($result);
        $this->assertSame(8, $result->getIssues()[0]->location?->line);
    }

    public function test_passes_when_kernel_comment_names_csrf_middleware_in_prose(): void
    {
        $result = $this->analyzeKernelWebGroup(
            "// ValidateCsrfToken extends PreventRequestForgery since Laravel 13\n            \\App\\Http\\Middleware\\VerifyCsrfToken::class,"
        );

        $this->assertPassed($result);
    }

    public function test_fails_not_registered_when_only_a_kernel_comment_names_csrf_middleware(): void
    {
        $result = $this->analyzeKernelWebGroup('// VerifyCsrfToken now lives in the shared web stack');

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('CSRF middleware is not registered in HTTP Kernel', $result->getIssues()[0]->message);
    }

    public function test_fails_when_kernel_entry_is_commented_out_as_a_string(): void
    {
        $result = $this->analyzeKernelWebGroup("// 'App\\Http\\Middleware\\VerifyCsrfToken',");

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('VerifyCsrfToken middleware is commented out', $result->getIssues()[0]->message);
    }

    public function test_passes_when_kernel_comments_out_csrf_in_priority_but_web_group_registers_it(): void
    {
        $result = $this->analyzeKernel(<<<'PHP'
    protected $middlewareGroups = [
        'web' => [
            \App\Http\Middleware\VerifyCsrfToken::class,
        ],
    ];

    protected $middlewarePriority = [
        // \App\Http\Middleware\VerifyCsrfToken::class,
    ];
PHP);

        $this->assertPassed($result);
    }

    public function test_passes_when_kernel_comments_out_csrf_in_web_group_but_global_stack_registers_it(): void
    {
        $result = $this->analyzeKernel(<<<'PHP'
    protected $middleware = [
        \App\Http\Middleware\VerifyCsrfToken::class,
    ];

    protected $middlewareGroups = [
        'web' => [
            // \App\Http\Middleware\VerifyCsrfToken::class,
        ],
    ];
PHP);

        $this->assertPassed($result);
    }

    public function test_passes_when_kernel_web_group_comments_out_one_csrf_name_and_registers_another(): void
    {
        $result = $this->analyzeKernel(<<<'PHP'
    protected $middlewareGroups = [
        'web' => [
            // \App\Http\Middleware\VerifyCsrfToken::class,
            \Illuminate\Foundation\Http\Middleware\ValidateCsrfToken::class,
        ],
    ];
PHP);

        $this->assertPassed($result);
    }

    public function test_passes_when_kernel_web_group_registers_csrf_through_an_aliased_import(): void
    {
        $result = $this->analyzeKernel(<<<'PHP'
    protected $middlewareGroups = [
        'web' => [
            Csrf::class,
        ],
    ];

    protected $middlewarePriority = [
        // \App\Http\Middleware\VerifyCsrfToken::class,
    ];
PHP, 'use App\Http\Middleware\VerifyCsrfToken as Csrf;');

        $this->assertPassed($result);
    }

    public function test_passes_when_kernel_web_group_registers_csrf_through_an_alias(): void
    {
        $result = $this->analyzeKernel(<<<'PHP'
    protected $middlewareGroups = [
        'web' => [
            'csrf',
        ],
    ];

    protected $middlewareAliases = [
        'csrf' => \App\Http\Middleware\VerifyCsrfToken::class,
    ];

    protected $middlewarePriority = [
        // \App\Http\Middleware\VerifyCsrfToken::class,
    ];
PHP);

        $this->assertPassed($result);
    }

    public function test_passes_when_kernel_web_group_registers_csrf_through_a_route_middleware_alias_with_parameters(): void
    {
        $result = $this->analyzeKernel(<<<'PHP'
    protected $middlewareGroups = [
        'web' => [
            'csrf:strict',
        ],
    ];

    protected $routeMiddleware = [
        'csrf' => \App\Http\Middleware\VerifyCsrfToken::class,
    ];

    protected $middlewarePriority = [
        // \App\Http\Middleware\VerifyCsrfToken::class,
    ];
PHP);

        $this->assertPassed($result);
    }

    public function test_passes_when_kernel_web_group_registers_csrf_through_a_nested_group(): void
    {
        $result = $this->analyzeKernel(<<<'PHP'
    protected $middlewareGroups = [
        'web' => [
            'csrf-stack',
        ],
        'csrf-stack' => [
            \App\Http\Middleware\VerifyCsrfToken::class,
        ],
    ];

    protected $middlewarePriority = [
        // \App\Http\Middleware\VerifyCsrfToken::class,
    ];
PHP);

        $this->assertPassed($result);
    }

    public function test_fails_when_kernel_web_group_alias_names_no_csrf_middleware(): void
    {
        $result = $this->analyzeKernel(<<<'PHP'
    protected $middlewareGroups = [
        'web' => [
            'csrf',
            'loop',
            // \App\Http\Middleware\VerifyCsrfToken::class,
        ],
        'loop' => [
            'loop',
        ],
    ];

    protected $middlewareAliases = [
        'csrf' => \App\Http\Middleware\EncryptCookies::class,
        'loop' => \App\Http\Middleware\VerifyCsrfToken::class,
    ];
PHP);

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('VerifyCsrfToken middleware is commented out', $result->getIssues()[0]->message);
    }

    public function test_fails_when_kernel_alias_named_after_csrf_middleware_resolves_elsewhere(): void
    {
        $result = $this->analyzeKernel(<<<'PHP'
    protected $middlewareGroups = [
        'web' => [
            'VerifyCsrfToken',
            // \App\Http\Middleware\VerifyCsrfToken::class,
        ],
    ];

    protected $middlewareAliases = [
        'VerifyCsrfToken' => \App\Http\Middleware\EncryptCookies::class,
    ];
PHP);

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('VerifyCsrfToken middleware is commented out', $result->getIssues()[0]->message);
    }

    public function test_fails_when_kernel_global_stack_names_csrf_only_through_an_alias(): void
    {
        $result = $this->analyzeKernel(<<<'PHP'
    protected $middleware = [
        'csrf',
    ];

    protected $middlewareGroups = [
        'web' => [
            // \App\Http\Middleware\VerifyCsrfToken::class,
        ],
    ];

    protected $middlewareAliases = [
        'csrf' => \App\Http\Middleware\VerifyCsrfToken::class,
    ];
PHP);

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('VerifyCsrfToken middleware is commented out', $result->getIssues()[0]->message);
    }

    public function test_fails_when_kernel_middleware_aliases_override_a_csrf_route_middleware_alias(): void
    {
        $result = $this->analyzeKernel(<<<'PHP'
    protected $middlewareGroups = [
        'web' => [
            'csrf',
            // \App\Http\Middleware\VerifyCsrfToken::class,
        ],
    ];

    protected $middlewareAliases = [
        'csrf' => \App\Http\Middleware\EncryptCookies::class,
    ];

    protected $routeMiddleware = [
        'csrf' => \App\Http\Middleware\VerifyCsrfToken::class,
    ];
PHP);

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('VerifyCsrfToken middleware is commented out', $result->getIssues()[0]->message);
    }

    public function test_keeps_commented_out_finding_when_kernel_web_group_lists_csrf_in_other_case(): void
    {
        $result = $this->analyzeKernel(<<<'PHP'
    protected $middlewareGroups = [
        'web' => [
            \App\Http\Middleware\verifycsrftoken::class,
        ],
    ];

    protected $middlewarePriority = [
        // \App\Http\Middleware\VerifyCsrfToken::class,
    ];
PHP);

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('VerifyCsrfToken middleware is commented out', $result->getIssues()[0]->message);
    }

    public function test_fails_when_another_class_in_the_kernel_file_lists_csrf_middleware(): void
    {
        $result = $this->analyzeKernel(<<<'PHP'
    protected $middlewareGroups = [
        'web' => [
            // \App\Http\Middleware\VerifyCsrfToken::class,
        ],
    ];
}

class LegacyKernel
{
    protected $middlewareGroups = [
        'web' => [
            \App\Http\Middleware\VerifyCsrfToken::class,
        ],
    ];
PHP);

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('VerifyCsrfToken middleware is commented out', $result->getIssues()[0]->message);
    }

    public function test_fails_when_kernel_web_group_lists_a_class_whose_name_only_contains_csrf_middleware(): void
    {
        $result = $this->analyzeKernel(<<<'PHP'
    protected $middlewareGroups = [
        'web' => [
            \App\Http\Middleware\SkipVerifyCsrfTokenForWebhooks::class,
            // \App\Http\Middleware\VerifyCsrfToken::class,
        ],
    ];
PHP);

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('VerifyCsrfToken middleware is commented out', $result->getIssues()[0]->message);
    }

    public function test_fails_when_only_an_anonymous_class_in_the_kernel_file_lists_csrf_middleware(): void
    {
        $result = $this->analyzeKernel(<<<'PHP'
    protected $middlewareGroups = [
        'web' => [
            // \App\Http\Middleware\VerifyCsrfToken::class,
        ],
    ];

    public function fake(): object
    {
        return new class
        {
            protected $middleware = [
                \App\Http\Middleware\VerifyCsrfToken::class,
            ];
        };
    }
PHP);

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('VerifyCsrfToken middleware is commented out', $result->getIssues()[0]->message);
    }

    public function test_fails_when_kernel_comments_out_csrf_in_web_group_and_only_priority_lists_it(): void
    {
        $result = $this->analyzeKernel(<<<'PHP'
    protected $middlewareGroups = [
        'web' => [
            // \App\Http\Middleware\VerifyCsrfToken::class,
        ],
    ];

    protected $middlewarePriority = [
        \App\Http\Middleware\VerifyCsrfToken::class,
    ];
PHP);

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('VerifyCsrfToken middleware is commented out', $result->getIssues()[0]->message);
        $this->assertSame(Severity::Critical, $result->getIssues()[0]->severity);
    }

    public function test_fails_when_kernel_comments_out_csrf_in_web_group_and_only_an_alias_names_it(): void
    {
        $result = $this->analyzeKernel(<<<'PHP'
    protected $middlewareGroups = [
        'web' => [
            // \App\Http\Middleware\VerifyCsrfToken::class,
        ],
    ];

    protected $middlewareAliases = [
        'csrf' => \App\Http\Middleware\VerifyCsrfToken::class,
    ];
PHP);

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('VerifyCsrfToken middleware is commented out', $result->getIssues()[0]->message);
    }

    public function test_fails_when_kernel_comments_out_csrf_in_web_group_and_only_api_group_lists_it(): void
    {
        $result = $this->analyzeKernel(<<<'PHP'
    protected $middlewareGroups = [
        'web' => [
            // \App\Http\Middleware\VerifyCsrfToken::class,
        ],
        'api' => [
            \App\Http\Middleware\VerifyCsrfToken::class,
        ],
    ];
PHP);

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('VerifyCsrfToken middleware is commented out', $result->getIssues()[0]->message);
    }

    public function test_fails_when_kernel_web_group_cannot_be_read_and_csrf_is_commented_out(): void
    {
        $result = $this->analyzeKernel(<<<'PHP'
    protected $middlewareGroups = [
        'web' => [
            ...self::SHARED,
            // \App\Http\Middleware\VerifyCsrfToken::class,
        ],
    ];
PHP);

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('VerifyCsrfToken middleware is commented out', $result->getIssues()[0]->message);
    }

    /**
     * @dataProvider kernelsNamingCsrfOutsideWebRoutesProvider
     */
    #[DataProvider('kernelsNamingCsrfOutsideWebRoutesProvider')]
    public function test_fails_not_registered_when_kernel_names_csrf_only_outside_web_routes(string $properties, string $import): void
    {
        $result = $this->analyzeKernel($properties, $import);

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('CSRF middleware is not registered in HTTP Kernel', $result->getIssues()[0]->message);
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function kernelsNamingCsrfOutsideWebRoutesProvider(): array
    {
        $web = <<<'PHP'
    protected $middlewareGroups = [
        'web' => [
            \Illuminate\Session\Middleware\StartSession::class,
        ],
    ];
PHP;

        return [
            'priority only' => [$web.<<<'PHP'

    protected $middlewarePriority = [
        \App\Http\Middleware\VerifyCsrfToken::class,
    ];
PHP, ''],
            'import only' => [$web, 'use App\Http\Middleware\VerifyCsrfToken;'],
            'no web group' => [<<<'PHP'
    protected $middlewareGroups = [
        'api' => [
            \Illuminate\Session\Middleware\StartSession::class,
        ],
    ];

    protected $middlewarePriority = [
        \App\Http\Middleware\VerifyCsrfToken::class,
    ];
PHP, ''],
            'unreadable web group naming no csrf' => [<<<'PHP'
    private const SHARED = [
        \Illuminate\Session\Middleware\StartSession::class,
    ];

    protected $middlewareGroups = [
        'web' => self::SHARED,
    ];
PHP, ''],
        ];
    }

    /**
     * @dataProvider kernelsDefiningCsrfOutsideTheWebGroupProvider
     */
    #[DataProvider('kernelsDefiningCsrfOutsideTheWebGroupProvider')]
    public function test_passes_when_kernel_defines_csrf_middleware_outside_the_web_group(string $properties): void
    {
        $this->assertPassed($this->analyzeKernel($properties));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function kernelsDefiningCsrfOutsideTheWebGroupProvider(): array
    {
        $web = <<<'PHP'
    protected $middlewareGroups = [
        'web' => [
            \Illuminate\Session\Middleware\StartSession::class,
        ],
    ];
PHP;

        return [
            'alias' => [$web.<<<'PHP'

    protected $middlewareAliases = [
        'csrf' => \App\Http\Middleware\VerifyCsrfToken::class,
    ];
PHP],
            'route middleware alias' => [$web.<<<'PHP'

    protected $routeMiddleware = [
        'csrf' => \App\Http\Middleware\VerifyCsrfToken::class,
    ];
PHP],
            'api group' => [<<<'PHP'
    protected $middlewareGroups = [
        'web' => [
            \Illuminate\Session\Middleware\StartSession::class,
        ],
        'api' => [
            \App\Http\Middleware\VerifyCsrfToken::class,
        ],
    ];
PHP],
            'group without a web group' => [<<<'PHP'
    protected $middlewareGroups = [
        'forms' => [
            \App\Http\Middleware\VerifyCsrfToken::class,
        ],
    ];
PHP],
        ];
    }

    /**
     * @dataProvider kernelsRunningCsrfOnWebRoutesProvider
     */
    #[DataProvider('kernelsRunningCsrfOnWebRoutesProvider')]
    public function test_passes_when_kernel_runs_csrf_on_web_routes(string $properties): void
    {
        $this->assertPassed($this->analyzeKernel($properties));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function kernelsRunningCsrfOnWebRoutesProvider(): array
    {
        return [
            'web group' => [<<<'PHP'
    protected $middlewareGroups = [
        'web' => [
            \Illuminate\Session\Middleware\StartSession::class,
            \App\Http\Middleware\VerifyCsrfToken::class,
        ],
    ];
PHP],
            'nested group' => [<<<'PHP'
    protected $middlewareGroups = [
        'web' => [
            'session-stack',
        ],
        'session-stack' => [
            \App\Http\Middleware\VerifyCsrfToken::class,
        ],
    ];
PHP],
            'alias in web group' => [<<<'PHP'
    protected $middlewareGroups = [
        'web' => [
            'csrf',
        ],
    ];

    protected $middlewareAliases = [
        'csrf' => \App\Http\Middleware\VerifyCsrfToken::class,
    ];
PHP],
            'global stack' => [<<<'PHP'
    protected $middleware = [
        \App\Http\Middleware\VerifyCsrfToken::class,
    ];

    protected $middlewareGroups = [
        'web' => [
            \Illuminate\Session\Middleware\StartSession::class,
        ],
    ];
PHP],
            'web group from a constant' => [<<<'PHP'
    private const WEB = [
        \App\Http\Middleware\VerifyCsrfToken::class,
    ];

    protected $middlewareGroups = [
        'web' => self::WEB,
    ];
PHP],
            'web group from a ternary on constants' => [<<<'PHP'
    private const STRICT = true;

    private const SHARED = [
        \App\Http\Middleware\VerifyCsrfToken::class,
    ];

    protected $middlewareGroups = [
        'web' => self::STRICT ? self::SHARED : [],
    ];
PHP],
            'groups from a constant' => [<<<'PHP'
    private const GROUPS = [
        'web' => [
            \App\Http\Middleware\VerifyCsrfToken::class,
        ],
    ];

    protected $middlewareGroups = self::GROUPS;
PHP],
            'aliases from a constant' => [<<<'PHP'
    private const ALIASES = [
        'csrf' => \App\Http\Middleware\VerifyCsrfToken::class,
    ];

    protected $middlewareGroups = [
        'web' => [
            'csrf',
        ],
    ];

    protected $middlewareAliases = self::ALIASES;
PHP],
            'global stack from a constant' => [<<<'PHP'
    private const GLOBAL = [
        \App\Http\Middleware\VerifyCsrfToken::class,
    ];

    protected $middleware = self::GLOBAL;

    protected $middlewareGroups = [
        'web' => [
            \Illuminate\Session\Middleware\StartSession::class,
        ],
    ];
PHP],
            'unparseable kernel' => [<<<'PHP'
    protected $middlewareGroups = [
        'web' => [
            \App\Http\Middleware\VerifyCsrfToken::class,
        ],
    ]
PHP],
        ];
    }

    /**
     * @dataProvider kernelsWithUnreadablePartsBesideCsrfOnWebRoutesProvider
     */
    #[DataProvider('kernelsWithUnreadablePartsBesideCsrfOnWebRoutesProvider')]
    public function test_skips_commented_out_entry_when_web_runs_csrf_beside_an_unreadable_kernel_part(string $properties): void
    {
        $this->assertPassed($this->analyzeKernel($properties));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function kernelsWithUnreadablePartsBesideCsrfOnWebRoutesProvider(): array
    {
        return [
            'constant group key' => [<<<'PHP'
    const API = 'api';

    protected $middlewareGroups = [
        'web' => [\App\Http\Middleware\VerifyCsrfToken::class],
        self::API => [
            // \App\Http\Middleware\VerifyCsrfToken::class,
        ],
    ];
PHP],
            'spread beside the web group' => [<<<'PHP'
    private const EXTRA = [
        'api' => [],
    ];

    protected $middlewareGroups = [
        'web' => [\App\Http\Middleware\VerifyCsrfToken::class],
        ...self::EXTRA,
        'admin' => [
            // \App\Http\Middleware\VerifyCsrfToken::class,
        ],
    ];
PHP],
            'alias map with an unkeyed entry' => [<<<'PHP'
    private const MORE = [
        'auth' => \App\Http\Middleware\Authenticate::class,
    ];

    protected $middlewareGroups = [
        'web' => ['csrf'],
        'admin' => [
            // \App\Http\Middleware\VerifyCsrfToken::class,
        ],
    ];

    protected $middlewareAliases = [
        'csrf' => \App\Http\Middleware\VerifyCsrfToken::class,
        ...self::MORE,
    ];
PHP],
            'route middleware from a constant' => [<<<'PHP'
    private const R = [];

    protected $middlewareGroups = [
        'web' => ['csrf'],
        'admin' => [
            // \App\Http\Middleware\VerifyCsrfToken::class,
        ],
    ];

    protected $middlewareAliases = [
        'csrf' => \App\Http\Middleware\VerifyCsrfToken::class,
    ];

    protected $routeMiddleware = self::R;
PHP],
        ];
    }

    /**
     * @dataProvider csrfLookalikeWebGroupEntriesProvider
     */
    #[DataProvider('csrfLookalikeWebGroupEntriesProvider')]
    public function test_passes_when_web_group_lists_a_class_named_like_csrf_middleware(string $entry, string $import): void
    {
        $this->assertPassed($this->analyzeKernel(<<<PHP
    protected \$middlewareGroups = [
        'web' => [
            {$entry}
        ],
    ];
PHP, $import));
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function csrfLookalikeWebGroupEntriesProvider(): array
    {
        return [
            'prefixed name' => ['\App\Http\Middleware\CustomVerifyCsrfToken::class,', ''],
            'suffixed name' => ['\App\Http\Middleware\VerifyCsrfTokenCustom::class,', ''],
        ];
    }

    public function test_passes_when_kernel_extends_a_custom_base_that_may_declare_the_web_group(): void
    {
        $result = $this->analyzeKernel(<<<'PHP'
    protected $middlewarePriority = [
        \App\Http\Middleware\VerifyCsrfToken::class,
    ];
PHP, '', ' extends BaseKernel');

        $this->assertPassed($result);
    }

    public function test_fails_not_registered_when_kernel_extends_the_framework_kernel_without_csrf_on_web_routes(): void
    {
        $result = $this->analyzeKernel(<<<'PHP'
    protected $middlewarePriority = [
        \App\Http\Middleware\VerifyCsrfToken::class,
    ];
PHP, 'use Illuminate\Foundation\Http\Kernel as HttpKernel;', ' extends HttpKernel');

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('CSRF middleware is not registered in HTTP Kernel', $result->getIssues()[0]->message);
    }

    /**
     * @dataProvider kernelsChangingMiddlewareInAMethodProvider
     */
    #[DataProvider('kernelsChangingMiddlewareInAMethodProvider')]
    public function test_passes_when_kernel_method_changes_its_middleware(string $statement): void
    {
        $this->assertPassed($this->analyzeKernel(<<<PHP
    protected \$middlewareGroups = [
        'web' => [
            \Illuminate\Session\Middleware\StartSession::class,
        ],
    ];

    public function __construct()
    {
        {$statement}
    }
PHP));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function kernelsChangingMiddlewareInAMethodProvider(): array
    {
        return [
            'group property write' => ['$this->middlewareGroups[\'web\'][] = \App\Http\Middleware\VerifyCsrfToken::class;'],
            'appendMiddlewareToGroup' => ['$this->appendMiddlewareToGroup(\'web\', \App\Http\Middleware\VerifyCsrfToken::class);'],
            'prependMiddlewareToGroup' => ['$this->prependMiddlewareToGroup(\'web\', \App\Http\Middleware\VerifyCsrfToken::class);'],
            'pushMiddleware' => ['$this->pushMiddleware(\App\Http\Middleware\VerifyCsrfToken::class);'],
            'prependMiddleware' => ['$this->prependMiddleware(\App\Http\Middleware\VerifyCsrfToken::class);'],
            'global property write' => ['$this->middleware = [\App\Http\Middleware\VerifyCsrfToken::class];'],
            'array_push on a group' => ['array_push($this->middlewareGroups[\'web\'], \App\Http\Middleware\VerifyCsrfToken::class);'],
            'array_unshift on the global stack' => ['array_unshift($this->middleware, \App\Http\Middleware\VerifyCsrfToken::class);'],
            'array_splice on a group' => ['array_splice($this->middlewareGroups[\'web\'], 0, 0, [\App\Http\Middleware\VerifyCsrfToken::class]);'],
            'router pushMiddlewareToGroup' => ['$this->router->pushMiddlewareToGroup(\'web\', \App\Http\Middleware\VerifyCsrfToken::class);'],
            'router prependMiddlewareToGroup' => ['$this->router->prependMiddlewareToGroup(\'web\', \App\Http\Middleware\VerifyCsrfToken::class);'],
            'router middlewareGroup' => ['$this->router->middlewareGroup(\'web\', [\App\Http\Middleware\VerifyCsrfToken::class]);'],
            'router aliasMiddleware' => ['$this->router->aliasMiddleware(\'web\', \App\Http\Middleware\VerifyCsrfToken::class);'],
            'router from the container' => ['$this->app[\'router\']->pushMiddlewareToGroup(\'web\', \App\Http\Middleware\VerifyCsrfToken::class);'],
            'router in a local variable' => ['$router = $this->router; $router->pushMiddlewareToGroup(\'web\', \App\Http\Middleware\VerifyCsrfToken::class);'],
            'reference through a local' => ['$groups = &$this->middlewareGroups; $groups[\'web\'][] = \App\Http\Middleware\VerifyCsrfToken::class;'],
            'Arr::set on a group' => ['\Illuminate\Support\Arr::set($this->middlewareGroups, \'web.1\', \App\Http\Middleware\VerifyCsrfToken::class);'],
            'foreach by reference' => ['foreach ($this->middlewareGroups as &$group) { $group[] = \App\Http\Middleware\VerifyCsrfToken::class; }'],
        ];
    }

    public function test_passes_when_kernel_pushes_csrf_through_the_router(): void
    {
        $this->assertPassed($this->analyzeKernel(<<<'PHP'
    protected $middlewareGroups = ['web' => [\Illuminate\Session\Middleware\StartSession::class]];

    protected function syncMiddlewareToRouter()
    {
        parent::syncMiddlewareToRouter();
        $this->router->pushMiddlewareToGroup('web', \App\Http\Middleware\VerifyCsrfToken::class);
    }
PHP, 'use Illuminate\Foundation\Http\Kernel as HttpKernel;', ' extends HttpKernel'));
    }

    public function test_first_class_callable_in_kernel_does_not_error(): void
    {
        $result = $this->analyzeKernel(<<<'PHP'
    protected $middlewareGroups = [
        'web' => [\Illuminate\Session\Middleware\StartSession::class],
    ];

    protected function trimmed(array $values): array
    {
        return array_map(trim(...), $values);
    }
PHP);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('CSRF middleware is not registered in HTTP Kernel', $result);
    }

    public function test_passes_when_kernel_sets_its_middleware_groups_in_bootstrap(): void
    {
        $this->assertPassed($this->analyzeKernel(<<<'PHP'
    protected $middlewareGroups = ['web' => [\Illuminate\Session\Middleware\StartSession::class]];

    public function bootstrap()
    {
        $this->setMiddlewareGroups([
            'web' => [\App\Http\Middleware\VerifyCsrfToken::class],
        ]);

        parent::bootstrap();
    }
PHP, 'use Illuminate\Foundation\Http\Kernel as HttpKernel;', ' extends HttpKernel'));
    }

    public function test_passes_when_kernel_uses_a_trait_that_may_declare_its_middleware(): void
    {
        $this->assertPassed($this->analyzeKernel(<<<'PHP'
    use KernelGroups;
PHP, <<<'PHP'
trait KernelGroups
{
    protected $middlewareGroups = [
        'web' => [\App\Http\Middleware\VerifyCsrfToken::class],
    ];
}
PHP));
    }

    public function test_passes_when_the_kernel_file_declares_more_than_one_kernel_class(): void
    {
        $this->assertPassed($this->analyzeKernel(<<<'PHP'
    protected $middlewareGroups = [
        'web' => [\Illuminate\Session\Middleware\StartSession::class],
    ];
PHP, <<<'PHP'
if (getenv('LEGACY_KERNEL')) {
    class Kernel
    {
        protected $middlewareGroups = [
            'web' => [\App\Http\Middleware\VerifyCsrfToken::class],
        ];
    }

    return;
}
PHP));
    }

    public function test_passes_when_laravel_13_removes_validate_csrf_token_from_web_group(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            '$middleware->web(remove: [\\Illuminate\\Foundation\\Http\\Middleware\\ValidateCsrfToken::class]);',
            13
        );

        $this->assertPassed($result);
    }

    public function test_passes_when_laravel_13_removes_validate_csrf_token_by_group_name(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->removeFromGroup('web', \\Illuminate\\Foundation\\Http\\Middleware\\ValidateCsrfToken::class);",
            13
        );

        $this->assertPassed($result);
    }

    public function test_passes_when_laravel_12_removes_prevent_request_forgery_from_web_group(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            '$middleware->web(remove: [\\Illuminate\\Foundation\\Http\\Middleware\\PreventRequestForgery::class]);',
            12
        );

        $this->assertPassed($result);
    }

    public function test_passes_when_laravel_13_replaces_validate_csrf_token_in_web_group(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            '$middleware->web(replace: [\\Illuminate\\Foundation\\Http\\Middleware\\ValidateCsrfToken::class => \\App\\Http\\Middleware\\NoopMiddleware::class]);',
            13
        );

        $this->assertPassed($result);
    }

    public function test_fails_when_laravel_12_removes_validate_csrf_token_from_web_group(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            '$middleware->web(remove: [\\Illuminate\\Foundation\\Http\\Middleware\\ValidateCsrfToken::class]);',
            12
        );

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('ValidateCsrfToken removed from web middleware group', $result->getIssues()[0]->message);
        $this->assertEquals(Severity::Critical, $result->getIssues()[0]->severity);
        $this->assertSame(7, $result->getIssues()[0]->location?->line);
    }

    public function test_fails_when_laravel_13_removes_prevent_request_forgery_given_as_a_string(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->web(remove: 'Illuminate\\Foundation\\Http\\Middleware\\PreventRequestForgery');",
            13
        );

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('PreventRequestForgery removed from web middleware group', $result->getIssues()[0]->message);
    }

    public function test_fails_when_imported_csrf_middleware_is_removed_from_web_group(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            '$middleware->web(remove: [ValidateCsrfToken::class]);',
            11,
            'use Illuminate\\Foundation\\Http\\Middleware\\ValidateCsrfToken;'
        );

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('ValidateCsrfToken removed from web middleware group', $result->getIssues()[0]->message);
    }

    public function test_passes_when_removed_name_is_replaced_first(): void
    {
        // Replacements apply before removals, so the removal finds no ValidateCsrfToken left
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->web(replace: [\\Illuminate\\Foundation\\Http\\Middleware\\ValidateCsrfToken::class => \\App\\Http\\Middleware\\VerifyCsrfToken::class]);\n        \$middleware->web(remove: [\\Illuminate\\Foundation\\Http\\Middleware\\ValidateCsrfToken::class]);",
            12
        );

        $this->assertPassed($result);
    }

    public function test_fails_when_replacement_csrf_middleware_is_removed(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->web(replace: [\\Illuminate\\Foundation\\Http\\Middleware\\ValidateCsrfToken::class => \\App\\Http\\Middleware\\VerifyCsrfToken::class]);\n        \$middleware->removeFromGroup('web', [\\App\\Http\\Middleware\\VerifyCsrfToken::class]);",
            12
        );

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('VerifyCsrfToken removed from web middleware group', $result->getIssues()[0]->message);
        $this->assertSame(8, $result->getIssues()[0]->location?->line);
    }

    public function test_passes_when_csrf_middleware_is_removed_and_appended_again(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->web(\n            remove: [\\Illuminate\\Foundation\\Http\\Middleware\\ValidateCsrfToken::class],\n            append: [\\Illuminate\\Foundation\\Http\\Middleware\\ValidateCsrfToken::class],\n        );",
            12
        );

        $this->assertPassed($result);
    }

    public function test_passes_when_redefined_web_group_gets_csrf_middleware_appended(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->group('web', [\\Illuminate\\Session\\Middleware\\StartSession::class]);\n        \$middleware->appendToGroup('web', \\App\\Http\\Middleware\\VerifyCsrfToken::class);"
        );

        $this->assertPassed($result);
    }

    public function test_fails_when_csrf_middleware_is_removed_from_web_group_redefined_from_a_variable(): void
    {
        // The variable may hold CSRF middleware, so naming it in a removal counts
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->group('web', \$webMiddleware);\n        \$middleware->web(remove: [\\Illuminate\\Foundation\\Http\\Middleware\\ValidateCsrfToken::class]);"
        );

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('ValidateCsrfToken removed from web middleware group', $result->getIssues()[0]->message);
    }

    public function test_passes_when_web_group_redefined_from_a_variable_is_left_alone(): void
    {
        $result = $this->analyzeBootstrapMiddleware("\$middleware->group('web', \$webMiddleware);");

        $this->assertPassed($result);
    }

    public function test_fails_when_later_web_group_redefinition_drops_csrf_middleware(): void
    {
        // The last group() call wins, so an unreadable earlier one does not end the check
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->group('web', \$webMiddleware);\n        \$middleware->group('web', [\\Illuminate\\Session\\Middleware\\StartSession::class]);"
        );

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('web middleware group redefined without CSRF middleware', $result->getIssues()[0]->message);
        $this->assertSame(8, $result->getIssues()[0]->location?->line);
    }

    public function test_fails_when_csrf_middleware_is_removed_from_web_group_with_a_spread_entry(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->group('web', [...\$defaults]);\n        \$middleware->removeFromGroup('web', \\App\\Http\\Middleware\\VerifyCsrfToken::class);"
        );

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('VerifyCsrfToken removed from web middleware group', $result->getIssues()[0]->message);
    }

    public function test_fails_when_redefined_web_group_has_its_csrf_middleware_removed(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->group('web', [\\App\\Http\\Middleware\\VerifyCsrfToken::class]);\n        \$middleware->web(remove: [\\App\\Http\\Middleware\\VerifyCsrfToken::class]);",
            13
        );

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('VerifyCsrfToken removed from web middleware group', $result->getIssues()[0]->message);
    }

    public function test_reports_medium_when_unreadable_value_replaces_csrf_middleware(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->replaceInGroup('web', \\Illuminate\\Foundation\\Http\\Middleware\\ValidateCsrfToken::class, \$csrfMiddleware);",
            12
        );

        $this->assertWarning($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('ValidateCsrfToken replaced in web middleware group', $result->getIssues()[0]->message);
        $this->assertEquals(Severity::Medium, $result->getIssues()[0]->severity);
        $this->assertNull($result->getIssues()[0]->metadata['replacement']);
    }

    public function test_reports_medium_when_config_value_replaces_csrf_middleware(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->web(replace: [\\Illuminate\\Foundation\\Http\\Middleware\\PreventRequestForgery::class => config('app.csrf')]);",
            13
        );

        $this->assertWarning($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('PreventRequestForgery replaced in web middleware group', $result->getIssues()[0]->message);
        $this->assertEquals(Severity::Medium, $result->getIssues()[0]->severity);
    }

    public function test_passes_when_unreadable_value_replaces_middleware_the_group_does_not_hold(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->replaceInGroup('web', \\Illuminate\\Foundation\\Http\\Middleware\\ValidateCsrfToken::class, \$csrfMiddleware);",
            13
        );

        $this->assertPassed($result);
    }

    public function test_reads_middleware_calls_from_a_differently_named_configurator(): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            "\$m = \$middleware;\n        \$m->alias([])->web(remove: [\\Illuminate\\Foundation\\Http\\Middleware\\ValidateCsrfToken::class]);",
            11
        );

        $this->assertFailed($result);
        $this->assertSame('ValidateCsrfToken removed from web middleware group', $result->getIssues()[0]->message);
        $this->assertSame(8, $result->getIssues()[0]->location?->line);
    }

    /**
     * @dataProvider kernelCsrfSubclassProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('kernelCsrfSubclassProvider')]
    public function test_kernel_web_group_entry_counts_as_csrf_by_the_class_its_parents_reach(string $entry, array $files, bool $registered, string $import = ''): void
    {
        $tempDir = $this->createTempDirectory([
            ...$files,
            'app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\n{$import}\n\nclass Kernel\n{\n    protected \$middlewareGroups = [\n        'web' => [\n            {$entry},\n        ],\n    ];\n}\n",
            'resources/views/form.blade.php' => '<form method="POST">@csrf</form>',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app', 'resources']);

        $result = $analyzer->analyze();

        if ($registered) {
            $this->assertPassed($result);

            return;
        }

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues());
        $this->assertSame('CSRF middleware is not registered in HTTP Kernel', $result->getIssues()[0]->message);
        $this->assertEquals(Severity::Critical, $result->getIssues()[0]->severity);
    }

    /**
     * Each case: the Kernel's web group entry, application files, whether CSRF counts as
     * registered, and an import for the Kernel.
     *
     * @return array<string, array{0: string, 1: array<string, string>, 2: bool, 3?: string}>
     */
    public static function kernelCsrfSubclassProvider(): array
    {
        $class = fn (string $name, string $parent): array => ["app/Http/Middleware/{$name}.php" => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass {$name} extends {$parent}\n{\n}\n"];
        $subclass = $class('FormTokenGuard', '\\Illuminate\\Foundation\\Http\\Middleware\\VerifyCsrfToken');

        return [
            'own-named subclass of the framework class' => ['\\App\\Http\\Middleware\\FormTokenGuard::class', $subclass, true],
            'own-named subclass imported under the framework name' => ['VerifyCsrfToken::class', $subclass, true, 'use App\\Http\\Middleware\\FormTokenGuard as VerifyCsrfToken;'],
            'own-named subclass two levels down' => ['\\App\\Http\\Middleware\\StrictFormGuard::class', [...$subclass, ...$class('StrictFormGuard', 'FormTokenGuard')], true],
            'own-named subclass of another framework class' => ['\\App\\Http\\Middleware\\FormTokenGuard::class', $class('FormTokenGuard', '\\Illuminate\\Cookie\\Middleware\\EncryptCookies'), false],
            'own-named class whose file cannot be read' => ['\\App\\Http\\Middleware\\FormTokenGuard::class', [], false],
            // PHP class names are case-insensitive, so a lowercase parent still names the framework class
            'own-named subclass of the framework class written in lowercase' => ['\\App\\Http\\Middleware\\FormTokenGuard::class', $class('FormTokenGuard', '\\illuminate\\foundation\\http\\middleware\\verifycsrftoken'), true],
            'no CSRF middleware at all' => ['\\Illuminate\\Session\\Middleware\\StartSession::class', [], false],
        ];
    }

    /**
     * @dataProvider kernelCsrfAliasProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('kernelCsrfAliasProvider')]
    public function test_kernel_alias_counts_as_registered_csrf_by_the_class_its_parents_reach(string $target, array $files, bool $registered): void
    {
        $tempDir = $this->createTempDirectory([
            ...$files,
            'app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nclass Kernel\n{\n    protected \$middlewareGroups = ['web' => [\\Illuminate\\Session\\Middleware\\StartSession::class]];\n\n    protected \$middlewareAliases = ['csrf' => {$target}::class];\n}\n",
            'resources/views/form.blade.php' => '<form method="POST">@csrf</form>',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app', 'resources']);

        $result = $analyzer->analyze();

        if ($registered) {
            $this->assertPassed($result);

            return;
        }

        $this->assertSame(['CSRF middleware is not registered in HTTP Kernel'], array_map(fn ($issue) => $issue->message, $result->getIssues()));
    }

    /**
     * Each case: the class a 'csrf' alias names beside a web group without CSRF middleware,
     * application files, and whether CSRF counts as registered.
     *
     * @return array<string, array{string, array<string, string>, bool}>
     */
    public static function kernelCsrfAliasProvider(): array
    {
        $guard = fn (string $parent): array => ['app/Http/Middleware/FormTokenGuard.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass FormTokenGuard extends {$parent}\n{\n}\n"];

        return [
            'an own-named subclass' => ['\\App\\Http\\Middleware\\FormTokenGuard', $guard('\\Illuminate\\Foundation\\Http\\Middleware\\VerifyCsrfToken'), true],
            'an application class named as CSRF middleware' => ['\\App\\Http\\Middleware\\VerifyCsrfToken', ['app/Http/Middleware/VerifyCsrfToken.php' => self::APP_VERIFY_CSRF_TOKEN], true],
            'an own-named class extending another framework class' => ['\\App\\Http\\Middleware\\FormTokenGuard', $guard('\\Illuminate\\Cookie\\Middleware\\EncryptCookies'), false],
        ];
    }

    /**
     * @dataProvider bootstrapCsrfSubclassProvider
     *
     * @param  array<string, string>  $files
     * @param  list<string>  $messages
     */
    #[DataProvider('bootstrapCsrfSubclassProvider')]
    public function test_bootstrap_web_group_credits_csrf_subclass_by_the_class_its_parents_reach(string $statement, array $files, array $messages): void
    {
        $this->skipUnlessDefaultWebGroupOf(13);

        $tempDir = $this->createTempDirectory([
            ...$files,
            'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withMiddleware(function (\$middleware) {\n        {$statement}\n    })\n    ->create();\n",
            'resources/views/form.blade.php' => '<form method="POST">@csrf</form>',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['bootstrap', 'resources']);

        $this->assertSame($messages, array_map(fn ($issue) => $issue->message, $analyzer->analyze()->getIssues()));
    }

    /**
     * Each case: a withMiddleware() statement, application files, and the messages reported.
     *
     * @return array<string, array{string, array<string, string>, list<string>}>
     */
    public static function bootstrapCsrfSubclassProvider(): array
    {
        $class = fn (string $parent): array => ['app/Http/Middleware/FormTokenGuard.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass FormTokenGuard extends {$parent}\n{\n}\n"];
        $subclass = $class('\\Illuminate\\Foundation\\Http\\Middleware\\VerifyCsrfToken');
        $other = $class('\\Illuminate\\Cookie\\Middleware\\EncryptCookies');
        $guard = '\\App\\Http\\Middleware\\FormTokenGuard::class';
        $framework = '\\Illuminate\\Foundation\\Http\\Middleware\\PreventRequestForgery::class';

        return [
            'group redefined with a subclass' => ["\$middleware->group('web', [{$guard}]);", $subclass, []],
            'group redefined with a non-CSRF class' => ["\$middleware->group('web', [{$guard}]);", $other, ['web middleware group redefined without CSRF middleware']],
            'group redefined with a class whose file cannot be read' => ["\$middleware->group('web', [{$guard}]);", [], ['web middleware group redefined without CSRF middleware']],
            'CSRF middleware replaced with a subclass' => ["\$middleware->web(replace: [{$framework} => {$guard}]);", $subclass, []],
            'CSRF middleware replaced with a non-CSRF class' => ["\$middleware->web(replace: [{$framework} => {$guard}]);", $other, ['PreventRequestForgery replaced in web middleware group']],
            'CSRF middleware removed and a subclass appended' => ["\$middleware->web(remove: [{$framework}], append: [{$guard}]);", $subclass, []],
            'CSRF middleware removed and a non-CSRF class appended' => ["\$middleware->web(remove: [{$framework}], append: [{$guard}]);", $other, ['PreventRequestForgery removed from web middleware group']],
            // Taking out a subclass the group credits leaves it without CSRF middleware
            'CSRF middleware replaced with a subclass, then the subclass removed' => ["\$middleware->web(replace: [{$framework} => {$guard}], remove: [{$guard}]);", $subclass, ['FormTokenGuard removed from web middleware group']],
            'group redefined with a subclass, then removeFromGroup() takes it out' => ["\$middleware->group('web', [{$guard}]);\n        \$middleware->removeFromGroup('web', {$guard});", $subclass, ['FormTokenGuard removed from web middleware group']],
            'group redefined with a subclass, then web(remove:) takes it out' => ["\$middleware->group('web', [{$guard}]);\n        \$middleware->web(remove: [{$guard}]);", $subclass, ['FormTokenGuard removed from web middleware group']],
            'group redefined with a subclass, then the subclass replaced' => ["\$middleware->group('web', [{$guard}]);\n        \$middleware->web(replace: [{$guard} => \\App\\Http\\Middleware\\ShareViewState::class]);", $subclass, ['FormTokenGuard replaced in web middleware group']],
            // Appends run after removals, so the subclass appended back keeps the group protected
            'subclass appended while it and the CSRF middleware are removed' => ["\$middleware->web(append: [{$guard}], remove: [{$framework}, {$guard}]);", $subclass, []],
            'CSRF middleware replaced with a CSRF-named class, then that class removed' => ["\$middleware->web(replace: [{$framework} => \\App\\Http\\Middleware\\VerifyCsrfToken::class], remove: [\\App\\Http\\Middleware\\VerifyCsrfToken::class]);", $subclass, ['VerifyCsrfToken removed from web middleware group']],
        ];
    }

    /**
     * @dataProvider bootstrapMiddlewareAliasProvider
     *
     * @param  list<string>  $messages
     */
    #[DataProvider('bootstrapMiddlewareAliasProvider')]
    public function test_bootstrap_web_group_entry_is_read_by_the_alias_or_group_it_names(string $statement, array $messages): void
    {
        $default = version_compare(app()->version(), '13.0.0', '>=') ? 'PreventRequestForgery' : 'ValidateCsrfToken';

        $result = $this->analyzeRouteFiles([
            ...self::aliasTargets(),
            'bootstrap/app.php' => $this->bootstrapConfiguring(str_replace('DefaultCsrf', "\\Illuminate\\Foundation\\Http\\Middleware\\{$default}", $statement)),
        ]);

        $this->assertSame(
            array_map(fn (string $message): string => str_replace('DefaultCsrf', $default, $message), $messages),
            array_map(fn ($issue) => $issue->message, $result->getIssues()),
        );
    }

    /**
     * Each case: the withMiddleware() statements, with DefaultCsrf for the class the running
     * Laravel's web group holds, and the messages reported.
     *
     * @return array<string, array{string, list<string>}>
     */
    public static function bootstrapMiddlewareAliasProvider(): array
    {
        $app = '\\App\\Http\\Middleware\\VerifyCsrfToken::class';
        $guard = '\\App\\Http\\Middleware\\FormTokenGuard::class';
        $other = '\\App\\Http\\Middleware\\ShareViewState::class';
        $session = '\\Illuminate\\Session\\Middleware\\StartSession::class';
        $alias = "\$middleware->alias(['csrf' => {$app}]);";
        $group = "\$middleware->group('web', [{$session}, 'csrf']);";
        $bare = "\$middleware->group('web', [{$session}]);";
        $redefined = ['web middleware group redefined without CSRF middleware'];
        $removed = ['DefaultCsrf removed from web middleware group'];
        $aliasRemoved = ['VerifyCsrfToken removed from web middleware group'];

        return [
            // Protected: the entry resolves to CSRF middleware
            'alias registered before the group' => ["{$alias} {$group}", []],
            'alias registered after the group' => ["{$group} {$alias}", []],
            'alias chained before the group' => ["\$middleware->alias(['csrf' => {$app}])->group('web', [{$session}, 'csrf']);", []],
            'alias chained after the group' => ["\$middleware->group('web', [{$session}, 'csrf'])->alias(['csrf' => {$app}]);", []],
            'alias of the framework class' => ["\$middleware->alias(['csrf' => DefaultCsrf::class]); {$group}", []],
            'alias of a subclass without a CSRF name' => ["\$middleware->alias(['csrf' => {$guard}]); {$group}", []],
            'alias of a string' => ["\$middleware->alias(['csrf' => 'App\\Http\\Middleware\\FormTokenGuard']); {$group}", []],
            'alias of a string with a leading backslash' => ["\$middleware->alias(['csrf' => '\\App\\Http\\Middleware\\FormTokenGuard']); {$group}", []],
            'alias with parameters' => ["{$alias} \$middleware->group('web', [{$session}, 'csrf:strict']);", []],
            'alias given by argument name' => ["\$middleware->alias(aliases: ['csrf' => {$app}]); {$group}", []],
            'alias after a closure that returns' => ["\$middleware->redirectGuestsTo(function () { return '/login'; }); {$alias} {$group}", []],
            'alias added by appendToGroup()' => ["{$alias} {$bare} \$middleware->appendToGroup('web', 'csrf');", []],
            'alias added by prependToGroup()' => ["{$alias} {$bare} \$middleware->prependToGroup('web', ['csrf']);", []],
            'alias added by web(append:)' => ["{$alias} {$bare} \$middleware->web(append: 'csrf');", []],
            'alias added by web(prepend:)' => ["{$alias} {$bare} \$middleware->web(prepend: ['csrf']);", []],
            'alias replaces the class in web(replace:)' => ["{$alias} \$middleware->web(replace: [DefaultCsrf::class => 'csrf']);", []],
            'alias replaces the class in replaceInGroup()' => ["{$alias} \$middleware->replaceInGroup('web', DefaultCsrf::class, 'csrf');", []],
            'class removed and the alias appended' => ["{$alias} \$middleware->web(remove: DefaultCsrf::class, append: 'csrf');", []],
            'class removed while the alias stays' => ["{$alias} \$middleware->group('web', [{$app}, 'csrf']); \$middleware->removeFromGroup('web', {$app});", []],
            'alias removed while the class stays' => ["{$alias} \$middleware->group('web', [{$app}, 'csrf']); \$middleware->removeFromGroup('web', 'csrf');", []],
            'group holding the class' => ["\$middleware->group('form', [{$app}]); \$middleware->group('web', [{$session}, 'form']);", []],
            'group holding the alias' => ["{$alias} \$middleware->group('form', ['csrf']); \$middleware->group('web', [{$session}, 'form']);", []],
            'group the class is appended to' => ["\$middleware->appendToGroup('form', {$app}); \$middleware->group('web', [{$session}, 'form']);", []],
            'group whose entry is replaced with the class' => ["\$middleware->group('form', [{$other}])->replaceInGroup('form', {$other}, {$app}); \$middleware->group('web', ['form']);", []],
            'group name wins over an alias' => ["\$middleware->alias(['form' => {$other}]); \$middleware->group('form', [{$app}]); \$middleware->group('web', ['form']);", []],
            'nested groups that hold each other' => ["\$middleware->group('form', ['inner']); \$middleware->group('inner', ['form', {$app}]); \$middleware->group('web', ['form']);", []],
            'alias unpacked before the literal key' => ["\$middleware->alias([...\$more, 'csrf' => {$app}]); {$group}", []],

            'alias inserted after an entry' => ["{$alias} {$bare} \$middleware->insertAfterInGroup('web', {$session}, 'csrf');", []],
            'alias inserted before an entry' => ["{$alias} {$bare} \$middleware->insertBeforeInGroup('web', {$session}, ['csrf']);", []],
            'class inserted after an entry' => ["{$bare} \$middleware->insertAfterInGroup('web', {$session}, {$app});", []],
            'class inserted into a nested group' => ["\$middleware->group('form', [{$other}]); \$middleware->insertAfterInGroup('form', {$other}, {$app}); \$middleware->group('web', [{$session}, 'form']);", []],
            'class removed and inserted beside a default entry' => ["\$middleware->web(remove: DefaultCsrf::class)->insertAfterInGroup('web', {$session}, {$app});", []],
            'class inserted beside an inserted entry replacement' => ["{$bare} \$middleware->replaceInGroup('web', {$session}, {$other})->insertAfterInGroup('web', {$session}, {$app});", []],
            'other middleware inserted beside the class' => ["\$middleware->insertBeforeInGroup('web', DefaultCsrf::class, {$other});", []],
            'class replaced with a list that holds it in replaceInGroup()' => ["\$middleware->replaceInGroup('web', DefaultCsrf::class, [{$other}, DefaultCsrf::class]);", []],
            'class replaced with a list that holds it in web(replace:)' => ["\$middleware->web(replace: [DefaultCsrf::class => [{$other}, DefaultCsrf::class]]);", []],
            'class replaced with a list that holds an alias' => ["{$alias} \$middleware->web(replace: [DefaultCsrf::class => [{$other}, 'csrf']]);", []],
            'group with the class chained last' => ["\$middleware->group('web', [{$session}])->group('web', [{$session}, {$app}]);", []],
            'class chained in as the last replacement' => ["\$middleware->replaceInGroup('web', DefaultCsrf::class, {$other})->replaceInGroup('web', DefaultCsrf::class, {$app});", []],
            'alias() assigned to a variable' => ["\$m = \$middleware->alias(['csrf' => {$app}]); {$group}", []],
            'alias() on a variable assigned the configurator chain' => ["\$m = \$middleware->trimStrings(); \$m->alias(['csrf' => {$app}]); {$group}", []],

            // Not settled: no finding
            'entry inserted that cannot be read' => ["{$bare} \$middleware->insertAfterInGroup('web', {$session}, \$guard);", []],
            'class inserted into a nested group beside an entry that cannot be read' => ["\$middleware->group('form', [{$other}])->insertAfterInGroup('form', \$entry, {$app}); \$middleware->group('web', ['form']);", []],
            'api group an unreadable append may protect' => ["\$middleware->api(append: \$extra); \$middleware->group('web', [{$session}, 'api']);", []],
            'alias with a computed target' => ["\$middleware->alias(['csrf' => config('form.guard')]); {$group}", []],
            'alias registered conditionally' => ["if (\$strict) { {$alias} } {$group}", []],
            'alias replaced conditionally' => ["{$alias} if (\$strict) { \$middleware->alias(['csrf' => {$other}]); } {$group}", []],
            'alias replaced after an early return' => ["{$alias} {$group} if (\$strict) { return; } \$middleware->alias(['csrf' => {$other}]);", []],
            'group that cannot be read' => ["\$middleware->group('form', \$entries); \$middleware->group('web', ['form']);", []],
            'group a conditional append may protect' => ["\$middleware->group('form', [{$other}]); if (\$strict) { \$middleware->appendToGroup('form', {$app}); } \$middleware->group('web', ['form']);", []],

            // Reported: the entry resolves to no CSRF middleware
            'alias of another class' => ["\$middleware->alias(['csrf' => {$other}]); {$group}", $redefined],
            'class inserted beside an entry the group does not hold' => ["{$bare} \$middleware->insertAfterInGroup('web', {$other}, {$app});", $redefined],
            'class inserted beside an entry that cannot be read' => ["{$bare} \$middleware->insertAfterInGroup('web', \$entry, {$app});", $redefined],
            'other class inserted beside an entry that cannot be read' => ["{$bare} \$middleware->insertAfterInGroup('web', \$entry, {$other});", $redefined],
            'insert overwritten by a later replacement' => ["{$bare} \$middleware->insertAfterInGroup('web', {$session}, {$app})->replaceInGroup('web', {$session}, {$other});", $redefined],
            'class inserted into a nested group beside an entry it does not hold' => ["\$middleware->insertAfterInGroup('form', {$other}, {$app}); \$middleware->group('web', ['form']);", $redefined],
            'class removed and an entry inserted that cannot be read' => ["\$middleware->web(remove: DefaultCsrf::class)->insertAfterInGroup('web', {$session}, \$guard);", $removed],
            'class replaced with a list without CSRF middleware' => ["\$middleware->replaceInGroup('web', DefaultCsrf::class, [{$other}, {$session}]);", ['DefaultCsrf replaced in web middleware group']],
            'class replaced with an empty list' => ['$middleware->web(replace: [DefaultCsrf::class => []]);', ['DefaultCsrf replaced in web middleware group']],
            'group without the class chained last' => ["\$middleware->group('web', [{$session}, {$app}])->group('web', [{$session}]);", $redefined],
            'class chained out by the last replacement' => ["\$middleware->replaceInGroup('web', DefaultCsrf::class, {$app})->replaceInGroup('web', DefaultCsrf::class, {$other});", ['DefaultCsrf replaced in web middleware group']],
            'api group with a readable prepend' => ["\$middleware->api(prepend: [{$other}]); \$middleware->group('web', [{$session}, 'api']);", $redefined],
            'api group with a readable removal and replacement' => ["\$middleware->api(remove: {$session}, replace: [{$session} => {$other}]); \$middleware->group('web', [{$session}, 'api']);", $redefined],
            'no alias registered' => [$group, $redefined],
            'alias registered but not in the group' => ["{$alias} {$bare}", $redefined],
            'alias replaced by a later alias() call' => ["{$alias} \$middleware->alias(['view' => {$other}]); {$group}", $redefined],
            'alias replaced by a later chained alias() call' => ["\$middleware->alias(['csrf' => {$app}])->alias(['view' => {$other}]); {$group}", $redefined],
            'alias key that looks like CSRF middleware' => ["\$middleware->alias(['VerifyCsrfToken' => {$other}]); \$middleware->group('web', [{$session}, 'VerifyCsrfToken']);", $redefined],
            'alias of an alias' => ["\$middleware->alias(['csrf' => {$app}, 'form' => 'csrf']); \$middleware->group('web', ['form']);", $redefined],
            'class entries beside a computed alias() argument' => ["\$middleware->alias(\$aliases); \$middleware->group('web', [{$session}, 'throttle:web']);", $redefined],
            'entry removed beside a computed alias() argument' => ["\$middleware->alias(\$aliases); {$group} \$middleware->removeFromGroup('web', 'csrf');", $redefined],
            'group without CSRF middleware' => ["\$middleware->group('form', [{$other}]); \$middleware->group('web', ['form']);", $redefined],
            'group the class is removed from' => ["\$middleware->group('form', [{$app}]); \$middleware->removeFromGroup('form', {$app}); \$middleware->group('web', ['form']);", $redefined],
            'group holding itself' => ["\$middleware->group('form', ['form']); \$middleware->group('web', ['form']);", $redefined],
            'alias removed from the group' => ["{$alias} {$group} \$middleware->removeFromGroup('web', 'csrf');", $aliasRemoved],
            'alias swapped in and then removed' => ["{$alias} \$middleware->web(replace: [DefaultCsrf::class => 'csrf'], remove: 'csrf');", $aliasRemoved],
            'group entry removed' => ["\$middleware->group('form', [{$app}]); \$middleware->group('web', ['form']); \$middleware->web(remove: ['form']);", $aliasRemoved],
            'alias replaced in the group' => ["{$alias} {$group} \$middleware->replaceInGroup('web', 'csrf', {$other});", ['VerifyCsrfToken replaced in web middleware group']],
            'class replaced with an alias of another class' => ["\$middleware->alias(['csrf' => {$other}]); \$middleware->web(replace: [DefaultCsrf::class => 'csrf']);", ['DefaultCsrf replaced in web middleware group']],
            'class removed and an alias of another class appended' => ["\$middleware->alias(['csrf' => {$other}]); \$middleware->web(remove: DefaultCsrf::class, append: 'csrf');", $removed],
            'class removed and an unregistered name appended' => ["\$middleware->web(remove: DefaultCsrf::class, append: 'csrf');", $removed],
            // Nothing registered under a name that cannot be read answers for one not registered in sight
            'alias that may be registered inserted' => ["\$middleware->alias(\$aliases); {$bare} \$middleware->insertAfterInGroup('web', {$session}, 'csrf');", $redefined],
            'computed alias() argument' => ["\$middleware->alias(\$aliases); {$group}", $redefined],
            'aliases unpacked' => ["\$middleware->alias([...\$aliases]); {$group}", $redefined],
            'alias with a computed key' => ["\$middleware->alias([\$name => {$app}]); {$group}", $redefined],
            'configurator handed to a helper' => ["FormGuard::register(\$middleware); {$group}", $redefined],
            'group changed under a computed name' => ["\$middleware->group('form', [{$other}]); \$middleware->group(\$name, [{$app}]); \$middleware->group('web', ['form']);", $redefined],
            'class under a constant name' => ["\$middleware->alias([Alias::CSRF => {$app}]); {$group}", $redefined],
            'class replaced beside a computed alias() argument' => ["\$middleware->alias(\$aliases); \$middleware->web(replace: [DefaultCsrf::class => 'csrf']);", ['DefaultCsrf replaced in web middleware group']],
            // An append that cannot be read does not answer for a removal, whether a variable or a possible alias
            'class removed and a possible alias appended' => ["\$middleware->alias(\$aliases); \$middleware->web(remove: DefaultCsrf::class, append: 'csrf');", $removed],
        ];
    }

    /**
     * @dataProvider listReplacementSeverityProvider
     */
    #[DataProvider('listReplacementSeverityProvider')]
    public function test_replacement_by_a_list_without_csrf_middleware_is_graded_by_whether_it_is_read(string $list, Severity $severity, ?string $replacement): void
    {
        $result = $this->analyzeBootstrapMiddleware(
            "\$middleware->group('web', [\\App\\Http\\Middleware\\VerifyCsrfToken::class]);\n        \$middleware->replaceInGroup('web', \\App\\Http\\Middleware\\VerifyCsrfToken::class, {$list});"
        );

        $this->assertIssueCount(1, $result);
        $this->assertSame('VerifyCsrfToken replaced in web middleware group', $result->getIssues()[0]->message);
        $this->assertEquals($severity, $result->getIssues()[0]->severity);
        $this->assertSame($replacement, $result->getIssues()[0]->metadata['replacement']);
    }

    /**
     * @return array<string, array{string, Severity, string|null}>
     */
    public static function listReplacementSeverityProvider(): array
    {
        return [
            'a list that is read' => ["['auth', 'verified']", Severity::High, 'auth, verified'],
            'a list with an entry that cannot be read' => ["['auth', \$guard]", Severity::Medium, null],
        ];
    }

    /**
     * @dataProvider providerAliasProvider
     */
    #[DataProvider('providerAliasProvider')]
    public function test_alias_a_provider_registers_is_read(string $method, bool $webReported, bool $routeReported, string $statement = ''): void
    {
        $result = $this->analyzeRouteFiles([
            ...self::aliasTargets(),
            'app/Providers/FormServiceProvider.php' => "<?php\n\nnamespace App\\Providers;\n\nuse App\\Http\\Middleware\\FormTokenGuard;\nuse App\\Http\\Middleware\\ShareViewState;\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Support\\ServiceProvider;\n\nclass FormServiceProvider extends ServiceProvider\n{\n    {$method}\n}\n",
            'bootstrap/app.php' => $this->bootstrapConfiguring("{$statement} \$middleware->group('web', ['csrf']);"),
            'routes/partner.php' => "<?php\n\nRoute::post('/orders', OrderController::class)->middleware('csrf');\n",
        ]);

        $messages = array_map(fn ($issue) => $issue->message, $result->getIssues());
        $this->assertSame($webReported, in_array('web middleware group redefined without CSRF middleware', $messages, true));
        $this->assertSame($routeReported, in_array('POST route in custom route file missing CSRF protection - no "web" middleware detected', $messages, true));
    }

    /**
     * Each case: the provider's methods, whether the web group and a custom route that both name
     * 'csrf' are reported, and a withMiddleware() statement.
     *
     * @return array<string, array{0: string, 1: bool, 2: bool, 3?: string}>
     */
    public static function providerAliasProvider(): array
    {
        $alias = "Route::aliasMiddleware('csrf', FormTokenGuard::class);";
        $other = "Route::aliasMiddleware('csrf', ShareViewState::class);";
        $bootstrap = "\$middleware->alias(['csrf' => \\App\\Http\\Middleware\\FormTokenGuard::class]);";

        return [
            'boot() on the Route facade' => ["public function boot(): void { {$alias} }", false, false],
            'boot() on the container router' => ["public function boot(): void { \$this->app['router']->aliasMiddleware('csrf', FormTokenGuard::class); }", false, false],
            'boot() in a chain' => ["public function boot(): void { Route::aliasMiddleware('view', ShareViewState::class)->aliasMiddleware('csrf', FormTokenGuard::class); }", false, false],
            'register()' => ["public function register(): void { {$alias} }", false, false],
            'another class' => ["public function boot(): void { {$other} }", true, true],
            'another class over a bootstrap alias' => ["public function boot(): void { {$other} }", true, true, $bootstrap],
            'a method Laravel never runs' => ["public function unused(): void { {$alias} }", true, true],
            // A name that cannot be read is no reason to withhold the web group finding
            'a computed name' => ['public function boot(): void { foreach ($this->guards as $name => $class) { Route::aliasMiddleware($name, $class); } }', true, true],
            'a class under a constant name' => ['public function boot(): void { Route::aliasMiddleware(self::CSRF, FormTokenGuard::class); }', true, true],
            'a group under a computed name' => ['public function boot(): void { foreach ($this->groups as $group) { Route::middlewareGroup($group, [FormTokenGuard::class]); } }', true, true],
            'aliases the Kernel sets' => ["public function boot(): void { \$this->app->make(\\Illuminate\\Contracts\\Http\\Kernel::class)->setMiddlewareAliases(['csrf' => FormTokenGuard::class]); }", true, true],
            'groups the Kernel sets' => ["public function boot(): void { \$this->app->make(\\Illuminate\\Contracts\\Http\\Kernel::class)->setMiddlewareGroups(['csrf' => [FormTokenGuard::class]]); }", true, true],
            'flushed groups' => ['public function boot(): void { Route::flushMiddlewareGroups(); }', true, true],
            // Not settled: the web group is not reported, and the route stays reported
            'a class that cannot be read' => ["public function boot(): void { Route::aliasMiddleware('csrf', config('form.guard')); }", false, true],
            'a conditional call' => ["public function boot(): void { if (\$this->app->isLocal()) { {$alias} } }", false, true],
            'a computed name beside a bootstrap alias' => ['public function boot(): void { foreach ($this->guards as $name => $class) { Route::aliasMiddleware($name, $class); } }', false, true, $bootstrap],
        ];
    }

    /**
     * @dataProvider possibleRegistrationProvider
     *
     * @param  list<string>  $messages
     */
    #[DataProvider('possibleRegistrationProvider')]
    public function test_name_that_may_be_registered_is_judged_by_everything_it_may_name(string $statement, string $provider, string $route, array $messages): void
    {
        $result = $this->analyzeRouteFiles([
            ...self::aliasTargets(),
            'app/Providers/FormServiceProvider.php' => "<?php\n\nnamespace App\\Providers;\n\nuse App\\Http\\Middleware\\FormTokenGuard;\nuse App\\Http\\Middleware\\ShareViewState;\nuse App\\Http\\Middleware\\VerifyCsrfToken;\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Support\\ServiceProvider;\n\nclass FormServiceProvider extends ServiceProvider\n{\n    {$provider}\n}\n",
            'bootstrap/app.php' => $this->bootstrapConfiguring($statement),
            'routes/partner.php' => "<?php\n\n{$route}\n",
        ]);

        $this->assertSame($messages, array_map(fn ($issue) => $issue->severity->value.': '.$issue->message, $result->getIssues()));
    }

    /**
     * Each case: the withMiddleware() statements, the provider's methods, a custom route file's
     * route, and the severity and message of each finding.
     *
     * @return array<string, array{string, string, string, list<string>}>
     */
    public static function possibleRegistrationProvider(): array
    {
        $guard = '\\App\\Http\\Middleware\\FormTokenGuard::class';
        $token = '\\App\\Http\\Middleware\\VerifyCsrfToken::class';
        $view = '\\App\\Http\\Middleware\\ShareViewState::class';
        $session = '\\Illuminate\\Session\\Middleware\\StartSession::class';
        $locale = "Route::aliasMiddleware('locale', ShareViewState::class);";
        $group = "\$middleware->group('web', [{$session}, 'locale']);";
        $form = "\$middleware->group('web', [{$session}, 'form']);";
        $csrfGroup = "\$middleware->group('web', [{$session}, 'csrf']);";
        $redefined = ['high: web middleware group redefined without CSRF middleware'];
        $missing = ['high: POST route in custom route file missing CSRF protection - no "web" middleware detected'];
        $post = fn (string $name): string => "Route::post('/orders', OrderController::class)->middleware('{$name}');";
        $alias = "\$middleware->alias(['csrf' => {$guard}]);";
        $maybe = "if (\$strict) { {$alias} }";
        $six = implode(' ', array_map(fn (int $mode): string => "if (\$mode === {$mode}) { \$middleware->appendToGroup('form', 'step{$mode}'); }", range(1, 6)));
        $override = "Route::aliasMiddleware('csrf', ShareViewState::class);";
        $restore = "Route::aliasMiddleware('csrf', FormTokenGuard::class);";

        return [
            // Every class the name may get is read, and none is CSRF middleware
            'registered in a helper method' => [$group, "public function boot(): void { \$this->names(); } private function names(): void { {$locale} }", '', $redefined],
            'registered in a method named as a callable' => [$group, "public function boot(): void { \$this->app->booted([\$this, 'names']); } public function names(): void { {$locale} }", '', $redefined],
            'registered after an early return' => [$group, "public function boot(): void { if (\$this->app->runningInConsole()) { return; } {$locale} }", '', $redefined],
            'registered in a callback' => [$group, "public function boot(): void { \$this->callAfterResolving('router', function (\$router) { \$router->aliasMiddleware('locale', ShareViewState::class); }); }", '', $redefined],
            'registered conditionally in bootstrap' => ["if (\$strict) { \$middleware->alias(['locale' => {$view}]); } {$group}", '', '', $redefined],
            'registered again conditionally' => ["\$middleware->alias(['locale' => {$view}]); {$group}", "public function boot(): void { if (\$this->app->isLocal()) { {$locale} } }", '', $redefined],
            'registered as two classes' => [$group, "public function boot(): void { {$locale} Route::aliasMiddleware('locale', \\Illuminate\\Session\\Middleware\\AuthenticateSession::class); }", '', $redefined],
            'replacement that is never CSRF middleware' => ["\$middleware->group('web', [{$guard}]); \$middleware->replaceInGroup('web', {$guard}, 'locale');", "public function boot(): void { \$this->names(); } private function names(): void { {$locale} }", '', ['high: FormTokenGuard replaced in web middleware group']],
            'computed name of a readable class' => ["\$middleware->alias([\$name => {$view}]); {$group}", '', '', $redefined],
            'registered by an array a variable holds' => ["\$aliases = ['locale' => {$view}]; \$middleware->alias(\$aliases); {$group}", '', '', $redefined],
            'registered by an array a variable may hold' => ["\$aliases = ['locale' => {$view}]; if (\$strict) { \$aliases['locale'] = \$guard; } \$middleware->alias(\$aliases); {$group}", '', '', $redefined],
            'conditional removal from a group' => ["\$middleware->group('form', [{$view}, {$session}]); if (\$strict) { \$middleware->removeFromGroup('form', {$session}); } {$form}", '', '', $redefined],
            'removal from a group that cannot be read' => ["\$middleware->group('form', [{$view}]); \$middleware->removeFromGroup('form', \$names); {$form}", '', '', $redefined],
            'conditional append to a group' => ["\$middleware->group('form', [{$view}]); if (\$strict) { \$middleware->appendToGroup('form', 'auth'); } {$form}", '', '', $redefined],
            'register() overridden in boot()' => [$csrfGroup, "public function boot(): void { Route::aliasMiddleware('csrf', ShareViewState::class); } public function register(): void { Route::aliasMiddleware('csrf', FormTokenGuard::class); }", '', $redefined],

            // Some class it may get is CSRF middleware, so the web group is not reported and a route is
            'CSRF class in one branch' => ["if (\$strict) { \$middleware->alias(['csrf' => {$guard}]); } else { \$middleware->alias(['csrf' => {$view}]); } {$csrfGroup}", '', $post('csrf'), $missing],
            'CSRF class removed conditionally' => ["\$middleware->group('form', [{$guard}]); if (\$strict) { \$middleware->removeFromGroup('form', {$guard}); } {$form}", '', $post('form'), $missing],
            'CSRF class in one switch case' => ["switch (\$mode) { case 1: \$middleware->alias(['csrf' => {$guard}]); break; case 2: \$middleware->alias(['csrf' => {$view}]); } {$csrfGroup}", '', $post('csrf'), $missing],
            'CSRF class in a loop' => ["foreach (\$modes as \$mode) { \$middleware->alias(['csrf' => {$guard}]); } {$csrfGroup}", '', $post('csrf'), $missing],
            'CSRF class in a try block' => ["try { \$middleware->alias(['csrf' => {$guard}]); } catch (\\Throwable) { } {$csrfGroup}", '', $post('csrf'), $missing],

            'CSRF class conditional after six other conditions' => [$six.$maybe, '', $post('csrf'), $missing],
            'CSRF class overridden conditionally after six other conditions' => ["{$alias} {$six} if (\$strict) { \$middleware->alias(['csrf' => {$view}]); }", '', $post('csrf'), $missing],
            'CSRF class lost when a try block stops' => [$alias, "public function boot(): void { try { {$override} \$this->names(); {$restore} } catch (\\Throwable \$e) { } }", $post('csrf'), $missing],
            'CSRF class lost when a loop breaks' => [$alias, "public function boot(): void { foreach (\$this->modes as \$mode) { {$override} if (\$mode) { break; } {$restore} } }", $post('csrf'), $missing],
            'CSRF class after a statement that may return' => ["if (\$strict) { return; } {$alias}", '', $post('csrf'), $missing],
            'CSRF class dropped by a later alias() call that may run' => ["{$alias} if (\$strict) { \$middleware->alias(['view' => {$view}]); }", '', $post('csrf'), $missing],
            'CSRF class under a whole number, which Laravel renumbers' => ["\$middleware->alias(['7' => {$guard}]); \$middleware->group('8', [{$guard}]);", '', "{$post('7')}\n{$post('8')}", [...$missing, ...$missing]],

            // What may run together is not followed, so these are reported as well
            'CSRF class in both branches' => ["if (\$strict) { \$middleware->alias(['csrf' => {$guard}]); } else { \$middleware->alias(['csrf' => {$token}, 'view' => {$view}]); } {$csrfGroup}", '', $post('csrf'), $missing],
            'CSRF class in each of three branches' => ["if (\$strict) { \$middleware->alias(['csrf' => {$guard}]); } elseif (\$mode) { \$middleware->alias(['csrf' => {$token}]); } else { \$middleware->alias(['csrf' => {$guard}]); }", '', $post('csrf'), $missing],
            'CSRF class registered only in a helper method' => ['', "public function boot(): void { \$this->names(); } private function names(): void { Route::aliasMiddleware('csrf', FormTokenGuard::class); }", $post('csrf'), $missing],
            'group given CSRF middleware in both branches' => ["if (\$strict) { \$middleware->group('form', [{$guard}]); } else { \$middleware->group('form', ['web']); }", '', $post('form'), $missing],
            // and this web group is not
            'CSRF alias overridden on every path' => ["\$middleware->alias(['csrf' => {$guard}]); if (\$strict) { \$middleware->alias(['csrf' => {$view}]); } else { \$middleware->alias([]); } {$csrfGroup}", '', '', []],

            // Every class it may get is CSRF middleware
            'CSRF class registered by an assigned or returned chain' => ["\$configured = \$middleware->alias(['csrf' => {$guard}]); return \$middleware->group('form', ['csrf']);", '', "{$post('csrf')} {$post('form')}", []],
            'CSRF class after a callback that returns' => ["\$middleware->redirectGuestsTo(function () { return '/login'; }); {$alias}", '', $post('csrf'), []],
            'CSRF class a provider registers under a whole number' => ['', "public function boot(): void { Route::aliasMiddleware('7', FormTokenGuard::class); }", $post('7'), []],
            'CSRF class registered again in a helper method' => ["\$middleware->alias(['csrf' => {$guard}]); {$csrfGroup}", "public function boot(): void { if (\$this->app->isLocal()) { \$this->names(); } } private function names(): void { Route::aliasMiddleware('csrf', FormTokenGuard::class); }", $post('csrf'), []],

            // A replacement or insert in a group nothing defines does not create it
            'alias beside a replacement in an undefined group' => ["\$middleware->alias(['form' => {$guard}]); \$middleware->replaceInGroup('form', 'auth', {$view}); {$form}", '', $post('form'), []],
            'alias beside an insert in an undefined group' => ["\$middleware->alias(['form' => {$guard}]); \$middleware->insertAfterInGroup('form', 'auth', {$view}); {$form}", '', $post('form'), []],
            'alias beside a removal, which creates the group' => ["\$middleware->alias(['form' => {$guard}]); \$middleware->removeFromGroup('form', 'auth'); {$form}", '', $post('form'), [...$redefined, ...$missing]],

            // A group a provider defines is not read
            'group a provider defines again' => ["\$middleware->group('form', [{$guard}]); {$form}", "public function boot(): void { Route::middlewareGroup('form', [ShareViewState::class]); }", $post('form'), [...$redefined, ...$missing]],
            'group a provider removes from' => ["\$middleware->group('form', [{$guard}]); {$form}", "public function boot(): void { Route::removeMiddlewareFromGroup('form', FormTokenGuard::class); }", $post('form'), [...$redefined, ...$missing]],
            'web group a provider defines again' => ["\$middleware->alias(['csrf' => {$guard}]); {$csrfGroup}", "public function boot(): void { Route::middlewareGroup('web', [ShareViewState::class]); }", '', $redefined],
            'group defined in a method Laravel never runs' => ["\$middleware->group('form', [{$guard}]); {$form}", "public function unused(): void { Route::middlewareGroup('form', [ShareViewState::class]); }", $post('form'), []],

            // A group that holds 'api' may run beside a session
            'group of api with a session' => ["\$middleware->group('spa', [\\Illuminate\\Cookie\\Middleware\\EncryptCookies::class, {$session}, 'api']);", '', $post('spa'), $missing],
            'group of api with a session in a nested group' => ["\$middleware->group('state', [{$session}]); \$middleware->group('spa', ['api', 'state']);", '', $post('spa'), $missing],
            'group of api with a session around a loaded file' => ["\$middleware->group('spa', [{$session}, 'api']);", '', "Route::middleware('spa')->group(function () { Route::post('/orders', OrderController::class); });", $missing],
            'group of api without a session' => ["\$middleware->group('mobile', ['throttle:mobile', 'api']);", '', $post('mobile'), $missing],
            'group of api beside a session the route starts' => ["\$middleware->group('mobile', ['api', 'throttle:60,1']);", '', "Route::middleware([{$session}, 'mobile', 'auth'])->post('/orders', OrderController::class);", $missing],
            'group of api in a group that starts a session' => ["\$middleware->group('mobile', ['api', 'throttle:60,1']);", '', "Route::middleware({$session})->group(function () { Route::post('/orders', OrderController::class)->middleware('mobile'); });", $missing],
            'api beside a group' => ["\$middleware->group('mobile', ['throttle:60,1']);", '', "Route::post('/orders', OrderController::class)->middleware(['mobile', 'api']);", []],
        ];
    }

    /**
     * @dataProvider unsettledRegistrationProvider
     *
     * @param  list<string>  $messages
     * @param  array<string, string>  $files
     */
    #[DataProvider('unsettledRegistrationProvider')]
    public function test_route_is_credited_only_by_what_nothing_else_may_change(string $statement, string $provider, string $route, array $messages, array $files = []): void
    {
        $default = version_compare(app()->version(), '13.0.0', '>=') ? 'PreventRequestForgery' : 'ValidateCsrfToken';

        $result = $this->analyzeRouteFiles([
            ...self::aliasTargets(),
            'app/Providers/FormServiceProvider.php' => "<?php\n\nnamespace App\\Providers;\n\nuse App\\Http\\Middleware\\FormTokenGuard;\nuse App\\Http\\Middleware\\ShareViewState;\nuse Illuminate\\Support\\Facades\\Route;\nuse Illuminate\\Support\\ServiceProvider;\n\nclass FormServiceProvider extends ServiceProvider\n{\n    public function boot(): void\n    {\n        {$provider}\n    }\n}\n",
            'bootstrap/app.php' => $this->bootstrapConfiguring(str_replace('DefaultCsrf', "\\Illuminate\\Foundation\\Http\\Middleware\\{$default}", $statement)),
            'routes/partner.php' => str_replace('DefaultCsrf', "\\Illuminate\\Foundation\\Http\\Middleware\\{$default}", "<?php\n\n{$route}\n"),
            ...$files,
        ]);

        $this->assertSame(str_replace('DefaultCsrf', $default, $messages), array_map(fn ($issue) => $issue->severity->value.': '.$issue->message, $result->getIssues()));
    }

    /**
     * Each case: the withMiddleware() statements, with DefaultCsrf for the class the running
     * Laravel's web group holds, a provider's boot() statements, a custom route file's route,
     * the severity and message of each finding, and further files.
     *
     * @return array<string, array{0: string, 1: string, 2: string, 3: list<string>, 4?: array<string, string>}>
     */
    public static function unsettledRegistrationProvider(): array
    {
        $guard = '\\App\\Http\\Middleware\\FormTokenGuard::class';
        $token = '\\App\\Http\\Middleware\\VerifyCsrfToken::class';
        $view = '\\App\\Http\\Middleware\\ShareViewState::class';
        $session = '\\Illuminate\\Session\\Middleware\\StartSession::class';
        $alias = "\$middleware->alias(['csrf' => {$guard}]);";
        $form = "\$middleware->group('form', [{$guard}]);";
        $redefined = 'high: web middleware group redefined without CSRF middleware';
        $missing = 'high: POST route in custom route file missing CSRF protection - no "web" middleware detected';
        $stripped = 'high: POST route in custom route file missing CSRF protection - the CSRF middleware is excluded from it';
        $excluded = 'high: POST route excludes the CSRF middleware through withoutMiddleware() or excluded_middleware';
        $post = fn (string $name, string $without = ''): string => "Route::post('/orders', OrderController::class)->middleware('{$name}')".($without !== '' ? "->withoutMiddleware({$without})" : '').';';
        $each = fn (string $call): string => implode(' ', array_map(fn (int $step): string => str_replace('STEP', "step{$step}", $call), range(1, 40)));
        $levels = implode(' ', array_map(fn (int $level): string => "\$middleware->group('left{$level}', ['left".($level + 1)."', 'right".($level + 1)."']); \$middleware->group('right{$level}', ['left".($level + 1)."', 'right".($level + 1)."']);", range(1, 40)));

        return [
            // As many conditional calls as an application makes
            'forty conditional appends' => ["{$form} ".$each("if (\$strict) { \$middleware->appendToGroup('form', 'STEP'); }"), '', $post('form'), []],
            'forty conditional api() calls' => ["{$form} ".$each("if (\$strict) { \$middleware->api(append: 'STEP'); }"), '', $post('form'), []],
            'forty appends to a group that cannot be read' => ["{$form} ".$each("\$middleware->appendToGroup(\$group, '\\\\App\\\\Http\\\\Middleware\\\\STEP');"), '', $post('form'), []],
            'forty conditional inserts' => ["{$form} ".$each("if (\$strict) { \$middleware->insertAfterInGroup('form', {$guard}, 'STEP'); }"), '', $post('form'), []],
            'forty levels of two nested groups' => ["{$levels} \$middleware->group('left41', [{$guard}]);", '', $post('left1'), []],

            // What goes beside an entry that cannot be read may not be added
            'alias inserted into the web group' => ["{$alias} \$middleware->group('web', [{$session}]); \$middleware->insertAfterInGroup('web', \$entry, 'csrf');", '', '', [$redefined]],
            'alias replacing an entry of the web group' => ["{$alias} \$middleware->web(remove: DefaultCsrf::class); \$middleware->replaceInGroup('web', \$entry, 'csrf');", '', '', ['critical: DefaultCsrf removed from web middleware group']],
            'alias replacing an entry of the web group by web()' => ["{$alias} \$middleware->web(remove: DefaultCsrf::class, replace: [\$entry => 'csrf']);", '', '', ['critical: DefaultCsrf removed from web middleware group']],
            'web group inserted into a group' => ["\$middleware->group('form', [{$view}]); \$middleware->insertAfterInGroup('form', \$entry, 'web');", '', $post('form'), [$missing]],
            'alias inserted into a group' => ["{$alias} \$middleware->group('form', [{$view}]); \$middleware->insertAfterInGroup('form', \$entry, 'csrf');", '', $post('form'), [$missing]],

            // A name that cannot be read may be that of any group or alias
            'group a provider may empty' => [$form, 'foreach ($this->groups as $group) { Route::removeMiddlewareFromGroup($group, FormTokenGuard::class); }', $post('form'), [$missing]],
            'group a provider may define' => [$form, 'foreach ($this->groups as $group => $list) { Route::middlewareGroup($group, $list); }', $post('form'), [$missing]],
            'group beside pushes to groups of any name' => [$form, 'foreach ($this->groups as $group) { Route::pushMiddlewareToGroup($group, ShareViewState::class); }', $post('form'), []],
            'alias a group of a provider may hide' => [$alias, 'foreach ($this->groups as $group => $list) { Route::middlewareGroup($group, $list); }', $post('csrf'), [$missing]],
            'alias beside groups a provider may empty' => [$alias, 'foreach ($this->groups as $group) { Route::removeMiddlewareFromGroup($group, FormTokenGuard::class); }', $post('csrf'), []],
            'web group beside groups a provider may empty' => ["\$middleware->group('form', [{$view}]); \$middleware->group('web', ['form']);", 'foreach ($this->groups as $group) { Route::removeMiddlewareFromGroup($group, FormTokenGuard::class); }', '', [$redefined]],
            'alias before the configurator is handed on' => ["{$alias} FormGuard::register(\$middleware);", '', $post('csrf'), [$missing]],
            'group before the configurator is handed on' => ["{$form} FormGuard::register(\$middleware);", '', $post('form'), [$missing]],
            'alias before groups of any name' => ["{$alias} foreach (\$groups as \$name => \$list) { \$middleware->group(\$name, \$list); }", '', $post('csrf'), [$missing]],
            'web group before the configurator is handed on' => ["{$alias} \$middleware->group('web', ['csrf']); FormGuard::register(\$middleware);", '', '', []],
            'readable class appended to groups of any name' => ["foreach (['web', 'api'] as \$group) { \$middleware->appendToGroup(\$group, {$view}); } \$middleware->group('web', [{$session}, 'locale']);", '', '', [$redefined]],
            'alias appended to groups of any name' => ["{$alias} foreach (['web', 'api'] as \$group) { \$middleware->appendToGroup(\$group, 'csrf'); } \$middleware->group('web', [{$session}, 'locale']);", '', '', [$redefined]],

            'web group beside a provider group of a constant name' => ["{$form} \$middleware->group('web', [{$session}, 'form']);", 'Route::middlewareGroup(self::FORMS, [ShareViewState::class]);', '', []],
            'web group beside a provider removal from a group of a constant name' => ["{$form} \$middleware->group('web', [{$session}, 'form']);", "Route::removeMiddlewareFromGroup(self::FORMS, 'locale');", '', []],
            'web group whose group a provider defines beside groups of any name' => ["{$form} \$middleware->group('web', [{$session}, 'form']);", "foreach (\$this->groups as \$group => \$list) { Route::middlewareGroup(\$group, \$list); } Route::middlewareGroup('form', [ShareViewState::class]);", '', [$redefined]],
            'web group whose alias is read beside aliases of any name' => ["\$middleware->alias(['locale' => {$view}]); \$middleware->group('web', [{$session}, 'locale']);", 'foreach ($this->guards as $name => $class) { Route::aliasMiddleware($name, $class); }', '', [$redefined]],

            // The last withMiddleware() call to register a name wins
            'alias a later withMiddleware() replaces' => ["{$alias} })->withMiddleware(function (\$middleware) { \$middleware->alias(['csrf' => {$view}]);", '', $post('csrf'), [$missing]],
            'alias a later withMiddleware() sets' => ["\$middleware->alias(['csrf' => {$view}]); })->withMiddleware(function (\$middleware) { {$alias}", '', $post('csrf'), []],
            'alias a later withMiddleware() leaves' => ["{$alias} })->withMiddleware(function (\$middleware) { \$middleware->alias(['view' => {$view}]);", '', $post('csrf'), []],
            'group a later withMiddleware() replaces' => ["{$form} })->withMiddleware(function (\$middleware) { \$middleware->group('form', [{$view}]);", '', $post('form'), [$missing]],
            'group a later withMiddleware() appends to' => ["{$form} })->withMiddleware(function (\$middleware) { \$middleware->appendToGroup('form', {$view});", '', $post('form'), [$missing]],
            'group a later withMiddleware() may replace' => ["{$form} })->withMiddleware(function (\$middleware) { \$middleware->group(\$name, [{$view}]);", '', $post('form'), [$missing]],
            'alias a later withMiddleware() may replace' => ["{$alias} })->withMiddleware(function (\$middleware) { \$middleware->alias([\$name => {$view}]);", '', $post('csrf'), [$missing]],
            'excluded alias a later withMiddleware() may replace' => ["\$middleware->alias(['csrf' => {$guard}, 'form' => {$guard}]); })->withMiddleware(function (\$middleware) { if (\$strict) { \$middleware->alias(['form' => {$view}]); }", '', $post('csrf', "'form'"), [$stripped]],
            'web group a later withMiddleware() redefines' => ["\$middleware->group('web', [{$guard}]); })->withMiddleware(function (\$middleware) { \$middleware->web(remove: DefaultCsrf::class);", '', '', ['critical: DefaultCsrf removed from web middleware group']],

            // Router and Kernel calls wherever they run
            'alias registered when booted' => ["{$alias} })->booted(function () { \\Illuminate\\Support\\Facades\\Route::aliasMiddleware('csrf', {$view});", '', $post('csrf'), [$missing]],
            'group defined when booted' => ["{$form} })->booted(function () { \\Illuminate\\Support\\Facades\\Route::middlewareGroup('form', [{$view}]);", '', $post('form'), [$missing]],
            'alias registered in a route file' => [$alias, '', "Route::aliasMiddleware('csrf', {$view}); ".$post('csrf'), [$missing]],
            'aliases the Kernel sets' => [$alias, '$this->app->make(\Illuminate\Contracts\Http\Kernel::class)->setMiddlewareAliases($this->aliases);', $post('csrf'), [$missing]],
            'groups the Kernel sets' => [$form, '$this->app->make(\Illuminate\Contracts\Http\Kernel::class)->setMiddlewareGroups([]);', $post('form'), [$missing]],
            'groups a provider flushes' => [$form, 'Route::flushMiddlewareGroups();', $post('form'), [$missing]],
            'alias in a web group a provider pushes to' => ["{$alias} \$middleware->group('web', [{$session}, 'csrf']);", "Route::pushMiddlewareToGroup('web', {$view});", '', []],
            'web group beside flushed groups' => ["\$middleware->group('form', [{$view}]); \$middleware->group('web', [{$session}, 'form']);", 'Route::flushMiddlewareGroups();', '', [$redefined]],
            'alias a pushed group hides' => [$alias, "Route::pushMiddlewareToGroup('csrf', {$view});", $post('csrf'), [$missing]],
            'group a provider pushes to' => [$form, "Route::pushMiddlewareToGroup('form', {$view});", $post('form'), []],
            'web group beside a pushed group' => ["\$middleware->alias(['locale' => {$view}]); \$middleware->group('web', [{$session}, 'locale']);", "foreach (['web', 'api'] as \$group) { Route::pushMiddlewareToGroup(\$group, {$view}); } Route::pushMiddlewareToGroup('web', {$view});", '', [$redefined]],

            // The configurator reaches code that is not read
            'configurator held in a property' => ["{$alias} \$this->middleware = \$middleware;", '', $post('csrf'), [$missing]],
            'configurator in a callable' => ["{$alias} array_map([\$middleware, 'alias'], \$aliases);", '', $post('csrf'), [$missing]],
            'configurator method that cannot be read' => ["{$alias} \$middleware->{\$method}(\$aliases);", '', $post('csrf'), [$missing]],
            'configurator returned' => ["{$alias} return \$middleware;", '', $post('csrf'), []],

            // Names that cannot be read
            'name that cannot be read after an alias' => ["\$middleware->alias(['csrf' => {$guard}, Alias::ROLE => \\App\\Http\\Middleware\\CheckRole::class]);", '', $post('csrf'), [$missing]],
            'name that cannot be read before an alias' => ["\$middleware->alias([Alias::ROLE => \\App\\Http\\Middleware\\CheckRole::class, 'csrf' => {$guard}]);", '', $post('csrf'), []],
            'name that cannot be read in a later withMiddleware()' => ["{$alias} })->withMiddleware(function (\$middleware) { \$middleware->alias([\$name => {$view}]); if (\$strict) { \$middleware->alias(['view' => {$view}]); }", '', $post('csrf'), [$missing]],
            'name that cannot be read that a later alias() drops' => ["{$alias} })->withMiddleware(function (\$middleware) { \$middleware->alias([\$name => {$view}]); \$middleware->alias(['view' => {$view}]);", '', $post('csrf'), []],
            'entry that cannot be read removed from a group' => ["{$form} \$middleware->removeFromGroup('form', \$entry);", '', $post('form'), [$missing]],
            'list that holds an entry that cannot be read removed from a group' => ["{$form} \$middleware->removeFromGroup('form', [\$entry]);", '', $post('form'), [$missing]],
            'alias that names the web group' => ["\$middleware->alias(['csrf' => 'web']);", '', $post('csrf'), [$missing]],
            'configurator a closure binds' => ["{$alias} \$trust = function () use (\$middleware) { \$middleware->append({$view}); }; \$trust();", '', $post('csrf'), []],
            'alias a callback registers before boot() does' => ['', "\$this->app->booted(fn () => Route::aliasMiddleware('csrf', ShareViewState::class)); Route::aliasMiddleware('csrf', FormTokenGuard::class);", $post('csrf'), [$missing]],
            'either of two classes without a CSRF name' => ["{$alias} if (\$strict) { \$middleware->alias(['csrf' => \\App\\Http\\Middleware\\SessionGuard::class]); }", '', $post('csrf'), [], ['app/Http/Middleware/SessionGuard.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass SessionGuard extends VerifyCsrfToken\n{\n}\n"]],

            // A name that mentions CSRF middleware counts by it while it is not settled
            'alias with a CSRF name registered out of sight' => ["\$middleware->alias(\$aliases); \$middleware->web(remove: DefaultCsrf::class, append: 'VerifyCsrfToken');", '', '', []],
            'alias with a CSRF name excluded as written' => ["\$middleware->alias(['VerifyCsrfToken' => {$guard}]);", "if (\$this->strict) { Route::aliasMiddleware('VerifyCsrfToken', ShareViewState::class); }", $post('VerifyCsrfToken', "'VerifyCsrfToken'"), [$stripped]],

            // Aliases given by a variable, or on anything but the configurator
            'alias in an array a variable holds and changes' => ["\$aliases = ['csrf' => {$guard}]; \$aliases['csrf'] = {$view}; \$middleware->alias(\$aliases);", '', $post('csrf'), [$missing]],
            'alias in an array beside another variable' => ["\$others = ['view' => {$view}]; \$aliases = ['csrf' => {$guard}]; \$middleware->alias(\$aliases);", '', $post('csrf'), []],
            'alias() on another object' => ["app('form.registry')->alias(['csrf' => {$guard}]);", '', $post('csrf'), [$missing]],
            'alias() on another class' => ["\\App\\Support\\FormRegistry::alias(['csrf' => {$guard}]);", '', $post('csrf'), [$missing]],

            // Changes to the entries of the web group
            'class replaced by named arguments' => ["\$middleware->replaceInGroup('web', search: DefaultCsrf::class, replace: {$guard});", '', '', []],
            'prepended class beside a later insert' => ["\$middleware->web(prepend: ['auth', DefaultCsrf::class]); \$middleware->insertBeforeInGroup('web', 'auth', [{$view}]); \$middleware->group('web', [{$session}]);", '', '', []],
            'replacement of a class the web group does not hold' => ["\$middleware->group('web', [{$session}]); \$middleware->replaceInGroup('web', DefaultCsrf::class, {$view});", '', '', [$redefined]],

            // Entries of the web group that cannot be read
            'unreadable removal beside a class the web group keeps' => ["\$middleware->group('web', [{$guard}, DefaultCsrf::class])->removeFromGroup('web', [DefaultCsrf::class, \$entry]);", '', '', ['critical: DefaultCsrf removed from web middleware group']],
            'replacement of a class in a list that cannot be read' => ["\$middleware->group('web', [\$entry]); \$middleware->replaceInGroup('web', DefaultCsrf::class, {$view});", '', '', ['high: DefaultCsrf replaced in web middleware group']],
            'removal of an alias from a list that cannot be read' => ["{$alias} \$middleware->group('web', [\$entry]); \$middleware->removeFromGroup('web', 'csrf');", '', '', []],

            // An alias() call another one in its chain replaces registers nothing
            'alias replaced in its chain' => ["\$middleware->group('web', [{$session}, 'csrf']); if (\$strict) { \$middleware->alias(['csrf' => {$token}])->alias(['csrf' => {$view}]); }", '', '', [$redefined]],

            // An exclusion is judged by what the route surely applies
            'class excluded beside one that may be added' => ["{$form} if (\$strict) { \$middleware->appendToGroup('form', {$token}); }", '', $post('form', $guard), [$stripped]],
            'other class excluded beside one that may be added' => ["{$form} if (\$strict) { \$middleware->appendToGroup('form', {$token}); }", '', $post('form', $token), []],
            'one of the classes an alias may name excluded' => ["{$alias} if (\$strict) { \$middleware->alias(['csrf' => {$token}]); }", '', $post('csrf', $guard), [$stripped]],
            'one of the classes an alias may name with parameters excluded' => ["{$alias} if (\$strict) { \$middleware->alias(['csrf' => {$token}]); }", '', $post('csrf:strict', "{$guard}.':strict'"), [$stripped]],
            'either class an alias may name' => ["{$alias} if (\$strict) { \$middleware->alias(['csrf' => {$token}]); }", '', $post('csrf'), []],
            'class beside an alias that may name it or another excluded' => ["{$alias} if (\$strict) { \$middleware->alias(['csrf' => {$token}]); } \$middleware->group('form', [{$guard}]);", '', $post('form', $token), []],
            'alias a group may hide excluded' => ["\$middleware->alias(['csrf' => {$guard}, 'form' => {$guard}]); if (\$strict) { \$middleware->group('form', [{$view}]); }", '', $post('csrf', "'form'"), [$stripped]],
            'excluded alias a flushed group hid' => ["\$middleware->alias(['csrf' => {$guard}, 'form' => {$guard}]); \$middleware->group('form', [{$view}]);", 'Route::flushMiddlewareGroups();', $post('csrf', "'form'"), [$stripped]],
            'excluded alias a provider takes for a group' => ["\$middleware->alias(['csrf' => {$guard}, 'form' => {$guard}]);", "Route::removeMiddlewareFromGroup('form', 'locale');", $post('csrf', "'form'"), [$stripped]],
            'group a provider edits excluded' => ["{$alias} \$middleware->group('form', ['csrf', 'locale']);", "Route::removeMiddlewareFromGroup('form', 'locale');", $post('csrf', "'form'"), [$stripped]],
            'web group that may hold the class excluded' => ["{$alias} if (\$strict) { \$middleware->group('form', [{$token}]); } \$middleware->group('web', [{$session}, 'csrf', 'form']);", '', "Route::post('/orders', OrderController::class)->middleware({$token})->withoutMiddleware('web');", [$stripped]],
            'web group whose class may be replaced excluded' => ["if (\$strict) { \$middleware->replaceInGroup('web', DefaultCsrf::class, []); }", '', "Route::post('/orders', OrderController::class)->middleware(DefaultCsrf::class)->withoutMiddleware('web');", ['high: DefaultCsrf replaced in web middleware group', $stripped]],
            'web group whose class may be removed excluded' => ['if ($strict) { $middleware->web(remove: DefaultCsrf::class); }', '', "Route::post('/orders', OrderController::class)->middleware(DefaultCsrf::class)->withoutMiddleware('web');", ['critical: DefaultCsrf removed from web middleware group', $stripped]],
            'web group whose class is replaced excluded' => ["\$middleware->web(replace: [DefaultCsrf::class => {$token}]);", '', "Route::post('/orders', OrderController::class)->middleware(DefaultCsrf::class)->withoutMiddleware('web');", []],
            'web group whose class is replaced excluded beside another subclass' => ["\$middleware->web(replace: [DefaultCsrf::class => {$token}]);", '', "Route::post('/orders', OrderController::class)->middleware({$guard})->withoutMiddleware('web');", []],
            'web group excluded with the class the route applies' => ['$middleware->web(remove: DefaultCsrf::class);', '', "Route::post('/orders', OrderController::class)->middleware(DefaultCsrf::class)->withoutMiddleware([DefaultCsrf::class, 'web']);", ['critical: DefaultCsrf removed from web middleware group', $stripped]],
            'web group with an unreadable prepend excluded' => ["\$middleware->group('web', [{$session}, {$guard}]); \$middleware->web(prepend: config('form.middleware'));", '', "Route::post('/orders', OrderController::class)->middleware({$token})->withoutMiddleware('web');", [$stripped]],
            'web group with an unreadable append excluded' => ["\$middleware->group('web', [{$session}, {$guard}]); \$middleware->appendToGroup('web', config('form.middleware'));", '', "Route::post('/orders', OrderController::class)->middleware({$token})->withoutMiddleware('web');", [$stripped]],
            'group a provider pushes to excluded' => [$form, "Route::pushMiddlewareToGroup('form', {$view});", "Route::post('/orders', OrderController::class)->middleware({$guard})->withoutMiddleware('form');", [$stripped]],
            'web group without the class excluded' => ['$middleware->web(remove: DefaultCsrf::class);', '', "Route::post('/orders', OrderController::class)->middleware({$guard})->withoutMiddleware('web');", ['critical: DefaultCsrf removed from web middleware group']],

            // A route on a group that holds a broken web group is judged as one on 'web' itself
            'route on the web group without the class' => ['$middleware->web(remove: DefaultCsrf::class);', '', $post('web'), ['critical: DefaultCsrf removed from web middleware group']],
            'route on a group of the web group without the class' => ["\$middleware->web(remove: DefaultCsrf::class); \$middleware->group('portal', ['web']);", '', $post('portal'), ['critical: DefaultCsrf removed from web middleware group']],

            // Only a name registered in sight is excluded with what it holds
            'alias excluded beside a group of a constant name' => ["\$middleware->alias(['auth' => {$view}]); \$middleware->group(RouteGroup::TENANT, [{$session}, DefaultCsrf::class]);", '', $post('web', "'auth'"), []],
            'alias excluded beside groups a loop names' => ["\$middleware->alias(['auth' => {$view}]); foreach (['admin', 'partner'] as \$name) { \$middleware->group(\$name, [{$session}, DefaultCsrf::class]); }", '', $post('web', "'auth'"), []],
            'alias excluded beside an alias of a constant name' => ["\$middleware->alias(['locale' => {$view}, Alias::CSRF => DefaultCsrf::class]);", '', $post('web', "'locale'"), []],
            'alias excluded beside a provider alias of a constant name' => ["\$middleware->group('web', [{$guard}]); \$middleware->alias(['locale' => {$view}]);", 'Route::aliasMiddleware(self::CSRF, FormTokenGuard::class);', $post('web', "'locale'"), []],
            'alias excluded beside a provider group of a constant name' => ["\$middleware->group('web', [{$guard}]); \$middleware->alias(['locale' => {$view}]);", 'Route::middlewareGroup(self::FORMS, [FormTokenGuard::class]);', $post('web', "'locale'"), []],
            'group excluded beside a provider group of a constant name' => ["\$middleware->group('web', [{$guard}]); \$middleware->group('portal', [{$view}]);", 'Route::middlewareGroup(self::FORMS, [FormTokenGuard::class]);', $post('web', "'portal'"), []],

            // What the web group holds beside it is not known, so the check may stay
            'web class excluded beside a group a provider defines' => ["{$alias} \$middleware->group('web', [{$session}, 'spa', 'csrf']);", "Route::middlewareGroup('spa', [\\Illuminate\\Foundation\\Http\\Middleware\\PreventRequestForgery::class.':x', {$token}]);", '', [], ['routes/web.php' => "<?php\n\nRoute::post('/orders', OrderController::class)->withoutMiddleware({$guard});\n"]],
            'written web class excluded beside a group a provider defines' => ["\$middleware->group('web', [{$session}, 'spa', {$guard}]);", "Route::middlewareGroup('spa', [{$token}]);", '', [$excluded], ['routes/web.php' => "<?php\n\nRoute::post('/orders', OrderController::class)->withoutMiddleware({$guard});\n"]],

            'group beside an empty one of any name' => ["{$alias} \$middleware->group(\$name, []);", '', $post('csrf'), [$missing]],
            'alias that may name the class excluded' => ["if (\$strict) { {$alias} } {$form}", '', $post('form', "'csrf'"), [$stripped]],
        ];
    }

    /**
     * Providers run in an order that is not known, so two that disagree leave an alias unsettled.
     */
    public function test_alias_two_providers_register_differently_is_not_credited(): void
    {
        $provider = fn (string $name, string $statements): string => "<?php\n\nnamespace App\\Providers;\n\nuse App\\Http\\Middleware\\FormTokenGuard;\nuse App\\Http\\Middleware\\ShareViewState;\nuse Illuminate\\Support\\Facades\\Route;\n\nclass {$name} extends \\Illuminate\\Support\\ServiceProvider\n{\n    public function boot(): void\n    {\n        {$statements}\n    }\n}\n";
        $guard = "Route::aliasMiddleware('csrf', FormTokenGuard::class);";
        $other = "Route::aliasMiddleware('csrf', ShareViewState::class);";

        $reported = fn (string $first, string $second): int => count($this->analyzeRouteFiles([
            ...self::aliasTargets(),
            'app/Providers/FirstServiceProvider.php' => $provider('FirstServiceProvider', $first),
            'app/Providers/SecondServiceProvider.php' => $provider('SecondServiceProvider', $second),
            'bootstrap/app.php' => $this->bootstrapConfiguring(''),
            'routes/partner.php' => "<?php\n\nRoute::post('/orders', OrderController::class)->middleware('csrf');\n",
        ])->getIssues());

        $this->assertSame(0, $reported($guard, $guard));
        $this->assertSame(0, $reported("{$other} {$guard}", $guard));
        $this->assertSame(1, $reported($other, "{$guard} {$guard}"));
        $this->assertSame(1, $reported("{$guard} {$guard}", $other));
    }

    /**
     * The finished group holds an entry that cannot be read, which may be CSRF middleware, so
     * the redefinition is not reported, as with that entry written in group() itself.
     */
    public function test_web_group_whose_entry_is_replaced_by_one_that_cannot_be_read_is_not_reported(): void
    {
        $group = "\$middleware->group('web', ['auth']);\n        ";

        $this->assertPassed($this->analyzeBootstrapMiddleware($group."\$middleware->replaceInGroup('web', 'auth', \$guard);"));
        $this->assertFailed($this->analyzeBootstrapMiddleware($group."\$middleware->replaceInGroup('web', 'auth', 'verified');"));
        // Beside an entry that stays, what is replaced is not in the group
        $this->assertFailed($this->analyzeBootstrapMiddleware($group."\$middleware->replaceInGroup('web', 'guest', \$guard);"));
    }

    /**
     * @dataProvider wholeNumberNameProvider
     *
     * @param  list<string>  $messages
     */
    #[DataProvider('wholeNumberNameProvider')]
    public function test_middleware_name_that_is_a_whole_number_is_read(string $statement, string $provider, array $messages): void
    {
        $result = $this->analyzeRouteFiles([
            ...self::aliasTargets(),
            'app/Providers/FormServiceProvider.php' => "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Support\\Facades\\Route;\n\nclass FormServiceProvider extends \\Illuminate\\Support\\ServiceProvider\n{\n    public function boot(): void\n    {\n        {$provider}\n    }\n}\n",
            'bootstrap/app.php' => $this->bootstrapConfiguring($statement),
            'routes/partner.php' => "<?php\n\nRoute::post('/orders', OrderController::class);\n",
        ]);

        $this->assertSame([...$messages, 'POST route in custom route file missing CSRF protection - no "web" middleware detected'], array_map(fn ($issue) => $issue->message, $result->getIssues()));
    }

    /**
     * Each case: the withMiddleware() statements, a provider's boot() statements, and the
     * messages reported before that of an unprotected route.
     *
     * @return array<string, array{string, string, list<string>}>
     */
    public static function wholeNumberNameProvider(): array
    {
        $guard = '\\App\\Http\\Middleware\\FormTokenGuard::class';

        return [
            'group' => ["\$middleware->group('2', ['auth']);", '', []],
            'group appended to' => ["\$middleware->appendToGroup('2', 'auth');", '', []],
            'alias that cannot be read' => ["\$middleware->alias(['1' => config('forms.guard')]);", '', []],
            'alias a provider may register' => ['$middleware->alias($aliases);', "if (\$this->app->isLocal()) { Route::aliasMiddleware('1', {$guard}); }", []],
            'alias a provider registers' => ["\$middleware->group('web', ['1']);", "Route::aliasMiddleware('1', {$guard});", []],
            'entry removed from the web group' => ["\$middleware->group('web', ['1'])->removeFromGroup('web', '1');", '', ['web middleware group redefined without CSRF middleware']],
            'entry replaced in the web group' => ["\$middleware->group('web', ['1'])->replaceInGroup('web', '1', 'auth');", '', ['web middleware group redefined without CSRF middleware']],
        ];
    }

    public function test_custom_file_loaded_through_an_api_group_with_a_session_is_reported(): void
    {
        $result = $this->analyzeRouteFiles([
            'bootstrap/app.php' => $this->bootstrapConfiguring("\$middleware->group('spa', [\\Illuminate\\Session\\Middleware\\StartSession::class, 'api']);"),
            'routes/partner.php' => "<?php\n\nRoute::middleware('spa')->group(base_path('routes/spa.php'));\n",
            'routes/spa.php' => "<?php\n\nRoute::post('/orders', OrderController::class);\n",
        ]);

        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('no "web" middleware detected', $result);
    }

    public function test_exclusion_beside_an_alias_a_provider_may_register_is_reported(): void
    {
        $files = [
            ...self::aliasTargets(),
            'app/Providers/FormServiceProvider.php' => "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Support\\Facades\\Route;\n\nclass FormServiceProvider extends \\Illuminate\\Support\\ServiceProvider\n{\n    public function boot(): void\n    {\n        if (\$this->app->isLocal()) {\n            Route::aliasMiddleware('locale', \\App\\Http\\Middleware\\ShareViewState::class);\n        }\n    }\n}\n",
        ];
        $alias = "\$middleware->alias(['csrf' => \\App\\Http\\Middleware\\FormTokenGuard::class]);";

        $this->assertTrue($this->webPhpExclusionReported("{$alias} \$middleware->group('web', ['csrf', 'locale']);", "'csrf'", files: $files, literal: true));

        // An exclusion has to remove every CSRF class the group may hold
        $either = "if (\$strict) { \$middleware->alias(['csrf' => \\App\\Http\\Middleware\\FormTokenGuard::class]); } \$middleware->group('web', ['csrf', 'locale']);";
        $this->assertTrue($this->webPhpExclusionReported($either, '\\App\\Http\\Middleware\\FormTokenGuard', files: $files));
        $this->assertFalse($this->webPhpExclusionReported($either, "'locale'", files: $files, literal: true));
    }

    public function test_replacement_by_a_possible_alias_is_graded_by_whether_its_name_is_read(): void
    {
        foreach ([['$aliases', Severity::High], ["['csrf' => config('form.guard')]", Severity::Medium]] as [$aliases, $severity]) {
            $result = $this->analyzeBootstrapMiddleware(
                "\$middleware->alias({$aliases});\n        \$middleware->group('web', [\\App\\Http\\Middleware\\VerifyCsrfToken::class]);\n        \$middleware->replaceInGroup('web', \\App\\Http\\Middleware\\VerifyCsrfToken::class, 'csrf');"
            );

            $this->assertSame(['VerifyCsrfToken replaced in web middleware group'], array_map(fn ($issue) => $issue->message, $result->getIssues()));
            $this->assertEquals($severity, $result->getIssues()[0]->severity);
        }
    }

    public function test_classes_read_do_not_carry_over_to_the_next_analysis(): void
    {
        $files = [
            ...self::aliasTargets(),
            'routes/partner.php' => "<?php\n\nRoute::post('/orders', OrderController::class)->middleware(\\App\\Http\\Middleware\\FormTokenGuard::class);\n",
        ];

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($this->createTempDirectory($files));
        $analyzer->setPaths(['routes']);
        $this->assertPassed($analyzer->analyze());

        $files['app/Http/Middleware/FormTokenGuard.php'] = "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass FormTokenGuard\n{\n}\n";
        $analyzer->setBasePath($this->createTempDirectory($files));
        $this->assertIssueCount(1, $analyzer->analyze());
    }

    public function test_excluded_web_group_removes_a_class_that_extends_what_it_holds(): void
    {
        $bootstrap = ['bootstrap/app.php' => $this->bootstrapConfiguring("\$middleware->group('web', [\\App\\Http\\Middleware\\VerifyCsrfToken::class]);")];
        $kernel = ['app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nclass Kernel extends \\Illuminate\\Foundation\\Http\\Kernel\n{\n    protected \$middleware = [];\n\n    protected \$middlewareGroups = ['web' => [\\App\\Http\\Middleware\\VerifyCsrfToken::class]];\n}\n"];
        $files = [
            ...self::aliasTargets(),
            'routes/partner.php' => "<?php\n\nRoute::post('/orders', OrderController::class)->middleware(\\App\\Http\\Middleware\\FormTokenGuard::class)->withoutMiddleware('web');\n",
        ];

        // One analyzer, as what the web group of one application holds says nothing about the next.
        // FormTokenGuard does not extend the application's VerifyCsrfToken, so it stays
        $analyzer = $this->createAnalyzer();
        $analyzer->setPaths(['routes']);
        foreach ([[$bootstrap, 0], [[], 1], [$kernel, 0]] as [$configuration, $reported]) {
            $analyzer->setBasePath($this->createTempDirectory([...$files, ...$configuration]));
            $this->assertIssueCount($reported, $analyzer->analyze());
        }
    }

    public function test_group_one_provider_removes_from_and_another_pushes_to_may_hold_the_class(): void
    {
        $provider = fn (string $name, string $statement): string => "<?php\n\nnamespace App\\Providers;\n\nuse App\\Http\\Middleware\\FormTokenGuard;\nuse Illuminate\\Support\\Facades\\Route;\n\nclass {$name} extends \\Illuminate\\Support\\ServiceProvider\n{\n    public function boot(): void\n    {\n        {$statement}\n    }\n}\n";
        $remove = "Route::removeMiddlewareFromGroup('form', FormTokenGuard::class);";
        $push = "Route::pushMiddlewareToGroup('form', FormTokenGuard::class);";

        foreach ([[$remove, $push], [$push, $remove]] as [$first, $second]) {
            $result = $this->analyzeRouteFiles([
                ...self::aliasTargets(),
                'app/Providers/FirstServiceProvider.php' => $provider('FirstServiceProvider', $first),
                'app/Providers/SecondServiceProvider.php' => $provider('SecondServiceProvider', $second),
                'bootstrap/app.php' => $this->bootstrapConfiguring("\$middleware->group('form', ['auth']);"),
                'routes/partner.php' => "<?php\n\nRoute::post('/orders', OrderController::class)->middleware(\\App\\Http\\Middleware\\FormTokenGuard::class)->withoutMiddleware('form');\n",
            ]);

            $this->assertIssueCount(1, $result);
            $this->assertHasIssueContaining('the CSRF middleware is excluded from it', $result);
        }
    }

    public function test_bootstrap_aliases_do_not_carry_over_to_the_next_analysis(): void
    {
        $files = [
            ...self::aliasTargets(),
            'bootstrap/app.php' => $this->bootstrapConfiguring("\$middleware->alias(['csrf' => \\App\\Http\\Middleware\\FormTokenGuard::class]); \$middleware->group('form', ['csrf']);"),
            'routes/partner.php' => "<?php\n\nRoute::post('/orders', OrderController::class)->middleware('csrf');\nRoute::post('/returns', ReturnController::class)->middleware('form');\n",
        ];

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($this->createTempDirectory($files));
        $analyzer->setPaths(['routes']);
        $this->assertPassed($analyzer->analyze());

        unset($files['bootstrap/app.php']);
        $analyzer->setBasePath($this->createTempDirectory($files));
        $this->assertIssueCount(2, $analyzer->analyze());
    }

    /**
     * Application middleware an alias may name: a CSRF class, a subclass without a CSRF name, and
     * a class that checks no token.
     *
     * @return array<string, string>
     */
    private static function aliasTargets(): array
    {
        $class = fn (string $name, string $parent): string => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass {$name} extends \\Illuminate\\{$parent}\n{\n}\n";

        return [
            'app/Http/Middleware/VerifyCsrfToken.php' => self::APP_VERIFY_CSRF_TOKEN,
            'app/Http/Middleware/FormTokenGuard.php' => $class('FormTokenGuard', 'Foundation\\Http\\Middleware\\VerifyCsrfToken'),
            'app/Http/Middleware/ShareViewState.php' => $class('ShareViewState', 'Cookie\\Middleware\\EncryptCookies'),
        ];
    }

    private function bootstrapConfiguring(string $statement): string
    {
        return "<?php\n\nuse Illuminate\\Foundation\\Application;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(web: __DIR__.'/../routes/web.php')\n    ->withMiddleware(function (\$middleware) {\n        {$statement}\n    })\n    ->create();\n";
    }

    public function test_removing_a_csrf_subclass_swapped_into_the_laravel_12_web_group_is_reported(): void
    {
        $tempDir = $this->createTempDirectory([
            'app/Http/Middleware/FormTokenGuard.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nuse Illuminate\\Foundation\\Http\\Middleware\\VerifyCsrfToken as Middleware;\n\nclass FormTokenGuard extends Middleware\n{\n}\n",
            'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withMiddleware(function (\$middleware) {\n        \$middleware->replaceInGroup('web', \\Illuminate\\Foundation\\Http\\Middleware\\ValidateCsrfToken::class, \\App\\Http\\Middleware\\FormTokenGuard::class);\n        \$middleware->removeFromGroup('web', \\App\\Http\\Middleware\\FormTokenGuard::class);\n    })\n    ->create();\n",
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['bootstrap']);

        $result = $this->onLaravelMajor(12, fn (): ResultInterface => $analyzer->analyze());

        $this->assertSame(['FormTokenGuard removed from web middleware group'], array_map(fn ($issue) => $issue->message, $result->getIssues()));
        $this->assertEquals(Severity::Critical, $result->getIssues()[0]->severity);
    }

    /**
     * Skip the test unless the running framework's default web group holds the CSRF middleware
     * of the given Laravel major: PreventRequestForgery from 13, ValidateCsrfToken before it.
     */
    private function skipUnlessDefaultWebGroupOf(int $laravelMajor): void
    {
        $running = app()->version();

        if (version_compare($running, '13.0.0', '>=') !== ($laravelMajor >= 13)) {
            $this->markTestSkipped(sprintf('Running on Laravel %s, whose default web group differs from Laravel %d.', $running, $laravelMajor));
        }
    }

    /**
     * Analyze a bootstrap/app.php whose withMiddleware() closure runs the statement, and imports
     * go after the file's own. A test given a Laravel major runs only where the default web
     * group matches it.
     */
    private function analyzeBootstrapMiddleware(string $statement, ?int $laravelMajor = null, string $import = ''): ResultInterface
    {
        if ($laravelMajor !== null) {
            $this->skipUnlessDefaultWebGroupOf($laravelMajor);
        }

        $bootstrap = <<<PHP
<?php

use Illuminate\\Foundation\\Application;{$import}

return Application::configure(basePath: dirname(__DIR__))
    ->withMiddleware(function (\$middleware) {
        {$statement}
    })
    ->create();
PHP;

        $files = [
            'bootstrap/app.php' => $bootstrap,
            'resources/views/form.blade.php' => '<form method="POST">@csrf</form>',
        ];

        $tempDir = $this->createTempDirectory($files);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['bootstrap', 'resources']);

        return $analyzer->analyze();
    }

    private function analyzeKernel(string $properties, string $import = '', string $extends = ''): ResultInterface
    {
        $kernel = <<<PHP
<?php

namespace App\\Http;

{$import}

class Kernel{$extends}
{
{$properties}
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Kernel.php' => $kernel,
            'resources/views/form.blade.php' => '<form method="POST">@csrf</form>',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app', 'resources']);

        return $analyzer->analyze();
    }

    private function analyzeKernelWebGroup(string $entry): ResultInterface
    {
        $kernel = <<<PHP
<?php

namespace App\\Http;

class Kernel
{
    protected \$middlewareGroups = [
        'web' => [
            {$entry}
        ],
    ];
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Http/Kernel.php' => $kernel,
            'resources/views/form.blade.php' => '<form method="POST">@csrf</form>',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app', 'resources']);

        return $analyzer->analyze();
    }

    // ==================== Route Middleware Tests (6 tests) ====================

    public function test_skips_api_routes_file(): void
    {
        $routes = <<<'PHP'
<?php

Route::post('/users', function () {
    // API route - no CSRF needed
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/api.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_warns_post_route_without_middleware(): void
    {
        $routes = <<<'PHP'
<?php

Route::post('/submit', function () {
    return 'submitted';
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/admin.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('route', $result);
    }

    public function test_detects_post_route_with_chained_middleware(): void
    {
        $routes = <<<'PHP'
<?php

Route::post('/submit', function () {
    return 'submitted';
})->middleware('auth');
PHP;

        $tempDir = $this->createTempDirectory(['routes/custom.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);

        $result = $analyzer->analyze();

        // Flags routes with 'auth' middleware (no CSRF protection) in custom route files
        $this->assertFailed($result);
    }

    public function test_passes_put_route_with_middleware(): void
    {
        $routes = <<<'PHP'
<?php

Route::put('/users/{id}', 'UserController@update')->middleware('web');
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_unprotected_route_in_group(): void
    {
        $routes = <<<'PHP'
<?php

Route::group([], function () {
    Route::post('/submit', function () {
        return 'submitted';
    });
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/custom.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('route', $result);
    }

    public function test_detects_multiple_unprotected_routes(): void
    {
        $routes = <<<'PHP'
<?php

Route::post('/route1', function () {});
Route::put('/route2', function () {});
Route::patch('/route3', function () {});
Route::delete('/route4', function () {});
PHP;

        $tempDir = $this->createTempDirectory(['routes/custom.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertCount(4, $result->getIssues());
    }

    public function test_skips_routes_in_web_php(): void
    {
        $routes = <<<'PHP'
<?php

Route::post('/submit', function () {
    return 'submitted';
});

Route::put('/update', function () {
    return 'updated';
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);

        $result = $analyzer->analyze();

        // routes/web.php automatically gets 'web' middleware globally, so no issues
        $this->assertPassed($result);
    }

    public function test_passes_route_with_web_middleware_array(): void
    {
        $routes = <<<'PHP'
<?php

Route::post('/submit', function () {
    return 'submitted';
})->middleware(['web', 'auth']);
PHP;

        $tempDir = $this->createTempDirectory(['routes/custom.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_fails_route_with_auth_middleware_only(): void
    {
        $routes = <<<'PHP'
<?php

Route::post('/submit', function () {
    return 'submitted';
})->middleware(['auth', 'verified']);
PHP;

        $tempDir = $this->createTempDirectory(['routes/custom.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('route', $result);
    }

    public function test_passes_nested_route_groups_with_web(): void
    {
        $routes = <<<'PHP'
<?php

Route::group(['middleware' => 'web'], function () {
    Route::post('/level1', function () {});

    Route::group(['prefix' => 'admin'], function () {
        Route::post('/level2', function () {});

        Route::group(['prefix' => 'settings'], function () {
            Route::post('/level3', function () {});
        });
    });
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/custom.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);

        $result = $analyzer->analyze();

        // All routes inside nested web groups should be protected
        $this->assertPassed($result);
    }

    public function test_passes_route_group_with_web_in_middleware_array(): void
    {
        $routes = <<<'PHP'
<?php

Route::group(['middleware' => ['web', 'auth']], function () {
    Route::post('/protected', function () {});
    Route::put('/update', function () {});
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/custom.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_detects_route_after_web_group_ends(): void
    {
        $routes = <<<'PHP'
<?php

Route::group(['middleware' => 'web'], function () {
    Route::post('/protected', function () {});
});

Route::post('/unprotected', function () {});
PHP;

        $tempDir = $this->createTempDirectory(['routes/custom.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues()); // Only the route outside the group
    }

    public function test_tracks_multiple_separate_web_groups(): void
    {
        $routes = <<<'PHP'
<?php

Route::group(['middleware' => 'web'], function () {
    Route::post('/group1', function () {});
});

Route::post('/between', function () {});

Route::group(['middleware' => 'web'], function () {
    Route::post('/group2', function () {});
});
PHP;

        $tempDir = $this->createTempDirectory(['routes/custom.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertCount(1, $result->getIssues()); // Only /between route
    }

    public function test_passes_route_with_web_after_another_middleware_in_array(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::post('/invoices', [InvoiceController::class, 'store'])->middleware(['auth', 'web']);
PHP);

        $this->assertPassed($result);
    }

    public function test_passes_route_with_web_as_a_later_middleware_argument(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::post('/invoices', [InvoiceController::class, 'store'])->middleware('auth', 'web');
PHP);

        $this->assertPassed($result);
    }

    public function test_fails_route_with_web_after_a_leading_middleware_array(): void
    {
        // Laravel reads a leading array as the whole list and drops the later arguments
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::post('/invoices', [InvoiceController::class, 'store'])->middleware(['auth'], 'web');
PHP);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
    }

    public function test_passes_route_group_with_web_after_another_middleware(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::group(['prefix' => 'billing', 'middleware' => ['auth', 'web']], function () {
    Route::post('/invoices', [InvoiceController::class, 'store']);
});
PHP);

        $this->assertPassed($result);
    }

    public function test_passes_fluent_route_group_with_web_middleware(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::middleware(['auth', 'web'])->prefix('billing')->group(function () {
    Route::post('/invoices', [InvoiceController::class, 'store']);
    Route::delete('/invoices/{invoice}', [InvoiceController::class, 'destroy']);
});
PHP);

        $this->assertPassed($result);
    }

    public function test_passes_route_after_nested_group_inside_web_group(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::group(['middleware' => 'web'], function () {
    Route::group(['prefix' => 'billing'], function () {
        Route::post('/invoices', [InvoiceController::class, 'store']);
    });

    Route::post('/receipts', [ReceiptController::class, 'store']);
});
PHP);

        $this->assertPassed($result);
    }

    public function test_route_does_not_borrow_web_middleware_from_next_statement(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::post('/invoices', [InvoiceController::class, 'store']);
Route::post('/receipts', [ReceiptController::class, 'store'])->middleware('web');
PHP);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame(3, $result->getIssues()[0]->location?->line);
    }

    public function test_web_group_on_one_line_covers_only_its_own_routes(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::middleware('web')->group(fn () => Route::post('/invoices', [InvoiceController::class, 'store']));

Route::post('/receipts', [ReceiptController::class, 'store']);
PHP);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame(5, $result->getIssues()[0]->location?->line);
    }

    public function test_commented_out_web_middleware_does_not_protect_route(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::post('/invoices', [InvoiceController::class, 'store'])
    // ->middleware('web')
    ->name('invoices.store');
PHP);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
    }

    public function test_ignores_commented_out_route(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

// Route::post('/invoices', [InvoiceController::class, 'store']);
/* Route::put('/invoices/{invoice}', [InvoiceController::class, 'update']); */
PHP);

        $this->assertPassed($result);
    }

    public function test_reports_multi_line_route_on_its_route_line(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::patch(
    '/invoices/{invoice}',
    [InvoiceController::class, 'update']
)->middleware('auth');
PHP);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $issue = $result->getIssues()[0];
        $this->assertSame(3, $issue->location?->line);
        $this->assertSame('PATCH route in custom route file missing CSRF protection - no "web" middleware detected', $issue->message);
    }

    public function test_reports_routes_sharing_a_line_once(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::post('/invoices', [InvoiceController::class, 'store']); Route::put('/invoices/{invoice}', [InvoiceController::class, 'update']);
PHP);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
    }

    public function test_passes_web_middleware_called_in_mixed_case(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::post('/invoices', [InvoiceController::class, 'store'])->Middleware('web');

Route::MIDDLEWARE('web')->group(function () {
    Route::post('/receipts', [ReceiptController::class, 'store']);
});
PHP);

        $this->assertPassed($result);
    }

    public function test_fails_route_excluding_csrf_middleware_inside_web_group(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::middleware('web')->group(function () {
    Route::post('/payments/callback', PaymentCallbackController::class)
        ->withoutMiddleware([VerifyCsrfToken::class]);
    Route::post('/payments/notify', PaymentNotifyController::class)->withoutMiddleware('web');
    Route::post('/payments', [PaymentController::class, 'store']);
});
PHP);

        $this->assertFailed($result);
        $this->assertIssueCount(2, $result);
        $this->assertSame(
            'POST route in custom route file missing CSRF protection - the CSRF middleware is excluded from it',
            $result->getIssues()[0]->message,
        );
        $this->assertSame(4, $result->getIssues()[0]->location?->line);
        $this->assertSame(6, $result->getIssues()[1]->location?->line);
    }

    public function test_fails_routes_in_group_excluding_csrf_middleware(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::middleware('web')->group(function () {
    Route::withoutMiddleware(ValidateCsrfToken::class)->group(function () {
        Route::post('/payments/callback', PaymentCallbackController::class);
    });

    Route::group(['excluded_middleware' => ['web']], function () {
        Route::post('/payments/notify', PaymentNotifyController::class);
    });
});
PHP);

        $this->assertFailed($result);
        $this->assertIssueCount(2, $result);
    }

    public function test_excluding_other_middleware_keeps_web_protection(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::middleware('web')->group(function () {
    Route::post('/payments', [PaymentController::class, 'store'])->withoutMiddleware('throttle');
});
PHP);

        $this->assertPassed($result);
    }

    public function test_fails_fluent_and_other_state_changing_route_forms(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::middleware('auth')->post('/invoices', [InvoiceController::class, 'store']);
Route::prefix('billing')->delete('/invoices/{invoice}', [InvoiceController::class, 'destroy']);
Route::match(['get', 'post'], '/search', SearchController::class);
Route::any('/hooks', HookController::class);
Route::resource('receipts', ReceiptController::class);
PHP);

        $this->assertFailed($result);
        $this->assertSame(
            ['POST', 'DELETE', 'MATCH', 'ANY', 'RESOURCE'],
            array_map(fn ($issue) => $issue->metadata['method'], $result->getIssues()),
        );
    }

    public function test_passes_read_only_match_and_resource_routes(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::match(['get', 'head'], '/reports', ReportController::class);
Route::resource('reports', ReportController::class)->only(['index', 'show']);
Route::resource('exports', ExportController::class)->except('store', 'update', 'destroy');
Route::get('/status', StatusController::class);
PHP);

        $this->assertPassed($result);
    }

    public function test_passes_read_only_resource_routes_filtered_by_options(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::resource('reports', ReportController::class, ['only' => ['index', 'show']]);
Route::resource('exports', ExportController::class, ['except' => ['store', 'update', 'destroy']]);
PHP);

        $this->assertPassed($result);
    }

    public function test_resource_only_call_replaces_only_option(): void
    {
        // PendingResourceRegistration::only() overwrites the 'only' option
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::resource('reports', ReportController::class, ['only' => ['index']])->only(['index', 'store']);
PHP);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
    }

    public function test_passes_resource_with_web_middleware_option(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::resource('receipts', ReceiptController::class, ['middleware' => ['auth', 'web']]);
PHP);

        $this->assertPassed($result);
    }

    public function test_resource_middleware_call_replaces_middleware_option(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::resource('receipts', ReceiptController::class, ['middleware' => 'web'])->middleware('auth');
PHP);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
    }

    public function test_resource_middleware_call_reads_only_its_first_argument(): void
    {
        // Unlike a route, a resource registration wraps one argument and ignores the rest
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::resource('receipts', ReceiptController::class)->middleware('auth', 'web');
PHP);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
    }

    public function test_resource_excluded_middleware_option_strips_csrf(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::middleware('web')->group(function () {
    Route::resource('receipts', ReceiptController::class, ['excluded_middleware' => [VerifyCsrfToken::class]]);
});
PHP);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('the CSRF middleware is excluded from it', $result);
    }

    public function test_passes_fluent_routes_with_web_middleware(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::middleware('web')->post('/invoices', [InvoiceController::class, 'store']);
Route::resource('receipts', ReceiptController::class)->middleware(['auth', 'web']);
PHP);

        $this->assertPassed($result);
    }

    public function test_passes_router_variable_group_with_web_attribute(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

$router->group(['middleware' => 'web'], function () use ($router) {
    $router->post('/invoices', [InvoiceController::class, 'store']);
});
PHP);

        $this->assertPassed($result);
    }

    public function test_fails_router_variable_route_without_web(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

$router->post('/invoices', [InvoiceController::class, 'store']);
$client->post('/invoices', ['amount' => 10]);
PHP);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
    }

    public function test_passes_web_group_with_variable_callback(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

$billingRoutes = function () {
    Route::post('/invoices', [InvoiceController::class, 'store']);
};

Route::middleware('web')->group($billingRoutes);
PHP);

        $this->assertPassed($result);
    }

    public function test_reassigned_variable_callback_binds_to_closure_assigned_before_group(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

$routes = function () {
    Route::post('/invoices', [InvoiceController::class, 'store']);
};
Route::middleware('web')->group($routes);

$routes = function () {
    Route::post('/receipts', [ReceiptController::class, 'store']);
};
Route::middleware('auth')->group($routes);
PHP);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame(9, $result->getIssues()[0]->location?->line);
    }

    public function test_reports_route_excluding_aliased_csrf_middleware(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

use App\Http\Middleware\VerifyCsrfToken as CsrfGuard;

Route::middleware('web')->group(function () {
    Route::post('/payments/callback', PaymentCallbackController::class)->withoutMiddleware(CsrfGuard::class);
});
PHP);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('the CSRF middleware is excluded from it', $result);
    }

    public function test_passes_routes_applying_csrf_middleware_directly(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

use Illuminate\Foundation\Http\Middleware\PreventRequestForgery;
use Illuminate\Session\Middleware\StartSession;

Route::post('/invoices', [InvoiceController::class, 'store'])
    ->middleware([StartSession::class, PreventRequestForgery::class]);

Route::group(['middleware' => [StartSession::class, VerifyCsrfToken::class]], function () {
    Route::post('/receipts', [ReceiptController::class, 'store']);
});
PHP);

        $this->assertPassed($result);
    }

    public function test_fails_group_with_variable_callback_without_web(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

$billingRoutes = function () {
    Route::post('/invoices', [InvoiceController::class, 'store']);
};

Route::middleware('auth')->group($billingRoutes);
PHP);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
    }

    public function test_passes_file_required_inside_web_group_of_custom_route_file(): void
    {
        $tempDir = $this->createTempDirectory([
            'routes/admin.php' => <<<'PHP'
<?php

Route::middleware('web')->group(function () {
    require __DIR__.'/admin-billing.php';
});

require __DIR__.'/admin-reports.php';
PHP,
            'routes/admin-billing.php' => <<<'PHP'
<?php

require __DIR__.'/admin-billing-refunds.php';

Route::post('/invoices', [InvoiceController::class, 'store']);
PHP,
            'routes/admin-billing-refunds.php' => <<<'PHP'
<?php

Route::post('/refunds', [RefundController::class, 'store']);
PHP,
            'routes/admin-reports.php' => <<<'PHP'
<?php

Route::post('/reports', [ReportController::class, 'store']);
PHP,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertStringEndsWith('admin-reports.php', (string) $result->getIssues()[0]->location?->file);
    }

    // ==================== Excluded CSRF in Covered Route Files ====================

    public function test_reports_web_php_route_excluding_csrf_middleware(): void
    {
        $result = $this->analyzeRouteFiles(['routes/web.php' => <<<'PHP'
<?php

use App\Http\Middleware\VerifyCsrfToken;

Route::post('/orders', [OrderController::class, 'store']);

Route::post('/orders/notify', OrderNotifyController::class)
    ->withoutMiddleware(VerifyCsrfToken::class);
PHP]);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $issue = $result->getIssues()[0];
        $this->assertSame('POST route excludes the CSRF middleware through withoutMiddleware() or excluded_middleware', $issue->message);
        $this->assertSame(Severity::High, $issue->severity);
        $this->assertSame(7, $issue->location?->line);
    }

    public function test_reports_web_php_group_excluding_web(): void
    {
        $result = $this->analyzeRouteFiles(['routes/web.php' => <<<'PHP'
<?php

Route::group(['excluded_middleware' => ['web']], function () {
    Route::delete('/sessions', [SessionController::class, 'destroy']);
    Route::get('/sessions', [SessionController::class, 'index']);
});
PHP]);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('DELETE route excludes the CSRF middleware', $result);
    }

    public function test_passes_web_php_route_excluding_other_middleware(): void
    {
        $result = $this->analyzeRouteFiles(['routes/web.php' => <<<'PHP'
<?php

Route::post('/orders', [OrderController::class, 'store'])->withoutMiddleware('auth');
PHP]);

        $this->assertPassed($result);
    }

    public function test_reports_excluded_csrf_in_file_registered_under_web_in_bootstrap(): void
    {
        $result = $this->analyzeRouteFiles([
            'bootstrap/app.php' => <<<'PHP'
<?php

use Illuminate\Foundation\Application;
use Illuminate\Support\Facades\Route;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        web: __DIR__.'/../routes/web.php',
        then: function () {
            Route::middleware('web')->group(base_path('routes/portal.php'));
        },
    )
    ->create();
PHP,
            'routes/web.php' => '<?php',
            'routes/portal.php' => <<<'PHP'
<?php

Route::post('/portal/messages', [MessageController::class, 'store']);
Route::put('/portal/hooks', HookController::class)->withoutMiddleware('web');
PHP,
        ]);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('PUT route excludes the CSRF middleware', $result);
    }

    /**
     * @dataProvider sharedRegistrarProvider
     *
     * @param  list<string>  $expected
     */
    #[DataProvider('sharedRegistrarProvider')]
    public function test_a_registrar_is_read_as_the_object_it_is(string $then, array $expected): void
    {
        $result = $this->analyzeRouteFiles([
            'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Support\\Facades\\Route;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(\n        web: __DIR__.'/../routes/web.php',\n        then: function () {\n            {$then}\n        },\n    )\n    ->create();\n",
            'routes/web.php' => '<?php',
            'routes/portal.php' => "<?php\n\nRoute::post('/portal/messages', [MessageController::class, 'store']);\n",
        ]);

        $this->assertSame($expected, array_map(fn ($issue) => $issue->message, $result->getIssues()));
    }

    /**
     * @return array<string, array{string, list<string>}>
     */
    public static function sharedRegistrarProvider(): array
    {
        $missing = ['POST route in custom route file missing CSRF protection - no "web" middleware detected'];

        return [
            'a copy shares the registrar' => ["\$a = Route::middleware('web');\n            \$b = \$a;\n            \$b->middleware('auth');\n            \$a->group(base_path('routes/portal.php'));", $missing],
            'attribute() replaces the middleware' => ["\$a = Route::middleware('web');\n            \$a->attribute('middleware', ['auth']);\n            \$a->group(base_path('routes/portal.php'));", $missing],
            'a middleware statement on the facade root router is discarded' => ["\$router = Route::getFacadeRoot();\n            \$router->middleware('web');\n            \$router->group([], base_path('routes/portal.php'));", $missing],
            'a middleware statement on the router is discarded' => ["\$router = app('router');\n            \$router->middleware('web');\n            \$router->group([], base_path('routes/portal.php'));", $missing],
            'held group attributes' => ["\$attrs = ['middleware' => 'web'];\n            Route::group(\$attrs, base_path('routes/portal.php'));", []],
            'a held middleware name' => ["\$mw = 'web';\n            Route::middleware(\$mw)->group(base_path('routes/portal.php'));", []],
        ];
    }

    public function test_reports_file_required_inside_group_excluding_csrf_in_web_php(): void
    {
        $result = $this->analyzeRouteFiles([
            'routes/web.php' => <<<'PHP'
<?php

use App\Http\Middleware\VerifyCsrfToken;

Route::withoutMiddleware(VerifyCsrfToken::class)->group(function () {
    require __DIR__.'/hooks.php';
});
PHP,
            'routes/hooks.php' => <<<'PHP'
<?php

Route::post('/hooks/billing', BillingHookController::class);
PHP,
        ]);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('the CSRF middleware is excluded from it', $result);
        $this->assertStringEndsWith('hooks.php', (string) $result->getIssues()[0]->location?->file);
    }

    public function test_excluding_the_framework_verify_csrf_token_keeps_laravel_13_protection(): void
    {
        // On Laravel 13 VerifyCsrfToken is an empty subclass of PreventRequestForgery, which the
        // web group holds, and excluding a subclass leaves its parent running
        $this->skipUnlessDefaultWebGroupOf(13);

        $result = $this->analyzeRouteFiles(['routes/web.php' => <<<'PHP'
<?php

use Illuminate\Foundation\Http\Middleware\PreventRequestForgery;
use Illuminate\Foundation\Http\Middleware\ValidateCsrfToken;
use Illuminate\Foundation\Http\Middleware\VerifyCsrfToken;

Route::post('/orders', OrderController::class)->withoutMiddleware(VerifyCsrfToken::class);
Route::post('/refunds', RefundController::class)->withoutMiddleware(ValidateCsrfToken::class);
Route::post('/hooks', HookController::class)->withoutMiddleware(PreventRequestForgery::class);
PHP]);

        $this->assertFailed($result);
        $this->assertSame([9], array_map(fn ($issue) => $issue->location?->line, $result->getIssues()));
    }

    public function test_excluding_the_framework_verify_csrf_token_strips_protection_before_laravel_13(): void
    {
        $this->skipUnlessDefaultWebGroupOf(12);

        $result = $this->analyzeRouteFiles(['routes/web.php' => <<<'PHP'
<?php

use Illuminate\Foundation\Http\Middleware\VerifyCsrfToken;

Route::post('/orders', OrderController::class)->withoutMiddleware(VerifyCsrfToken::class);
PHP]);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
    }

    public function test_excluding_the_framework_verify_csrf_token_strips_an_application_subclass(): void
    {
        // The application's own VerifyCsrfToken extends the framework's, so excluding the
        // framework class removes it on every version
        $result = $this->analyzeRouteFiles([
            'app/Http/Middleware/VerifyCsrfToken.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass VerifyCsrfToken extends \\Illuminate\\Foundation\\Http\\Middleware\\VerifyCsrfToken\n{\n}\n",
            'routes/web.php' => <<<'PHP'
<?php

use Illuminate\Foundation\Http\Middleware\VerifyCsrfToken;

Route::post('/orders', OrderController::class)->withoutMiddleware(VerifyCsrfToken::class);
PHP,
        ]);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
    }

    /**
     * @dataProvider webGroupCsrfExclusionProvider
     */
    #[DataProvider('webGroupCsrfExclusionProvider')]
    public function test_exclusion_is_matched_against_the_web_group_csrf_middleware(string $statement, string $excluded, bool $reported): void
    {
        $this->assertSame($reported, $this->webPhpExclusionReported($statement, $excluded));
    }

    public function test_excluding_the_versions_base_csrf_class_strips_a_subclass_in_the_web_group(): void
    {
        // Laravel 13 derives ValidateCsrfToken from PreventRequestForgery; earlier versions from VerifyCsrfToken
        $framework = '\\Illuminate\\Foundation\\Http\\Middleware\\';
        $group = "\$middleware->group('web', [{$framework}ValidateCsrfToken::class]);";
        $laravel13 = version_compare(app()->version(), '13.0.0', '>=');

        $this->assertSame($laravel13, $this->webPhpExclusionReported($group, "{$framework}PreventRequestForgery"));
        $this->assertSame(! $laravel13, $this->webPhpExclusionReported($group, "{$framework}VerifyCsrfToken"));
    }

    public function test_exclusion_of_a_class_removed_from_the_web_group_strips_nothing(): void
    {
        $app = '\\App\\Http\\Middleware\\VerifyCsrfToken';
        $framework = '\\Illuminate\\Foundation\\Http\\Middleware\\';

        $this->assertFalse($this->webPhpExclusionReported(
            "\$middleware->group('web', [{$app}::class, {$framework}ValidateCsrfToken::class]); \$middleware->web(remove: [{$app}::class]);",
            $app,
        ));
    }

    public function test_unreadable_web_group_entry_falls_back_to_the_assumed_csrf_class(): void
    {
        $this->assertTrue($this->webPhpExclusionReported(
            "\$middleware->group('web', [\$csrfMiddleware]);",
            '\\App\\Http\\Middleware\\VerifyCsrfToken',
        ));
    }

    /**
     * @dataProvider unreadableWebGroupListProvider
     */
    #[DataProvider('unreadableWebGroupListProvider')]
    public function test_unreadable_web_group_list_falls_back_to_the_assumed_csrf_class(string $statement): void
    {
        $this->assertTrue($this->webPhpExclusionReported($statement, '\\App\\Http\\Middleware\\VerifyCsrfToken'));
    }

    /**
     * Each case: a statement whose list may remove or replace CSRF middleware out of sight. An
     * append or prepend that cannot be read only adds entries (see
     * appendOnlySpreadExclusionProvider()).
     *
     * @return array<string, array{string}>
     */
    public static function unreadableWebGroupListProvider(): array
    {
        return [
            'web(remove:)' => ['$middleware->web(remove: $extra);'],
            'removeFromGroup()' => ["\$middleware->removeFromGroup('web', \$extra);"],
            'web(replace:)' => ['$middleware->web(replace: $map);'],
            'a replace key' => ['$middleware->web(replace: [$search => \\App\\Http\\Middleware\\VerifyCsrfToken::class]);'],
            'replaceInGroup()' => ["\$middleware->replaceInGroup('web', \$search, \\App\\Http\\Middleware\\VerifyCsrfToken::class);"],
        ];
    }

    public function test_web_group_configured_outside_a_closure_falls_back_to_the_assumed_csrf_class(): void
    {
        $result = $this->analyzeRouteFiles([
            'bootstrap/app.php' => <<<'PHP'
<?php

use App\Http\ConfigureMiddleware;
use Illuminate\Foundation\Application;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(web: __DIR__.'/../routes/web.php')
    ->withMiddleware(new ConfigureMiddleware)
    ->create();
PHP,
            'routes/web.php' => "<?php\n\nRoute::post('/orders', OrderController::class)->withoutMiddleware(\\App\\Http\\Middleware\\VerifyCsrfToken::class);\n",
        ]);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST route excludes the CSRF middleware', $result);
    }

    public function test_web_group_configured_in_an_arrow_function_is_modelled(): void
    {
        // The modelled group holds only ValidateCsrfToken, so excluding the application class removes nothing
        $result = $this->analyzeRouteFiles([
            'bootstrap/app.php' => <<<'PHP'
<?php

use Illuminate\Foundation\Application;
use Illuminate\Foundation\Http\Middleware\ValidateCsrfToken;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(web: __DIR__.'/../routes/web.php')
    ->withMiddleware(fn ($middleware) => $middleware->group('web', [ValidateCsrfToken::class]))
    ->create();
PHP,
            'routes/web.php' => "<?php\n\nRoute::post('/orders', OrderController::class)->withoutMiddleware(\\App\\Http\\Middleware\\VerifyCsrfToken::class);\n",
        ]);

        $this->assertPassed($result);
    }

    public function test_csrf_middleware_appended_to_the_web_group_counts(): void
    {
        $framework = '\\Illuminate\\Foundation\\Http\\Middleware\\';
        $app = '\\App\\Http\\Middleware\\VerifyCsrfToken';

        $this->assertTrue($this->webPhpExclusionReported(
            "\$middleware->group('web', [{$framework}ValidateCsrfToken::class]); \$middleware->web(remove: [{$framework}ValidateCsrfToken::class], append: [{$app}::class]);",
            "{$framework}VerifyCsrfToken",
        ));
    }

    public function test_application_csrf_class_is_matched_by_the_class_it_extends(): void
    {
        $framework = '\\Illuminate\\Foundation\\Http\\Middleware\\';
        $files = ['app/Http/Middleware/ValidateCsrfToken.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nuse Illuminate\\Foundation\\Http\\Middleware\\ValidateCsrfToken as Middleware;\n\nclass ValidateCsrfToken extends Middleware\n{\n}\n"];
        $group = "\$middleware->group('web', [\\App\\Http\\Middleware\\ValidateCsrfToken::class]);";

        // The framework's ValidateCsrfToken is its parent on every version; VerifyCsrfToken is
        // an ancestor only before Laravel 13
        $this->assertTrue($this->webPhpExclusionReported($group, "{$framework}ValidateCsrfToken", files: $files));
        $this->assertSame(
            version_compare(app()->version(), '13.0.0', '<'),
            $this->webPhpExclusionReported($group, "{$framework}VerifyCsrfToken", files: $files),
        );
    }

    public function test_application_prevent_request_forgery_subclass_keeps_protection_when_verify_csrf_token_is_excluded(): void
    {
        $this->skipUnlessDefaultWebGroupOf(13);

        $framework = '\\Illuminate\\Foundation\\Http\\Middleware\\';
        $this->assertFalse($this->webPhpExclusionReported(
            "\$middleware->web(replace: [{$framework}PreventRequestForgery::class => \\App\\Http\\Middleware\\PreventRequestForgery::class]);",
            "{$framework}VerifyCsrfToken",
            files: ['app/Http/Middleware/PreventRequestForgery.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass PreventRequestForgery extends \\Illuminate\\Foundation\\Http\\Middleware\\PreventRequestForgery\n{\n}\n"],
        ));
    }

    public function test_excluding_a_csrf_class_the_route_applies_itself_removes_it(): void
    {
        $result = $this->analyzeRouteFiles([
            'bootstrap/app.php' => <<<'PHP'
<?php

use Illuminate\Foundation\Application;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(web: __DIR__.'/../routes/web.php')
    ->withMiddleware(function ($middleware) {
    })
    ->create();
PHP,
            'app/Http/Middleware/VerifyCsrfToken.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass VerifyCsrfToken extends \\Illuminate\\Foundation\\Http\\Middleware\\VerifyCsrfToken\n{\n}\n",
            'routes/web.php' => '<?php',
            'routes/partner.php' => <<<'PHP'
<?php

use App\Http\Middleware\VerifyCsrfToken;
use Illuminate\Foundation\Http\Middleware\ValidateCsrfToken;

Route::middleware(['throttle:60,1', ValidateCsrfToken::class])->group(function () {
    Route::post('/hooks', HookController::class)->withoutMiddleware(ValidateCsrfToken::class);
});

Route::post('/orders', OrderController::class)->middleware(VerifyCsrfToken::class)->withoutMiddleware(VerifyCsrfToken::class);

Route::middleware(['web', VerifyCsrfToken::class])->group(function () {
    Route::post('/refunds', RefundController::class)->withoutMiddleware(VerifyCsrfToken::class);
});
PHP,
        ]);

        // The web group's own CSRF middleware still checks /refunds
        $this->assertFailed($result);
        $this->assertSame([7, 10], array_map(fn ($issue) => $issue->location?->line, $result->getIssues()));
        $this->assertHasIssueContaining('the CSRF middleware is excluded from it', $result);
    }

    public function test_csrf_class_a_covered_route_applies_survives_an_exclusion_of_the_web_group_class(): void
    {
        $result = $this->analyzeRouteFiles([
            'bootstrap/app.php' => <<<'PHP'
<?php

use Illuminate\Foundation\Application;
use Illuminate\Foundation\Http\Middleware\ValidateCsrfToken;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(web: __DIR__.'/../routes/web.php')
    ->withMiddleware(function ($middleware) {
        $middleware->group('web', [ValidateCsrfToken::class]);
    })
    ->create();
PHP,
            'routes/web.php' => <<<'PHP'
<?php

use App\Http\Middleware\VerifyCsrfToken;
use Illuminate\Foundation\Http\Middleware\ValidateCsrfToken;

// The route's own VerifyCsrfToken is not a ValidateCsrfToken, so it still checks the token
Route::post('/orders', OrderController::class)
    ->middleware(VerifyCsrfToken::class)
    ->withoutMiddleware(ValidateCsrfToken::class);
PHP,
        ]);

        $this->assertPassed($result);
    }

    public function test_excluding_web_removes_a_csrf_class_the_route_applies_when_the_group_is_not_modelled(): void
    {
        // Router::resolveMiddleware() expands an excluded 'web' to the group's members; without
        // bootstrap/app.php the group is assumed to hold the application's CSRF middleware
        $result = $this->analyzeRouteFiles([
            'app/Http/Middleware/VerifyCsrfToken.php' => self::APP_VERIFY_CSRF_TOKEN,
            'routes/partner.php' => "<?php\n\nRoute::post('/orders', OrderController::class)->middleware(\\App\\Http\\Middleware\\VerifyCsrfToken::class)->withoutMiddleware('web');\n",
        ]);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('the CSRF middleware is excluded from it', $result);
    }

    public function test_excluding_web_removes_a_csrf_class_only_when_it_extends_the_modelled_group_csrf_middleware(): void
    {
        $route = "->middleware(\\App\\Http\\Middleware\\VerifyCsrfToken::class)->withoutMiddleware('web'";
        $result = $this->analyzeRouteFiles([
            'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(then: function () {})\n    ->withMiddleware(function (\$middleware) {})\n    ->create();\n",
            'app/Http/Middleware/VerifyCsrfToken.php' => self::APP_VERIFY_CSRF_TOKEN,
            'routes/partner.php' => "<?php\n\nRoute::post('/orders', OrderController::class){$route});\n",
        ]);

        // The application class extends PreventRequestForgery, the default group's, only on Laravel 13
        if (version_compare(app()->version(), '13.0.0', '>=')) {
            $this->assertFailed($result);
            $this->assertHasIssueContaining('the CSRF middleware is excluded from it', $result);
        } else {
            $this->assertPassed($result);
        }
    }

    public function test_application_csrf_class_is_matched_through_every_parent(): void
    {
        $this->assertTrue($this->webPhpExclusionReported(
            "\$middleware->group('web', [\\App\\Http\\Middleware\\TenantVerifyCsrfToken::class]);",
            '\\Illuminate\\Foundation\\Http\\Middleware\\VerifyCsrfToken',
            files: [
                'app/Http/Middleware/TenantVerifyCsrfToken.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass TenantVerifyCsrfToken extends BaseVerifyCsrfToken\n{\n}\n",
                'app/Http/Middleware/BaseVerifyCsrfToken.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass BaseVerifyCsrfToken extends \\Illuminate\\Foundation\\Http\\Middleware\\VerifyCsrfToken\n{\n}\n",
            ],
        ));
    }

    public function test_file_the_api_routes_also_load_is_reported_when_a_web_load_strips_it(): void
    {
        $result = $this->analyzeRouteFiles([
            'bootstrap/app.php' => <<<'PHP'
<?php

use Illuminate\Foundation\Application;
use Illuminate\Support\Facades\Route;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        web: __DIR__.'/../routes/web.php',
        api: __DIR__.'/../routes/api.php',
        then: function () {
            Route::middleware('web')->withoutMiddleware('web')->group(base_path('routes/partner.php'));
        },
    )
    ->create();
PHP,
            // A file web.php requires is covered, so a group there that strips CSRF strips a web load
            'routes/web.php' => "<?php\n\nrequire __DIR__.'/account.php';\n",
            'routes/account.php' => <<<'PHP'
<?php

Route::withoutMiddleware('web')->group(function () {
    require __DIR__.'/shared-hooks.php';
});
PHP,
            // The stripped partner file passes its strip down to what it requires
            'routes/partner.php' => "<?php\n\nrequire __DIR__.'/shared-orders.php';\n",
            'routes/api.php' => "<?php\n\nrequire __DIR__.'/shared-hooks.php';\nrequire __DIR__.'/shared-orders.php';\n",
            'routes/shared-hooks.php' => "<?php\n\nRoute::post('/hooks', HookController::class);\n",
            'routes/shared-orders.php' => "<?php\n\nRoute::post('/orders', OrderController::class);\n",
        ]);

        $this->assertFailed($result);
        $files = array_map(fn ($issue) => basename((string) $issue->location?->file), $result->getIssues());
        sort($files);
        $this->assertSame(['shared-hooks.php', 'shared-orders.php'], $files);
        foreach ($result->getIssues() as $issue) {
            $this->assertStringContainsString('the CSRF middleware is excluded from it', $issue->message);
        }
    }

    public function test_strip_on_a_plain_load_removes_only_what_routes_apply_themselves(): void
    {
        $result = $this->analyzeRouteFiles([
            'bootstrap/app.php' => <<<'PHP'
<?php

use Illuminate\Foundation\Application;
use Illuminate\Support\Facades\Route;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(then: function () {
        Route::prefix('hooks')->group(base_path('routes/hooks.php'));
    })
    ->create();
PHP,
            'routes/hooks.php' => <<<'PHP'
<?php

Route::withoutMiddleware('web')->group(function () {
    Route::post('/inline', InlineHookController::class);
    require __DIR__.'/hooks-stripe.php';
});
PHP,
            'routes/hooks-stripe.php' => "<?php\n\nRoute::post('/stripe', StripeController::class);\nRoute::middleware('web')->post('/stripe/portal', StripePortalController::class);\n",
        ]);

        // No web load exists, so a route without 'web' is missing it rather than excluded from it
        $messages = [];
        foreach ($result->getIssues() as $issue) {
            $messages[basename((string) $issue->location?->file).':'.$issue->location?->line] = str_contains($issue->message, 'excluded from it') ? 'stripped' : 'missing';
        }
        ksort($messages);
        $this->assertSame(['hooks-stripe.php:3' => 'missing', 'hooks-stripe.php:4' => 'stripped', 'hooks.php:4' => 'missing'], $messages);
    }

    /**
     * @dataProvider plainStripAndCoverageOrderProvider
     */
    #[DataProvider('plainStripAndCoverageOrderProvider')]
    public function test_file_covered_and_plain_stripped_gives_the_same_verdict_in_any_order(string $shared, string $stripper): void
    {
        // The files' names change the order they are read in; the verdict must not change with it
        $result = $this->analyzeRouteFiles([
            'app/Providers/RouteServiceProvider.php' => <<<PHP
<?php

namespace App\\Providers;

use Illuminate\\Support\\Facades\\Route;

class RouteServiceProvider
{
    public function boot(): void
    {
        Route::middleware('web')->group(base_path('routes/web.php'));
        Route::prefix('partner')->group(base_path('routes/{$stripper}.php'));
    }
}
PHP,
            'routes/web.php' => "<?php\n\nrequire __DIR__.'/{$shared}.php';\n",
            "routes/{$stripper}.php" => "<?php\n\nRoute::withoutMiddleware('web')->group(function () {\n    require __DIR__.'/{$shared}.php';\n});\n",
            "routes/{$shared}.php" => "<?php\n\nRoute::post('/cart', CartController::class);\nrequire __DIR__.'/{$shared}-inner.php';\n",
            "routes/{$shared}-inner.php" => "<?php\n\nRoute::post('/checkout', CheckoutController::class);\n",
        ]);

        // The provider's partner load registers both files again without 'web'
        $lines = $this->issueLines($result);
        sort($lines);
        $this->assertSame(["{$shared}-inner.php:3", "{$shared}.php:3"], $lines);
        $this->assertHasIssueContaining('no "web" middleware detected', $result);
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function plainStripAndCoverageOrderProvider(): array
    {
        return [
            'shop and partner' => ['shop', 'partner'],
            'admin and zpartner' => ['admin', 'zpartner'],
            'store and legacy' => ['store', 'legacy'],
            'cart and tenant' => ['cart', 'tenant'],
        ];
    }

    public function test_csrf_exclusion_on_an_api_load_leaves_a_file_web_also_loads_protected(): void
    {
        // Laravel registers the file twice: the web copy keeps CSRF, the api copy never had it
        $result = $this->analyzeRouteFiles([
            'app/Providers/RouteServiceProvider.php' => <<<'PHP'
<?php

namespace App\Providers;

use App\Http\Middleware\VerifyCsrfToken;
use Illuminate\Support\Facades\Route;

class RouteServiceProvider
{
    public function boot(): void
    {
        Route::middleware('api')->withoutMiddleware(VerifyCsrfToken::class)->prefix('api')->group(base_path('routes/api.php'));
        Route::middleware('web')->group(base_path('routes/web.php'));
    }
}
PHP,
            'routes/web.php' => "<?php\n\nrequire __DIR__.'/shared.php';\n",
            'routes/api.php' => <<<'PHP'
<?php

require __DIR__.'/shared.php';

Route::withoutMiddleware('web')->group(function () {
    require __DIR__.'/shared-account.php';
});
PHP,
            'routes/shared.php' => "<?php\n\nrequire __DIR__.'/shared-child.php';\n\nRoute::post('/newsletter', NewsletterController::class);\n",
            'routes/shared-child.php' => "<?php\n\nRoute::post('/newsletter/confirm', NewsletterController::class);\n",
            'routes/shared-account.php' => "<?php\n\nRoute::post('/account', AccountController::class);\n",
        ]);

        $this->assertPassed($result);
    }

    public function test_route_in_an_api_file_that_applies_and_excludes_a_csrf_class_is_reported(): void
    {
        $result = $this->analyzeRouteFiles([
            'routes/api.php' => <<<'PHP'
<?php

use App\Http\Middleware\VerifyCsrfToken;

Route::post('/orders', OrderController::class)->middleware(VerifyCsrfToken::class)->withoutMiddleware(VerifyCsrfToken::class);
Route::post('/refunds', RefundController::class)->middleware(VerifyCsrfToken::class);
PHP,
        ]);

        $this->assertFailed($result);
        $this->assertSame([5], array_map(fn ($issue) => $issue->location?->line, $result->getIssues()));
        $this->assertHasIssueContaining('the CSRF middleware is excluded from it', $result);
    }

    public function test_strip_on_an_api_load_removes_web_a_route_applies_itself(): void
    {
        $result = $this->analyzeRouteFiles([
            'routes/api.php' => <<<'PHP'
<?php

Route::withoutMiddleware('web')->group(base_path('routes/hooks.php'));
PHP,
            'routes/hooks.php' => <<<'PHP'
<?php

Route::post('/plain', PlainHookController::class);
Route::middleware('web')->post('/own-web', OwnWebHookController::class);
PHP,
        ]);

        $this->assertFailed($result);
        $this->assertSame([4], array_map(fn ($issue) => $issue->location?->line, $result->getIssues()));
        $this->assertHasIssueContaining('the CSRF middleware is excluded from it', $result);
    }

    public function test_csrf_exclusion_on_an_api_load_removes_nothing(): void
    {
        // The api group never ran CSRF, so excluding it out of habit leaves the file an api file
        $result = $this->analyzeRouteFiles([
            'app/Providers/RouteServiceProvider.php' => <<<'PHP'
<?php

namespace App\Providers;

use App\Http\Middleware\VerifyCsrfToken;
use Illuminate\Support\Facades\Route;

class RouteServiceProvider
{
    public function boot(): void
    {
        Route::middleware('api')->prefix('api')->group(base_path('routes/api.php'));
        Route::middleware('api')->withoutMiddleware([VerifyCsrfToken::class])->prefix('webhooks')->group(base_path('routes/webhooks.php'));
    }
}
PHP,
            'routes/api.php' => <<<'PHP'
<?php

use App\Http\Middleware\VerifyCsrfToken;

Route::post('/orders', [OrderController::class, 'store']);
Route::withoutMiddleware(VerifyCsrfToken::class)->group(function () {
    require __DIR__.'/api-hooks.php';
});
PHP,
            'routes/api-hooks.php' => "<?php\n\nRoute::post('/hooks', HookController::class);\n",
            'routes/webhooks.php' => "<?php\n\nRoute::post('/stripe', StripeController::class);\n",
        ]);

        $this->assertPassed($result);
    }

    public function test_exclusion_written_with_a_leading_backslash_does_not_name_the_class(): void
    {
        // Router::resolveMiddleware() compares the strings exactly, and a class is not a subclass of itself
        $this->assertFalse($this->webPhpExclusionReported(
            "\$middleware->group('web', [\\App\\Http\\Middleware\\VerifyCsrfToken::class]);",
            "'\\App\\Http\\Middleware\\VerifyCsrfToken'",
            literal: true,
        ));

        $result = $this->analyzeRouteFile("<?php\n\nRoute::post('/orders', OrderController::class)->middleware(\\App\\Http\\Middleware\\VerifyCsrfToken::class)->withoutMiddleware('\\App\\Http\\Middleware\\VerifyCsrfToken');\n");

        $this->assertPassed($result);
    }

    /**
     * @dataProvider parameterisedExclusionProvider
     */
    #[DataProvider('parameterisedExclusionProvider')]
    public function test_exclusion_with_parameters_does_not_strip_an_unsettled_web_group(string $excluded): void
    {
        // Router::resolveMiddleware() drops 'Class:params' only for an entry of the same string
        $result = $this->analyzeRouteFiles(['routes/web.php' => "<?php\n\nRoute::post('/orders', OrderController::class)->withoutMiddleware({$excluded});\n"]);

        $this->assertPassed($result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function parameterisedExclusionProvider(): array
    {
        return [
            'a string' => ["'App\\Http\\Middleware\\VerifyCsrfToken:strict'"],
            'a concatenation' => ["\\App\\Http\\Middleware\\VerifyCsrfToken::class.':strict'"],
        ];
    }

    /**
     * @dataProvider bootstrapSubclassExclusionProvider
     */
    #[DataProvider('bootstrapSubclassExclusionProvider')]
    public function test_exclusion_removes_a_csrf_subclass_the_bootstrap_web_group_holds(string $statement, string $excluded): void
    {
        $this->skipUnlessDefaultWebGroupOf(13);

        $this->assertTrue($this->webPhpExclusionReported(
            $statement,
            $excluded,
            files: ['app/Http/Middleware/FormTokenGuard.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass FormTokenGuard extends \\Illuminate\\Foundation\\Http\\Middleware\\VerifyCsrfToken\n{\n}\n"],
        ));
    }

    /**
     * Each case: a withMiddleware() statement that leaves an own-named CSRF subclass in the web
     * group, and the class a routes/web.php route excludes, the subclass or its framework parent.
     *
     * @return array<string, array{string, string}>
     */
    public static function bootstrapSubclassExclusionProvider(): array
    {
        $guard = '\\App\\Http\\Middleware\\FormTokenGuard';
        $framework = '\\Illuminate\\Foundation\\Http\\Middleware\\PreventRequestForgery::class';
        $statements = [
            'group redefined with the subclass' => "\$middleware->group('web', [{$guard}::class]);",
            'CSRF middleware replaced with the subclass' => "\$middleware->web(replace: [{$framework} => {$guard}::class]);",
            'CSRF middleware removed and the subclass appended' => "\$middleware->web(remove: [{$framework}], append: [{$guard}::class]);",
        ];
        $exclusions = [
            'the subclass excluded' => $guard,
            'its framework parent excluded' => '\\Illuminate\\Foundation\\Http\\Middleware\\VerifyCsrfToken',
        ];

        $cases = [];
        foreach ($statements as $statementLabel => $statement) {
            foreach ($exclusions as $exclusionLabel => $excluded) {
                $cases["{$statementLabel}, {$exclusionLabel}"] = [$statement, $excluded];
            }
        }

        return $cases;
    }

    public function test_custom_route_file_applying_a_csrf_subclass_is_protected(): void
    {
        $guard = "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass FormTokenGuard extends \\Illuminate\\Foundation\\Http\\Middleware\\VerifyCsrfToken\n{\n}\n";

        $this->assertPassed($this->analyzeRouteFiles([
            'app/Http/Middleware/FormTokenGuard.php' => $guard,
            'routes/partner.php' => "<?php\n\nRoute::post('/orders', OrderController::class)->middleware(\\App\\Http\\Middleware\\FormTokenGuard::class);\n",
        ]));

        // Control: a class whose parents reach another framework class protects nothing
        $result = $this->analyzeRouteFiles([
            'app/Http/Middleware/FormTokenGuard.php' => str_replace('Foundation\\Http\\Middleware\\VerifyCsrfToken', 'Cookie\\Middleware\\EncryptCookies', $guard),
            'routes/partner.php' => "<?php\n\nRoute::post('/orders', OrderController::class)->middleware(\\App\\Http\\Middleware\\FormTokenGuard::class);\n",
        ]);
        $this->assertFailed($result);
        $this->assertHasIssueContaining('no "web" middleware detected', $result);
    }

    /**
     * @dataProvider routeMiddlewareAliasProvider
     */
    #[DataProvider('routeMiddlewareAliasProvider')]
    public function test_custom_route_middleware_is_read_by_the_alias_or_group_it_names(string $statement, string $route, ?string $message): void
    {
        $result = $this->analyzeRouteFiles([
            ...self::aliasTargets(),
            'bootstrap/app.php' => $this->bootstrapConfiguring($statement),
            'routes/partner.php' => "<?php\n\n{$route}\n",
        ]);

        if ($message === null) {
            $this->assertPassed($result);

            return;
        }

        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining($message, $result);
    }

    /**
     * Each case: the withMiddleware() statements, a route in a custom route file, and part of
     * the message reported, or null for none.
     *
     * @return array<string, array{string, string, string|null}>
     */
    public static function routeMiddlewareAliasProvider(): array
    {
        $guard = '\\App\\Http\\Middleware\\FormTokenGuard::class';
        $other = '\\App\\Http\\Middleware\\ShareViewState::class';
        $alias = "\$middleware->alias(['csrf' => {$guard}]);";
        $post = "Route::post('/orders', OrderController::class)";
        $missing = 'no "web" middleware detected';
        $excluded = 'the CSRF middleware is excluded from it';

        return [
            'alias' => [$alias, "{$post}->middleware('csrf');", null],
            'alias in a list' => [$alias, "{$post}->middleware(['web.x', 'csrf']);", null],
            'alias with parameters' => [$alias, "{$post}->middleware('csrf:strict');", null],
            'alias on a group around the route' => [$alias, "Route::middleware('csrf')->group(function () { {$post}; });", null],
            'alias on a resource' => [$alias, "Route::resource('orders', OrderController::class)->middleware('csrf');", null],
            'group holding the class' => ["\$middleware->group('form', [{$guard}]);", "{$post}->middleware('form');", null],
            'group holding the alias' => ["{$alias} \$middleware->group('form', ['csrf']);", "{$post}->middleware('form');", null],
            'group holding web' => ["\$middleware->group('form', ['web', {$other}]);", "{$post}->middleware('form');", null],
            'group holding the class beside an entry that cannot be read' => ["\$middleware->group('form', [\$entry, {$guard}]);", "{$post}->middleware('form');", null],

            'group the class is inserted into' => ["\$middleware->group('form', [{$other}]); \$middleware->insertBeforeInGroup('form', {$other}, {$guard});", "{$post}->middleware('form');", null],
            'alias() assigned to a variable' => ["\$m = \$middleware->alias(['csrf' => {$guard}]);", "{$post}->middleware('csrf');", null],

            'group the class is never inserted into' => ["\$middleware->group('form', [{$other}]); \$middleware->insertAfterInGroup('form', 'auth', {$guard});", "{$post}->middleware('form');", $missing],
            'no alias registered' => ['', "{$post}->middleware('csrf');", $missing],
            'alias of another class' => ["\$middleware->alias(['csrf' => {$other}]);", "{$post}->middleware('csrf');", $missing],
            'alias key that looks like CSRF middleware' => ["\$middleware->alias(['VerifyCsrfToken' => {$other}]);", "{$post}->middleware('VerifyCsrfToken');", $missing],
            'alias replaced by a later alias() call' => ["{$alias} \$middleware->alias(['view' => {$other}]);", "{$post}->middleware('csrf');", $missing],
            // Nothing proves a check runs, so the route stays reported
            'computed alias() argument' => ['$middleware->alias($aliases);', "{$post}->middleware('csrf');", $missing],
            'alias registered conditionally' => ["if (\$strict) { {$alias} }", "{$post}->middleware('csrf');", $missing],
            'group without CSRF middleware' => ["\$middleware->group('form', [{$other}]);", "{$post}->middleware('form');", $missing],
            'group that cannot be read' => ["\$middleware->group('form', \$entries);", "{$post}->middleware('form');", $missing],
            'empty group' => ["\$middleware->group('form', []);", "{$post}->middleware('form');", $missing],
            'web group with the alias excluded' => ["{$alias} \$middleware->group('web', ['csrf']);", "{$post}->middleware('web')->withoutMiddleware('csrf');", $excluded],
            'web group with a group holding web excluded' => ["\$middleware->group('form', ['web']);", "{$post}->middleware('web')->withoutMiddleware('form');", $excluded],
            'alias applied and excluded by its class' => [$alias, "{$post}->middleware('csrf')->withoutMiddleware({$guard});", $excluded],
            'class applied and excluded by its alias' => [$alias, "{$post}->middleware({$guard})->withoutMiddleware('csrf');", $excluded],
            'alias excluded with other parameters' => [$alias, "{$post}->middleware('csrf')->withoutMiddleware('csrf:strict');", null],
        ];
    }

    /**
     * @dataProvider aliasExclusionProvider
     */
    #[DataProvider('aliasExclusionProvider')]
    public function test_exclusion_is_matched_by_the_alias_or_group_it_names(string $statement, string $excluded, bool $reported): void
    {
        $default = version_compare(app()->version(), '13.0.0', '>=') ? 'PreventRequestForgery' : 'ValidateCsrfToken';

        $this->assertSame($reported, $this->webPhpExclusionReported(
            str_replace('DefaultCsrf', "\\Illuminate\\Foundation\\Http\\Middleware\\{$default}", $statement),
            $excluded,
            files: self::aliasTargets(),
            literal: true,
        ));
    }

    /**
     * Each case: the withMiddleware() statements, what a routes/web.php route excludes, and
     * whether that route is reported.
     *
     * @return array<string, array{string, string, bool}>
     */
    public static function aliasExclusionProvider(): array
    {
        $guard = '\\App\\Http\\Middleware\\FormTokenGuard::class';
        $other = '\\App\\Http\\Middleware\\ShareViewState::class';
        $alias = "\$middleware->alias(['csrf' => {$guard}]);";

        return [
            'alias of the class the default group holds' => ["\$middleware->alias(['csrf' => DefaultCsrf::class]);", "'csrf'", true],
            'alias of a subclass the default group does not hold' => [$alias, "'csrf'", false],
            'alias the group lists' => ["{$alias} \$middleware->group('web', ['csrf']);", "'csrf'", true],
            'class of the alias the group lists' => ["{$alias} \$middleware->group('web', ['csrf']);", $guard, true],
            'framework parent of the alias the group lists' => ["{$alias} \$middleware->group('web', ['csrf']);", '\\Illuminate\\Foundation\\Http\\Middleware\\VerifyCsrfToken::class', true],
            'alias of the class the group lists' => ["{$alias} \$middleware->group('web', [{$guard}]);", "'csrf'", true],
            'group holding the class' => ["\$middleware->group('form', [{$guard}]); \$middleware->group('web', [{$guard}]);", "'form'", true],
            'alias the group lists with other parameters' => ["{$alias} \$middleware->group('web', ['csrf:strict']);", "'csrf'", false],
            'alias the group lists with the same parameters' => ["{$alias} \$middleware->group('web', ['csrf:strict']);", "'csrf:strict'", true],
            'alias of another class' => ["\$middleware->alias(['csrf' => {$other}]);", "'csrf'", false],
            'no alias registered' => ['', "'csrf'", false],
            'alias that is not settled' => ['$middleware->alias($aliases);', "'csrf'", false],
            'application class while an insert cannot be read' => ["\$middleware->insertAfterInGroup('web', \\Illuminate\\Session\\Middleware\\StartSession::class, \$extra);", '\\App\\Http\\Middleware\\VerifyCsrfToken::class', false],
            'application class while an insert beside an unreadable entry' => ["\$middleware->insertAfterInGroup('web', \$entry, \$extra);", '\\App\\Http\\Middleware\\VerifyCsrfToken::class', false],
            'class inserted into the group' => ["\$middleware->group('web', [{$other}])->insertAfterInGroup('web', {$other}, {$guard});", $guard, true],
            'class beside an entry that is not settled' => ["\$middleware->alias(\$aliases); \$middleware->group('web', ['mystery', {$guard}]);", $guard, true],
        ];
    }

    public function test_bootstrap_aliases_beside_a_leftover_kernel_are_not_read(): void
    {
        $result = $this->analyzeRouteFiles([
            ...self::aliasTargets(),
            'app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nclass Kernel\n{\n    protected \$middlewareGroups = ['web' => [\\App\\Http\\Middleware\\VerifyCsrfToken::class]];\n}\n",
            'bootstrap/app.php' => $this->bootstrapConfiguring("\$middleware->alias(['csrf' => \\App\\Http\\Middleware\\FormTokenGuard::class]);"),
            'routes/partner.php' => "<?php\n\nRoute::post('/orders', OrderController::class)->middleware('csrf');\n",
        ]);

        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('no "web" middleware detected', $result);
    }

    /**
     * @dataProvider unsettledWebGroupSubclassExclusionProvider
     */
    #[DataProvider('unsettledWebGroupSubclassExclusionProvider')]
    public function test_unsettled_web_group_is_stripped_by_excluding_an_own_named_csrf_subclass(int $laravelMajor, string $source, string $excluded, bool $reported): void
    {
        $files = ['app/Http/Middleware/FormTokenGuard.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass FormTokenGuard extends \\Illuminate\\Foundation\\Http\\Middleware\\VerifyCsrfToken\n{\n}\n"];

        $this->assertSame($reported, $this->onLaravelMajor($laravelMajor, fn (): bool => $source === 'bootstrap'
            ? $this->webPhpExclusionReported(
                "\$extra = [];\n        \$middleware->group('web', [\\App\\Http\\Middleware\\FormTokenGuard::class]);\n        \$middleware->web(append: [...\$extra]);",
                $excluded,
                files: $files,
            )
            : $this->kernelExclusionReported(
                "    use Concerns\\Extra;\n\n    protected \$middlewareGroups = ['web' => [\\Illuminate\\Session\\Middleware\\StartSession::class, \\App\\Http\\Middleware\\FormTokenGuard::class]];",
                $excluded,
                $files,
            )));
    }

    /**
     * Each case: the Laravel major, whether bootstrap/app.php or a Kernel holds the web group
     * the analysis cannot settle (an unpacked append, or a trait), the class a routes/web.php
     * route excludes, and whether that route is reported.
     *
     * @return array<string, array{int, string, string, bool}>
     */
    public static function unsettledWebGroupSubclassExclusionProvider(): array
    {
        $guard = '\\App\\Http\\Middleware\\FormTokenGuard';
        $sibling = '\\Illuminate\\Foundation\\Http\\Middleware\\ValidateCsrfToken';

        return [
            'Laravel 12 bootstrap, the subclass excluded' => [12, 'bootstrap', $guard, true],
            'Laravel 13 bootstrap, the subclass excluded' => [13, 'bootstrap', $guard, true],
            'Laravel 12 Kernel, the subclass excluded' => [12, 'kernel', $guard, true],
            'Laravel 13 Kernel, the subclass excluded' => [13, 'kernel', $guard, true],
            // On Laravel 13 the framework's ValidateCsrfToken is no parent of the subclass
            'Laravel 13 bootstrap, a framework sibling excluded' => [13, 'bootstrap', $sibling, false],
            'Laravel 13 Kernel, a framework sibling excluded' => [13, 'kernel', $sibling, false],
        ];
    }

    public function test_spread_append_keeps_the_default_csrf_entry_so_excluding_a_subclass_strips_nothing(): void
    {
        $tempDir = $this->createTempDirectory([
            'app/Http/Middleware/FormTokenGuard.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass FormTokenGuard extends \\Illuminate\\Foundation\\Http\\Middleware\\VerifyCsrfToken\n{\n}\n",
            'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(web: __DIR__.'/../routes/web.php')\n    ->withMiddleware(function (\$middleware) {\n        \$extra = [];\n        \$middleware->web(append: [...\$extra]);\n    })\n    ->create();\n",
            'routes/web.php' => "<?php\n\nRoute::post('/orders', OrderController::class)->withoutMiddleware(\\App\\Http\\Middleware\\FormTokenGuard::class);\n",
        ]);
        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);
        $this->assertPassed($analyzer->analyze());
    }

    /**
     * @dataProvider appendOnlySpreadExclusionProvider
     */
    #[DataProvider('appendOnlySpreadExclusionProvider')]
    public function test_append_or_prepend_that_cannot_be_read_keeps_the_known_csrf_entries(int $laravelMajor, string $statement, string $excluded, bool $reported): void
    {
        $this->assertSame($reported, $this->onLaravelMajor($laravelMajor, fn (): bool => $this->webPhpExclusionReported(
            $statement,
            $excluded,
            files: ['app/Http/Middleware/FormTokenGuard.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass FormTokenGuard extends \\Illuminate\\Foundation\\Http\\Middleware\\VerifyCsrfToken\n{\n}\n"],
        )));
    }

    /**
     * Each case: the Laravel major, a withMiddleware() statement, the class a routes/web.php
     * route excludes, and whether that route is reported. Appends and prepends only add entries
     * (Middleware::getMiddlewareGroups()), so the default or the readable group's CSRF entry
     * stays, and excluding a class it does not equal or extend leaves the check running.
     *
     * @return array<string, array{int, string, string, bool}>
     */
    public static function appendOnlySpreadExclusionProvider(): array
    {
        $framework = '\\Illuminate\\Foundation\\Http\\Middleware\\';
        $append = "\$extra = [];\n        \$middleware->web(append: [...\$extra]);";
        $prepend = "\$extra = [];\n        \$middleware->prependToGroup('web', [...\$extra]);";
        $group = "\$extra = [];\n        \$middleware->group('web', [\\App\\Http\\Middleware\\FormTokenGuard::class]);\n        \$middleware->web(append: [...\$extra]);";
        $spreadGroup = "\$extra = [];\n        \$middleware->group('web', [...\$extra]);";

        return [
            'Laravel 12 append, an own-named subclass excluded' => [12, $append, '\\App\\Http\\Middleware\\FormTokenGuard', false],
            'Laravel 13 append, an own-named subclass excluded' => [13, $append, '\\App\\Http\\Middleware\\FormTokenGuard', false],
            'Laravel 13 prepend, an own-named subclass excluded' => [13, $prepend, '\\App\\Http\\Middleware\\FormTokenGuard', false],
            'Laravel 12 append, the application VerifyCsrfToken excluded' => [12, $append, '\\App\\Http\\Middleware\\VerifyCsrfToken', false],
            'Laravel 13 append, the application VerifyCsrfToken excluded' => [13, $append, '\\App\\Http\\Middleware\\VerifyCsrfToken', false],
            'Laravel 13 unreadable web(append:) list, the application VerifyCsrfToken excluded' => [13, '$middleware->web(append: $extra);', '\\App\\Http\\Middleware\\VerifyCsrfToken', false],
            'Laravel 13 unreadable appendToGroup() list, the application VerifyCsrfToken excluded' => [13, "\$middleware->appendToGroup('web', \$extra);", '\\App\\Http\\Middleware\\VerifyCsrfToken', false],
            // Excluding the default entry itself still removes it
            'Laravel 12 append, the default ValidateCsrfToken excluded' => [12, $append, "{$framework}ValidateCsrfToken", true],
            'Laravel 13 append, the default PreventRequestForgery excluded' => [13, $append, "{$framework}PreventRequestForgery", true],
            // A readable group keeps its own entry, which excluding it removes
            'Laravel 13 readable group with an append, its subclass excluded' => [13, $group, '\\App\\Http\\Middleware\\FormTokenGuard', true],
            'Laravel 13 append, ValidateCsrfToken excluded' => [13, $append, "{$framework}ValidateCsrfToken", false],
            'Laravel 13 append, ValidateCsrfToken excluded in lowercase' => [13, $append, '\\illuminate\\foundation\\http\\middleware\\validatecsrftoken', false],
            // A group that cannot be read leaves the version fallback, whose Laravel 13 check ignores case
            'Laravel 13 unreadable group, ValidateCsrfToken excluded' => [13, $spreadGroup, "{$framework}ValidateCsrfToken", false],
            'Laravel 13 unreadable group, ValidateCsrfToken excluded in lowercase' => [13, $spreadGroup, '\\illuminate\\foundation\\http\\middleware\\validatecsrftoken', false],
            'Laravel 13 unreadable group, PreventRequestForgery excluded in lowercase' => [13, $spreadGroup, '\\illuminate\\foundation\\http\\middleware\\preventrequestforgery', true],
            'Laravel 13 unreadable group, an own-named subclass excluded' => [13, $spreadGroup, '\\App\\Http\\Middleware\\FormTokenGuard', true],
        ];
    }

    public function test_exclusion_written_as_the_applied_string_removes_it(): void
    {
        $result = $this->analyzeRouteFile("<?php\n\nRoute::post('/orders', OrderController::class)->middleware('\\App\\Http\\Middleware\\VerifyCsrfToken')->withoutMiddleware('\\App\\Http\\Middleware\\VerifyCsrfToken');\n");

        $this->assertFailed($result);
        $this->assertHasIssueContaining('the CSRF middleware is excluded from it', $result);
    }

    public function test_exclusion_by_class_does_not_remove_an_applied_string_with_a_leading_backslash(): void
    {
        $result = $this->analyzeRouteFile("<?php\n\nRoute::post('/orders', OrderController::class)->middleware('\\App\\Http\\Middleware\\VerifyCsrfToken')->withoutMiddleware(\\App\\Http\\Middleware\\VerifyCsrfToken::class);\n");

        $this->assertPassed($result);
    }

    public function test_string_web_group_entry_with_a_leading_backslash_survives_excluding_its_class_in_bootstrap(): void
    {
        $this->assertFalse($this->webPhpExclusionReported(
            "\$middleware->group('web', ['\\App\\Http\\Middleware\\VerifyCsrfToken']);",
            '\\App\\Http\\Middleware\\VerifyCsrfToken',
        ));

        // Control: the same entry as Class::class is removed
        $this->assertTrue($this->webPhpExclusionReported(
            "\$middleware->group('web', [\\App\\Http\\Middleware\\VerifyCsrfToken::class]);",
            '\\App\\Http\\Middleware\\VerifyCsrfToken',
        ));
    }

    public function test_concatenated_bootstrap_web_group_entry_is_read(): void
    {
        // Read, the group keeps its application class; unread, any CSRF name strips it before Laravel 13
        $this->assertFalse($this->onLaravelMajor(12, fn (): bool => $this->webPhpExclusionReported(
            "\$middleware->group('web', [\\App\\Http\\Middleware\\VerifyCsrfToken::class, \\Illuminate\\Routing\\Middleware\\ThrottleRequests::class.':web']);",
            '\\Illuminate\\Foundation\\Http\\Middleware\\ValidateCsrfToken',
            files: ['app/Http/Middleware/VerifyCsrfToken.php' => self::APP_VERIFY_CSRF_TOKEN],
        )));

        // Read, a redefined group that holds no CSRF middleware beside the concatenation is reported
        $result = $this->analyzeBootstrapMiddleware("\$middleware->group('web', [\\Illuminate\\Cookie\\Middleware\\EncryptCookies::class, \\Illuminate\\Routing\\Middleware\\ThrottleRequests::class.':web']);");
        $this->assertSame(['web middleware group redefined without CSRF middleware'], array_map(fn ($issue) => $issue->message, $result->getIssues()));

        // Control: excluding the group's own class still removes it
        $this->assertTrue($this->onLaravelMajor(12, fn (): bool => $this->webPhpExclusionReported(
            "\$middleware->group('web', [\\App\\Http\\Middleware\\VerifyCsrfToken::class, \\Illuminate\\Routing\\Middleware\\ThrottleRequests::class.':web']);",
            '\\App\\Http\\Middleware\\VerifyCsrfToken',
            files: ['app/Http/Middleware/VerifyCsrfToken.php' => self::APP_VERIFY_CSRF_TOKEN],
        )));
    }

    public function test_route_exclusions_add_up_along_the_chain(): void
    {
        $result = $this->analyzeRouteFiles(['routes/web.php' => "<?php\n\nRoute::withoutMiddleware('web')->withoutMiddleware('throttle')->post('/orders', OrderController::class);\nRoute::post('/refunds', RefundController::class)->withoutMiddleware('web')->withoutMiddleware('throttle');\n"]);

        $this->assertFailed($result);
        $this->assertIssueCount(2, $result);
    }

    public function test_exclusion_from_a_web_group_without_csrf_middleware_removes_nothing(): void
    {
        // The redefined group is reported in bootstrap/app.php; the route has nothing left to lose
        $this->assertFalse($this->webPhpExclusionReported(
            "\$middleware->group('web', ['auth']);",
            '\\App\\Http\\Middleware\\VerifyCsrfToken',
        ));
    }

    public function test_application_parent_is_read_from_the_class_the_file_names(): void
    {
        // The file declares a helper class first; only the class named after the file is read
        $this->assertFalse($this->webPhpExclusionReported(
            "\$middleware->group('web', [\\App\\Http\\Middleware\\VerifyCsrfToken::class]);",
            '\\Illuminate\\Foundation\\Http\\Middleware\\ValidateCsrfToken',
            files: ['app/Http/Middleware/VerifyCsrfToken.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass CsrfHelper extends \\Illuminate\\Foundation\\Http\\Middleware\\ValidateCsrfToken\n{\n}\n\nclass VerifyCsrfToken extends \\Illuminate\\Foundation\\Http\\Middleware\\VerifyCsrfToken\n{\n}\n"],
        ));
    }

    public function test_exclusion_must_remove_every_csrf_middleware_in_the_web_group(): void
    {
        // The default CSRF middleware stays when only the appended application class is excluded
        $this->assertFalse($this->webPhpExclusionReported(
            '$middleware->web(append: [\\App\\Http\\Middleware\\VerifyCsrfToken::class]);',
            '\\App\\Http\\Middleware\\VerifyCsrfToken',
        ));
    }

    public function test_web_group_model_does_not_carry_over_to_the_next_analysis(): void
    {
        $this->assertFalse($this->webPhpExclusionReported(
            "\$middleware->group('web', [\\Illuminate\\Foundation\\Http\\Middleware\\ValidateCsrfToken::class]);",
            '\\App\\Http\\Middleware\\VerifyCsrfToken',
            $analyzer = $this->createAnalyzer(),
        ));

        // Without bootstrap/app.php the group is not modelled, and an application class counts
        $analyzer->setBasePath($this->createTempDirectory([
            'routes/web.php' => "<?php\n\nRoute::post('/orders', OrderController::class)->withoutMiddleware(\\App\\Http\\Middleware\\VerifyCsrfToken::class);\n",
        ]));
        $analyzer->setPaths(['routes']);

        $this->assertFailed($analyzer->analyze());
    }

    /**
     * @dataProvider kernelWebGroupCsrfExclusionProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('kernelWebGroupCsrfExclusionProvider')]
    public function test_exclusion_is_matched_against_the_kernel_web_group_csrf_middleware(int $laravelMajor, string $properties, string $excluded, bool $reported, array $files = [], bool $literal = false): void
    {
        $this->assertSame($reported, $this->onLaravelMajor($laravelMajor, fn (): bool => $this->kernelExclusionReported($properties, $excluded, $files, literal: $literal)));
    }

    /**
     * Each case: the Laravel major the analysis runs on, the Kernel's properties, the class a
     * routes/web.php route excludes, whether that route is reported, further files, and whether
     * the excluded value is the argument as written rather than a class name.
     *
     * @return array<string, array{0: int, 1: string, 2: string, 3: bool, 4?: array<string, string>, 5?: bool}>
     */
    public static function kernelWebGroupCsrfExclusionProvider(): array
    {
        $framework = '\\Illuminate\\Foundation\\Http\\Middleware\\';
        $app = '\\App\\Http\\Middleware\\VerifyCsrfToken';
        $web = fn (string $entries): string => "    protected \$middlewareGroups = [\n        'web' => [{$entries}],\n    ];";
        $chain = ['app/Http/Middleware/VerifyCsrfToken.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass VerifyCsrfToken extends Layer1\n{\n}\n"];
        foreach (range(1, 5) as $level) {
            $parent = $level < 5 ? 'Layer'.($level + 1) : "{$framework}VerifyCsrfToken";
            $chain["app/Http/Middleware/Layer{$level}.php"] = "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass Layer{$level} extends {$parent}\n{\n}\n";
        }
        $custom = fn (string $parent): array => ['app/Http/Middleware/CustomVerifyCsrfToken.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass CustomVerifyCsrfToken extends {$parent}\n{\n}\n"];

        return [
            // A sibling of the class the group holds leaves it running
            'Laravel 12 application class, sibling excluded' => [12, $web("{$app}::class"), "{$framework}ValidateCsrfToken", false, ['app/Http/Middleware/VerifyCsrfToken.php' => self::APP_VERIFY_CSRF_TOKEN]],
            'Laravel 12 application class, its framework parent excluded' => [12, $web("{$app}::class"), "{$framework}VerifyCsrfToken", true, ['app/Http/Middleware/VerifyCsrfToken.php' => self::APP_VERIFY_CSRF_TOKEN]],
            'Laravel 12 application class, itself excluded' => [12, $web("{$app}::class"), $app, true],
            'Laravel 12 framework class, itself excluded' => [12, $web("{$framework}ValidateCsrfToken::class"), "{$framework}ValidateCsrfToken", true],
            // Laravel 13 drops the class the group holds, though PreventRequestForgery is its default
            'Laravel 13 framework class, itself excluded' => [13, $web("{$framework}ValidateCsrfToken::class"), "{$framework}ValidateCsrfToken", true],
            'Laravel 13 PreventRequestForgery, itself excluded' => [13, $web("{$framework}PreventRequestForgery::class"), "{$framework}PreventRequestForgery", true],
            'Laravel 13 application class, itself excluded' => [13, $web("{$app}::class"), $app, true],
            'Laravel 13 two CSRF classes, one excluded' => [13, $web("{$framework}ValidateCsrfToken::class, {$framework}PreventRequestForgery::class"), "{$framework}ValidateCsrfToken", false],
            // An alias resolves to its class, from either alias property, and parameters are not part of it
            'Laravel 12 alias of an application class, sibling excluded' => [12, $web("'csrf'")."\n\n    protected \$middlewareAliases = ['csrf' => {$app}::class];", "{$framework}ValidateCsrfToken", false],
            'Laravel 12 routeMiddleware alias with parameters, sibling excluded' => [12, $web("'csrf:strict'")."\n\n    protected \$routeMiddleware = ['csrf' => {$app}::class];", "{$framework}ValidateCsrfToken", false],
            'Laravel 13 alias of a framework class, the class excluded' => [13, $web("'csrf'")."\n\n    protected \$middlewareAliases = ['csrf' => {$framework}ValidateCsrfToken::class];", "{$framework}ValidateCsrfToken", true],
            // A nested group contributes the CSRF middleware it holds
            'Laravel 13 nested group, its class excluded' => [13, "    protected \$middlewareGroups = [\n        'web' => ['session-stack'],\n        'session-stack' => [{$framework}ValidateCsrfToken::class],\n    ];", "{$framework}ValidateCsrfToken", true],
            'Laravel 12 nested group of an application class, sibling excluded' => [12, "    protected \$middlewareGroups = [\n        'web' => ['session-stack'],\n        'session-stack' => [{$app}::class],\n    ];", "{$framework}ValidateCsrfToken", false],
            // A class whose name only contains a CSRF name counts as CSRF middleware, as in bootstrap/app.php
            'Laravel 12 custom-named class, sibling of its parent excluded' => [12, $web('\\App\\Http\\Middleware\\CustomVerifyCsrfToken::class'), "{$framework}ValidateCsrfToken", false, $custom("{$framework}VerifyCsrfToken")],
            'Laravel 12 custom-named class, its framework parent excluded' => [12, $web('\\App\\Http\\Middleware\\CustomVerifyCsrfToken::class'), "{$framework}VerifyCsrfToken", true, $custom("{$framework}VerifyCsrfToken")],
            'Laravel 13 custom-named class, its framework grandparent excluded' => [13, $web('\\App\\Http\\Middleware\\CustomVerifyCsrfToken::class'), "{$framework}PreventRequestForgery", true, $custom("{$framework}ValidateCsrfToken")],
            'no exclusion' => [13, $web("{$framework}ValidateCsrfToken::class"), "{$framework}EncryptCookies", false],
            // An application class counts by the framework CSRF class its parents reach, whatever its name
            'Laravel 12 application class without a CSRF name, its framework parent excluded' => [12, $web('\\App\\Http\\Middleware\\TokenGuard::class'), "{$framework}VerifyCsrfToken", true, ['app/Http/Middleware/TokenGuard.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass TokenGuard extends {$framework}VerifyCsrfToken\n{\n}\n"]],
            'Laravel 12 application class beside a readable non-CSRF one, sibling excluded' => [12, $web("{$app}::class, \\App\\Http\\Middleware\\SealCookies::class"), "{$framework}ValidateCsrfToken", false, ['app/Http/Middleware/VerifyCsrfToken.php' => self::APP_VERIFY_CSRF_TOKEN, 'app/Http/Middleware/SealCookies.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass SealCookies extends \\Illuminate\\Cookie\\Middleware\\EncryptCookies\n{\n}\n"]],
            // A route cannot exclude global middleware, so the check runs whatever it excludes
            'Laravel 12 global CSRF class, itself excluded' => [12, "    protected \$middleware = [{$app}::class];\n\n".$web("{$app}::class"), $app, false, ['app/Http/Middleware/VerifyCsrfToken.php' => self::APP_VERIFY_CSRF_TOKEN]],
            'Laravel 12 global framework CSRF class, a web class excluded' => [12, "    protected \$middleware = [{$framework}ValidateCsrfToken::class];\n\n".$web("{$app}::class"), $app, false],
            // A web group entry 'web' in a map that may hold another 'web' key is not settled
            'Laravel 13 web group in an incomplete map, its class excluded' => [13, "    protected \$middlewareGroups = [\n        'web' => [{$framework}ValidateCsrfToken::class],\n        ...self::MORE_GROUPS,\n    ];", "{$framework}ValidateCsrfToken", false],
            // A chain deeper than the parents followed is not settled, so the version fallback judges it
            'Laravel 12 application class six parents deep, the framework class excluded' => [12, $web("{$app}::class"), "{$framework}VerifyCsrfToken", true, $chain],
            // Router::resolveMiddleware() matches an entry with parameters only by the same string
            'Laravel 12 alias with parameters, its class excluded' => [12, $web("'csrf:strict'")."\n\n    protected \$middlewareAliases = ['csrf' => {$app}::class];", $app, false],
            'Laravel 12 alias with parameters, the framework parent excluded' => [12, $web("'csrf:strict'")."\n\n    protected \$middlewareAliases = ['csrf' => {$app}::class];", "{$framework}VerifyCsrfToken", false],
            // Laravel drops empty and '0' parameters from a group entry, leaving the class itself
            'Laravel 12 class with empty parameters, the class excluded' => [12, $web("'App\\\\Http\\\\Middleware\\\\VerifyCsrfToken:'"), $app, true],
            'Laravel 12 alias with 0 as parameters, the class excluded' => [12, $web("'csrf:0'")."\n\n    protected \$middlewareAliases = ['csrf' => {$app}::class];", $app, true],
            // A class read from app/ whose parents do not reach CSRF middleware is not CSRF middleware
            'Laravel 12 application class beside one without a parent, sibling excluded' => [12, $web("{$app}::class, \\App\\Http\\Middleware\\SwitchLocale::class"), "{$framework}ValidateCsrfToken", false, ['app/Http/Middleware/VerifyCsrfToken.php' => self::APP_VERIFY_CSRF_TOKEN, 'app/Http/Middleware/SwitchLocale.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass SwitchLocale\n{\n}\n"]],
            'Laravel 12 application class beside one with a vendor parent, sibling excluded' => [12, $web("{$app}::class, \\App\\Http\\Middleware\\ShareViewState::class"), "{$framework}ValidateCsrfToken", false, ['app/Http/Middleware/VerifyCsrfToken.php' => self::APP_VERIFY_CSRF_TOKEN, 'app/Http/Middleware/ShareViewState.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass ShareViewState extends \\Acme\\Views\\Middleware\n{\n}\n"]],
            // A CSRF name does not make a class CSRF middleware once its parents reach another framework class
            'Laravel 12 CSRF-named class extending another framework class, the CSRF class excluded' => [12, $web("{$app}::class, \\App\\Http\\Middleware\\VerifyCsrfTokenHeader::class"), $app, true, ['app/Http/Middleware/VerifyCsrfToken.php' => self::APP_VERIFY_CSRF_TOKEN, 'app/Http/Middleware/VerifyCsrfTokenHeader.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass VerifyCsrfTokenHeader extends \\Illuminate\\Cookie\\Middleware\\EncryptCookies\n{\n}\n"]],
            // An application CSRF class read without a parent extends nothing an exclusion may name
            'Laravel 12 application class without a parent, the framework class excluded' => [12, $web("{$app}::class"), "{$framework}VerifyCsrfToken", false, ['app/Http/Middleware/VerifyCsrfToken.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass VerifyCsrfToken\n{\n}\n"]],
            'Laravel 12 application class without a parent, itself excluded' => [12, $web("{$app}::class"), $app, true, ['app/Http/Middleware/VerifyCsrfToken.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass VerifyCsrfToken\n{\n}\n"]],
            // The global check counts an application class by the CSRF class its parents reach
            'Laravel 12 global application class without a CSRF name, a web class excluded' => [12, "    protected \$middleware = [\\App\\Http\\Middleware\\TokenGuard::class];\n\n".$web("{$app}::class"), $app, false, ['app/Http/Middleware/TokenGuard.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass TokenGuard extends {$framework}VerifyCsrfToken\n{\n}\n"]],
            'Laravel 12 alias with parameters, the same string excluded' => [12, $web("'csrf:strict'")."\n\n    protected \$middlewareAliases = ['csrf' => {$app}::class];", "'App\\Http\\Middleware\\VerifyCsrfToken:strict'", true, [], true],
            // A Class::class.':params' entry reads as the string 'Class:params', as a literal one does
            'Laravel 12 application class beside a concatenated entry, sibling excluded' => [12, $web("{$app}::class, \\Illuminate\\Routing\\Middleware\\ThrottleRequests::class.':web'"), "{$framework}ValidateCsrfToken", false, ['app/Http/Middleware/VerifyCsrfToken.php' => self::APP_VERIFY_CSRF_TOKEN]],
            'Laravel 12 application class beside a concatenated entry, itself excluded' => [12, $web("{$app}::class, \\Illuminate\\Routing\\Middleware\\ThrottleRequests::class.':web'"), $app, true, ['app/Http/Middleware/VerifyCsrfToken.php' => self::APP_VERIFY_CSRF_TOKEN]],
            'Laravel 12 concatenated CSRF entry, its class excluded' => [12, $web("{$app}::class.':strict'"), $app, false, ['app/Http/Middleware/VerifyCsrfToken.php' => self::APP_VERIFY_CSRF_TOKEN]],
            'Laravel 12 concatenated CSRF entry, the same string excluded' => [12, $web("{$app}::class.':strict'"), "'App\\Http\\Middleware\\VerifyCsrfToken:strict'", true, ['app/Http/Middleware/VerifyCsrfToken.php' => self::APP_VERIFY_CSRF_TOKEN], true],
            // Any other concatenation stays unread, so the version fallback judges the exclusion
            'Laravel 12 application class beside a concatenation with a constant, sibling excluded' => [12, $web("{$app}::class, \\Illuminate\\Routing\\Middleware\\ThrottleRequests::class.self::LIMITER"), "{$framework}ValidateCsrfToken", true, ['app/Http/Middleware/VerifyCsrfToken.php' => self::APP_VERIFY_CSRF_TOKEN]],
            // Router::resolveMiddleware() drops an entry equal to an exclusion as written, or a subclass of one
            'Laravel 12 string entry with a leading backslash, the class excluded' => [12, $web("'{$app}'"), $app, false, ['app/Http/Middleware/VerifyCsrfToken.php' => self::APP_VERIFY_CSRF_TOKEN]],
            'Laravel 12 string entry with a leading backslash, the same string excluded' => [12, $web("'{$app}'"), "'{$app}'", true, ['app/Http/Middleware/VerifyCsrfToken.php' => self::APP_VERIFY_CSRF_TOKEN], true],
            'Laravel 12 string entry with a leading backslash, its framework parent excluded' => [12, $web("'{$app}'"), "{$framework}VerifyCsrfToken", true, ['app/Http/Middleware/VerifyCsrfToken.php' => self::APP_VERIFY_CSRF_TOKEN]],
            'Laravel 12 application class, the class excluded as a string with a leading backslash' => [12, $web("{$app}::class"), "'{$app}'", false, ['app/Http/Middleware/VerifyCsrfToken.php' => self::APP_VERIFY_CSRF_TOKEN], true],
            'Laravel 12 application class, its framework parent excluded as a string with a leading backslash' => [12, $web("{$app}::class"), "'{$framework}VerifyCsrfToken'", true, ['app/Http/Middleware/VerifyCsrfToken.php' => self::APP_VERIFY_CSRF_TOKEN], true],
            // Laravel's isSubclassOf() ignores case, so a parent written in lowercase is still matched
            'Laravel 12 application class with a lowercase framework parent, that parent excluded' => [12, $web('\\App\\Http\\Middleware\\FormTokenGuard::class'), "{$framework}ValidateCsrfToken", true, ['app/Http/Middleware/FormTokenGuard.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass FormTokenGuard extends \\illuminate\\foundation\\http\\middleware\\validatecsrftoken\n{\n}\n"]],
            'Laravel 13 application class with a lowercase framework parent, that parent excluded' => [13, $web('\\App\\Http\\Middleware\\FormTokenGuard::class'), "{$framework}ValidateCsrfToken", true, ['app/Http/Middleware/FormTokenGuard.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass FormTokenGuard extends \\illuminate\\foundation\\http\\middleware\\validatecsrftoken\n{\n}\n"]],
            'Laravel 13 application class with a lowercase framework parent, its sibling excluded' => [13, $web('\\App\\Http\\Middleware\\FormTokenGuard::class'), "{$framework}VerifyCsrfToken", false, ['app/Http/Middleware/FormTokenGuard.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass FormTokenGuard extends \\illuminate\\foundation\\http\\middleware\\validatecsrftoken\n{\n}\n"]],
        ];
    }

    /**
     * @dataProvider globalKernelCsrfRouteProvider
     *
     * @param  array<string, string>  $routes
     */
    #[DataProvider('globalKernelCsrfRouteProvider')]
    public function test_route_exclusion_cannot_remove_global_kernel_csrf_middleware(array $routes): void
    {
        $app = '\\App\\Http\\Middleware\\VerifyCsrfToken::class';

        $result = $this->onLaravelMajor(12, fn (): ResultInterface => $this->analyzeRouteFiles([
            ...$routes,
            'app/Http/Middleware/VerifyCsrfToken.php' => self::APP_VERIFY_CSRF_TOKEN,
            'app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nclass Kernel\n{\n    protected \$middleware = [{$app}];\n\n    protected \$middlewareGroups = ['web' => [{$app}]];\n}\n",
        ]));

        $this->assertPassed($result);
    }

    /**
     * Each case: route files whose routes exclude the CSRF middleware the global $middleware
     * also runs.
     *
     * @return array<string, array{array<string, string>}>
     */
    public static function globalKernelCsrfRouteProvider(): array
    {
        $app = '\\App\\Http\\Middleware\\VerifyCsrfToken::class';

        return [
            // The group strips what it loads; the global check still runs on it
            'a group excluding web that loads a file' => [[
                'routes/web.php' => "<?php\n\nRoute::withoutMiddleware('web')->group(base_path('routes/members.php'));\n",
                'routes/members.php' => "<?php\n\nRoute::middleware('web')->post('/members', MemberController::class);\n",
            ]],
            // The route applies the class itself and excludes it again, with no web group around it
            'a route in a plain file excluding the class it applies' => [[
                'routes/members.php' => "<?php\n\nRoute::middleware({$app})->withoutMiddleware({$app})->post('/members', MemberController::class);\n",
            ]],
        ];
    }

    /**
     * @dataProvider globalEntryNamedLikeCsrfProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('globalEntryNamedLikeCsrfProvider')]
    public function test_global_entry_counts_as_csrf_only_when_it_reaches_framework_csrf_middleware(string $entry, array $files = []): void
    {
        // Unproven, the global entry leaves the group to the version fallback, which reports the exclusion
        $this->assertTrue($this->onLaravelMajor(12, fn (): bool => $this->kernelExclusionReported(
            "    protected \$middleware = [{$entry}::class];\n\n    protected \$middlewareGroups = ['web' => [\\App\\Http\\Middleware\\VerifyCsrfToken::class]];",
            '\\App\\Http\\Middleware\\VerifyCsrfToken',
            ['app/Http/Middleware/VerifyCsrfToken.php' => self::APP_VERIFY_CSRF_TOKEN, ...$files],
        )));
    }

    /**
     * Each case: a global $middleware entry whose name holds a CSRF name, and further files.
     *
     * @return array<string, array{0: string, 1?: array<string, string>}>
     */
    public static function globalEntryNamedLikeCsrfProvider(): array
    {
        return [
            'a vendor class' => ['\\Acme\\Forms\\BypassVerifyCsrfTokenForHooks'],
            'an application class without a file' => ['\\App\\Http\\Middleware\\AuditVerifyCsrfTokenMisses'],
            'an application class without a parent' => ['\\App\\Http\\Middleware\\AuditVerifyCsrfTokenMisses', ['app/Http/Middleware/AuditVerifyCsrfTokenMisses.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass AuditVerifyCsrfTokenMisses\n{\n}\n"]],
        ];
    }

    /**
     * @dataProvider bootstrapBesideKernelProvider
     */
    #[DataProvider('bootstrapBesideKernelProvider')]
    public function test_kernel_web_group_is_modelled_only_while_bootstrap_uses_the_kernel(string $bootstrap, string $properties, string $excluded, bool $reported): void
    {
        $this->assertSame($reported, $this->onLaravelMajor(12, fn (): bool => $this->kernelExclusionReported(
            $properties,
            $excluded,
            ['bootstrap/app.php' => $bootstrap, 'app/Http/Middleware/VerifyCsrfToken.php' => self::APP_VERIFY_CSRF_TOKEN],
        )));
    }

    /**
     * Each case: bootstrap/app.php, the Kernel's properties, the class a routes/web.php route
     * excludes, and whether that route is reported. Application::configure() binds the
     * framework's Kernel, so the application's is not used and the version fallback applies.
     *
     * @return array<string, array{string, string, string, bool}>
     */
    public static function bootstrapBesideKernelProvider(): array
    {
        $app = '\\App\\Http\\Middleware\\VerifyCsrfToken';
        $configure = "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Foundation\\Configuration\\Middleware;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(web: __DIR__.'/../routes/web.php')\n    ->withMiddleware(function (Middleware \$middleware) {})\n    ->create();\n";
        $bound = "<?php\n\n\$app = new Illuminate\\Foundation\\Application(dirname(__DIR__));\n\n\$app->singleton(Illuminate\\Contracts\\Http\\Kernel::class, App\\Http\\Kernel::class);\n\nreturn \$app;\n";
        $web = "    protected \$middlewareGroups = ['web' => [{$app}::class]];";
        $global = "    protected \$middleware = [{$app}::class];\n\n{$web}";

        return [
            'leftover Kernel beside configure(), sibling excluded' => [$configure, $web, '\\Illuminate\\Foundation\\Http\\Middleware\\ValidateCsrfToken', true],
            'Kernel the application binds, sibling excluded' => [$bound, $web, '\\Illuminate\\Foundation\\Http\\Middleware\\ValidateCsrfToken', false],
            'Kernel the application binds with global CSRF, its class excluded' => [$bound, $global, $app, false],
        ];
    }

    /**
     * @dataProvider unsettledKernelWebGroupProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('unsettledKernelWebGroupProvider')]
    public function test_unsettled_kernel_web_group_keeps_the_version_fallback(string $properties, string $extends = '', array $files = []): void
    {
        // Settled, the group would keep its application class; unsettled, any CSRF name strips it before Laravel 13
        $this->assertTrue($this->onLaravelMajor(12, fn (): bool => $this->kernelExclusionReported(
            $properties,
            '\\Illuminate\\Foundation\\Http\\Middleware\\ValidateCsrfToken',
            $files,
            extends: $extends,
        )));
    }

    /**
     * @return array<string, array{0: string, 1?: string, 2?: array<string, string>}>
     */
    public static function unsettledKernelWebGroupProvider(): array
    {
        $app = '\\App\\Http\\Middleware\\VerifyCsrfToken::class';

        return [
            'an entry that may be an alias the incomplete map hides' => ["    protected \$middlewareGroups = ['web' => [{$app}, 'session-stack']];\n\n    protected \$middlewareAliases = [...self::ALIASES];"],
            'an entry that cannot be read' => ["    protected \$middlewareGroups = ['web' => [{$app}, self::EXTRA]];"],
            'a web group that cannot be read' => ["    protected \$middlewareGroups = ['web' => self::WEB];"],
            'a method that changes the middleware' => ["    protected \$middlewareGroups = ['web' => [{$app}]];\n\n    public function bootstrap(): void\n    {\n        \$this->middlewareGroups['web'][] = 'session-stack';\n    }"],
            // Every property is declared, but the parent may still change the middleware
            'a custom parent' => ["    protected \$middleware = [];\n\n    protected \$middlewareGroups = ['web' => [{$app}]];\n\n    protected \$middlewareAliases = [];\n\n    protected \$routeMiddleware = [];", ' extends BaseKernel'],
            'an application class whose parent cannot be read' => ["    protected \$middlewareGroups = ['web' => [{$app}, \\App\\Http\\Middleware\\TrimInput::class]];"],
            // A vendor parent named as CSRF middleware may extend it
            'an application class whose vendor parent has a CSRF name' => ["    protected \$middlewareGroups = ['web' => [{$app}, \\App\\Http\\Middleware\\FormGuard::class]];", '', ['app/Http/Middleware/FormGuard.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass FormGuard extends \\Acme\\Security\\VerifyCsrfToken\n{\n}\n"]],
            'a web group without CSRF middleware beside a CSRF alias' => ["    protected \$middlewareGroups = ['web' => []];\n\n    protected \$middlewareAliases = ['csrf' => \\Illuminate\\Foundation\\Http\\Middleware\\VerifyCsrfToken::class];"],
        ];
    }

    /**
     * Whether a routes/web.php route excluding $excluded is reported when app/Http/Kernel.php
     * declares $properties.
     *
     * @param  array<string, string>  $files  Further files, such as application middleware
     * @param  bool  $literal  Whether $excluded is the argument as written rather than a class name
     */
    private function kernelExclusionReported(string $properties, string $excluded, array $files = [], string $extends = '', bool $literal = false): bool
    {
        $tempDir = $this->createTempDirectory([
            ...$files,
            'app/Http/Kernel.php' => "<?php\n\nnamespace App\\Http;\n\nclass Kernel{$extends}\n{\n{$properties}\n}\n",
            'routes/web.php' => "<?php\n\nRoute::post('/orders', OrderController::class)->withoutMiddleware(".($literal ? $excluded : "{$excluded}::class").");\n",
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);

        foreach ($analyzer->analyze()->getIssues() as $issue) {
            if (str_ends_with($issue->location->file ?? '', 'routes/web.php')) {
                $this->assertStringContainsString('POST route excludes the CSRF middleware', $issue->message);

                return true;
            }
        }

        return false;
    }

    /**
     * Run $test with app()->version() reporting $laravelMajor. The installed framework covers its
     * own major; Laravel 12 is simulated by a container whose VERSION says so, with the real
     * config bound, and the real container is restored afterwards. Other majors are skipped.
     *
     * @template T
     *
     * @param  callable(): T  $test
     * @return T
     */
    private function onLaravelMajor(int $laravelMajor, callable $test): mixed
    {
        $real = app();

        if ((int) explode('.', $real->version())[0] === $laravelMajor) {
            return $test();
        }

        if ($laravelMajor !== 12) {
            $this->markTestSkipped(sprintf('Running on Laravel %s, which cannot simulate Laravel %d.', $real->version(), $laravelMajor));
        }

        // Constructing an Application makes it the container instance
        $simulated = new class($real->basePath()) extends LaravelApplication
        {
            const VERSION = '12.40.0';
        };
        $simulated->instance('config', $real->make('config'));

        try {
            return $test();
        } finally {
            LaravelApplication::setInstance($real);
        }
    }

    /**
     * Whether a routes/web.php route excluding $excluded is reported when bootstrap/app.php
     * configures the web group with $statement.
     *
     * @param  array<string, string>  $files  Further files, such as application middleware
     * @param  bool  $literal  Whether $excluded is the argument as written rather than a class name
     */
    private function webPhpExclusionReported(string $statement, string $excluded, ?CsrfAnalyzer $analyzer = null, array $files = [], bool $literal = false): bool
    {
        $tempDir = $this->createTempDirectory([
            ...$files,
            'bootstrap/app.php' => <<<PHP
<?php

use Illuminate\\Foundation\\Application;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(web: __DIR__.'/../routes/web.php')
    ->withMiddleware(function (\$middleware) {
        {$statement}
    })
    ->create();
PHP,
            'routes/web.php' => "<?php\n\nRoute::post('/orders', OrderController::class)->withoutMiddleware(".($literal ? $excluded : "{$excluded}::class").");\n",
        ]);

        $analyzer ??= $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);

        foreach ($analyzer->analyze()->getIssues() as $issue) {
            if (str_ends_with($issue->location->file ?? '', 'routes/web.php')) {
                $this->assertStringContainsString('POST route excludes the CSRF middleware', $issue->message);

                return true;
            }
        }

        return false;
    }

    /**
     * @return array<string, array{string, string, bool}>
     */
    public static function webGroupCsrfExclusionProvider(): array
    {
        $framework = '\\Illuminate\\Foundation\\Http\\Middleware\\';
        $app = '\\App\\Http\\Middleware\\VerifyCsrfToken';

        return [
            'the class the group holds' => ["\$middleware->group('web', [{$framework}ValidateCsrfToken::class]);", "{$framework}ValidateCsrfToken", true],
            'the framework parent of an application class' => ["\$middleware->group('web', [{$app}::class]);", "{$framework}VerifyCsrfToken", true],
            'an application class the group does not hold' => ['', $app, false],
            'the class with 0 as parameters' => ["\$middleware->group('web', ['App\\\\Http\\\\Middleware\\\\VerifyCsrfToken:0']);", $app, true],
            'a sibling the group does not extend' => ["\$middleware->group('web', [{$framework}ValidateCsrfToken::class]);", "{$framework}VerifyCsrfTokenAlias", false],
        ];
    }

    public function test_leftover_application_csrf_class_does_not_strip_the_laravel_13_web_group(): void
    {
        $this->skipUnlessDefaultWebGroupOf(13);

        $result = $this->analyzeRouteFiles([
            'bootstrap/app.php' => <<<'PHP'
<?php

use Illuminate\Foundation\Application;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(web: __DIR__.'/../routes/web.php')
    ->create();
PHP,
            'app/Http/Middleware/VerifyCsrfToken.php' => "<?php\n\nnamespace App\\Http\\Middleware;\n\nclass VerifyCsrfToken extends \\Illuminate\\Foundation\\Http\\Middleware\\VerifyCsrfToken\n{\n}\n",
            'routes/web.php' => "<?php\n\nRoute::post('/orders', OrderController::class)->withoutMiddleware(\\Illuminate\\Foundation\\Http\\Middleware\\VerifyCsrfToken::class);\n",
        ]);

        $this->assertPassed($result);
    }

    public function test_exclusion_in_a_file_bootstrap_registers_without_web_strips_what_it_requires(): void
    {
        $result = $this->analyzeRouteFiles([
            'bootstrap/app.php' => <<<'PHP'
<?php

use Illuminate\Foundation\Application;
use Illuminate\Support\Facades\Route;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        web: __DIR__.'/../routes/web.php',
        then: function () {
            Route::prefix('admin')->group(base_path('routes/admin.php'));
        },
    )
    ->create();
PHP,
            'routes/web.php' => '<?php',
            'routes/admin.php' => <<<'PHP'
<?php

Route::withoutMiddleware('web')->group(function () {
    require __DIR__.'/admin-hooks.php';
});
PHP,
            'routes/admin-hooks.php' => <<<'PHP'
<?php

Route::middleware('web')->group(function () {
    Route::post('/hooks', HookController::class);
});
PHP,
        ]);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('the CSRF middleware is excluded from it', $result);
        $this->assertStringEndsWith('admin-hooks.php', (string) $result->getIssues()[0]->location?->file);
    }

    public function test_require_in_a_file_nothing_loads_does_not_strip_a_covered_file(): void
    {
        $result = $this->analyzeRouteFiles([
            'bootstrap/app.php' => <<<'PHP'
<?php

use Illuminate\Foundation\Application;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(web: [__DIR__.'/../routes/web.php', __DIR__.'/../routes/shop.php'])
    ->create();
PHP,
            'routes/web.php' => '<?php',
            'routes/shop.php' => "<?php\n\nRoute::post('/cart', [CartController::class, 'store']);\n",
            'routes/legacy.php' => <<<'PHP'
<?php

Route::withoutMiddleware('web')->group(function () {
    require __DIR__.'/shop.php';
});
PHP,
        ]);

        $this->assertPassed($result);
    }

    public function test_require_in_a_file_nothing_loads_keeps_the_no_web_message(): void
    {
        $result = $this->analyzeRouteFiles([
            'routes/legacy.php' => <<<'PHP'
<?php

Route::withoutMiddleware('web')->group(function () {
    require __DIR__.'/admin.php';
});
PHP,
            'routes/admin.php' => "<?php\n\nRoute::post('/admin/users', [UserController::class, 'store']);\n",
        ]);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('POST route in custom route file missing CSRF protection - no "web" middleware detected', $result);
    }

    public function test_exclusion_in_a_file_loaded_through_a_require_chain_strips_what_it_requires(): void
    {
        $result = $this->analyzeRouteFiles([
            'routes/web.php' => "<?php\n\nrequire __DIR__.'/account.php';\n",
            'routes/account.php' => "<?php\n\nrequire __DIR__.'/account-billing.php';\n",
            'routes/account-billing.php' => <<<'PHP'
<?php

Route::withoutMiddleware('web')->group(function () {
    require __DIR__.'/account-hooks.php';
});
PHP,
            'routes/account-hooks.php' => "<?php\n\nRoute::post('/hooks/billing', BillingHookController::class);\n",
        ]);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertStringEndsWith('account-hooks.php', (string) $result->getIssues()[0]->location?->file);
        $this->assertHasIssueContaining('the CSRF middleware is excluded from it', $result);
    }

    public function test_exclusion_in_a_file_nothing_loads_does_not_cover_what_it_requires(): void
    {
        $result = $this->analyzeRouteFiles([
            'routes/legacy.php' => <<<'PHP'
<?php

Route::middleware('web')->group(function () {
    require __DIR__.'/legacy-admin.php';
});
PHP,
            'routes/legacy-admin.php' => <<<'PHP'
<?php

Route::withoutMiddleware('web')->group(function () {
    require __DIR__.'/legacy-hooks.php';
});
PHP,
            'routes/legacy-hooks.php' => "<?php\n\nRoute::post('/hooks', HookController::class);\n",
        ]);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('no "web" middleware detected', $result);
    }

    public function test_skips_files_the_api_routes_load_through_requires_and_group_paths(): void
    {
        $result = $this->analyzeRouteFiles([
            'bootstrap/app.php' => <<<'PHP'
<?php

use Illuminate\Foundation\Application;
use Illuminate\Support\Facades\Route;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        api: __DIR__.'/../routes/api.php',
        then: function () {
            Route::middleware('api')->prefix('v2')->group(base_path('routes/api-v2.php'));
        },
    )
    ->create();
PHP,
            'routes/api.php' => <<<'PHP'
<?php

Route::prefix('v1')->group(base_path('routes/api/v1.php'));
require __DIR__.'/api/legacy.php';
PHP,
            'routes/api/v1.php' => "<?php\n\nRoute::apiResource('orders', OrderController::class);\n",
            'routes/api/legacy.php' => "<?php\n\nrequire __DIR__.'/legacy/orders.php';\n",
            'routes/api/legacy/orders.php' => "<?php\n\nRoute::apiResource('orders', OrderController::class);\n",
            'routes/api-v2.php' => "<?php\n\nrequire __DIR__.'/api-v2-admin.php';\n",
            'routes/api-v2-admin.php' => "<?php\n\nRoute::apiResource('users', UserController::class);\n",
        ]);

        $this->assertPassed($result);
    }

    public function test_file_the_api_routes_load_inside_a_web_group_is_covered_not_skipped(): void
    {
        $result = $this->analyzeRouteFiles([
            'routes/api.php' => "<?php\n\nRoute::middleware('web')->group(base_path('routes/portal.php'));\n",
            'routes/portal.php' => <<<'PHP'
<?php

Route::post('/portal/messages', [MessageController::class, 'store']);
Route::post('/portal/hooks', HookController::class)->withoutMiddleware('web');
PHP,
        ]);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('POST route excludes the CSRF middleware', $result);
    }

    public function test_route_in_an_api_file_that_applies_web_and_excludes_csrf_is_reported(): void
    {
        $result = $this->analyzeRouteFiles([
            'routes/api.php' => <<<'PHP'
<?php

Route::prefix('v1')->group(base_path('routes/api/v1.php'));

Route::post('/orders', [OrderController::class, 'store']);
Route::middleware('web')->post('/spa/session', SpaSessionController::class)->withoutMiddleware('web');
PHP,
            'routes/api/v1.php' => <<<'PHP'
<?php

use App\Http\Middleware\VerifyCsrfToken;

Route::apiResource('orders', OrderController::class);
Route::middleware('web')->post('/spa/login', SpaLoginController::class)->middleware(VerifyCsrfToken::class)->withoutMiddleware(VerifyCsrfToken::class)->withoutMiddleware('web');
Route::middleware('web')->post('/spa/profile', SpaProfileController::class);
PHP,
        ]);

        // Plain api routes stay skipped; routes that bring 'web' and then exclude it are not
        $this->assertFailed($result);
        $lines = array_map(fn ($issue) => basename((string) $issue->location?->file).':'.$issue->location?->line, $result->getIssues());
        sort($lines);
        $this->assertSame(['api.php:6', 'v1.php:6'], $lines);
        $this->assertHasIssueContaining('the CSRF middleware is excluded from it', $result);
    }

    public function test_file_the_api_routes_load_through_a_stripping_web_group_is_reported(): void
    {
        $result = $this->analyzeRouteFiles([
            'routes/api.php' => <<<'PHP'
<?php

use App\Http\Middleware\VerifyCsrfToken;

Route::middleware('web')->withoutMiddleware('web')->group(base_path('routes/spa.php'));
Route::middleware('web')->withoutMiddleware(VerifyCsrfToken::class)->group(function () {
    require __DIR__.'/spa-admin.php';
});
PHP,
            'routes/spa.php' => "<?php\n\nRoute::post('/spa/orders', [OrderController::class, 'store']);\n",
            'routes/spa-admin.php' => "<?php\n\nRoute::post('/spa/users', [UserController::class, 'store']);\n",
        ]);

        $this->assertFailed($result);
        $this->assertIssueCount(2, $result);
        $this->assertHasIssueContaining('the CSRF middleware is excluded from it', $result);
    }

    public function test_file_the_api_routes_load_where_a_csrf_class_is_applied_is_not_api(): void
    {
        // On Laravel 13 excluding the class it applies leaves the group no CSRF, yet the load is
        // not an api load: the file is judged on its own routes
        $this->skipUnlessDefaultWebGroupOf(13);

        $result = $this->analyzeRouteFiles([
            'routes/api.php' => "<?php\n\nuse Illuminate\\Foundation\\Http\\Middleware\\ValidateCsrfToken;\n\nRoute::middleware(ValidateCsrfToken::class)->withoutMiddleware(ValidateCsrfToken::class)->group(base_path('routes/spa.php'));\n",
            'routes/spa.php' => "<?php\n\nRoute::post('/spa/orders', [OrderController::class, 'store']);\n",
        ]);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('no "web" middleware detected', $result);
    }

    public function test_route_file_group_list_loads_each_file_it_names(): void
    {
        $result = $this->analyzeRouteFiles([
            'routes/api.php' => "<?php\n\nRoute::prefix('v3')->group([__DIR__.'/api/v3.php', base_path('routes/api/v4.php')]);\n",
            'routes/api/v3.php' => "<?php\n\nRoute::apiResources(['orders' => OrderController::class]);\n",
            'routes/api/v4.php' => "<?php\n\nRoute::apiSingleton('profile', ProfileController::class)->creatable();\n",
            'routes/web.php' => <<<'PHP'
<?php

Route::withoutMiddleware('web')->group([
    base_path('routes/hooks.php'),
    function () {
        Route::post('/inline', InlineHookController::class);
    },
]);
PHP,
            'routes/hooks.php' => "<?php\n\nRoute::post('/hooks', HookController::class);\n",
        ]);

        // The api list's files are api files; the web list strips both its file and its closure
        $this->assertFailed($result);
        $files = array_map(fn ($issue) => basename((string) $issue->location?->file), $result->getIssues());
        sort($files);
        $this->assertSame(['hooks.php', 'web.php'], $files);
    }

    public function test_file_web_php_loads_through_a_group_path_is_covered(): void
    {
        $result = $this->analyzeRouteFiles([
            'routes/web.php' => "<?php\n\nRoute::prefix('billing')->group(base_path('routes/billing.php'));\n",
            'routes/billing.php' => "<?php\n\nRoute::post('/invoices', [InvoiceController::class, 'store']);\n",
        ]);

        $this->assertPassed($result);
    }

    public function test_without_middleware_reads_only_its_first_argument(): void
    {
        $result = $this->analyzeRouteFiles(['routes/web.php' => <<<'PHP'
<?php

use App\Http\Middleware\VerifyCsrfToken;

Route::post('/orders', OrderController::class)->withoutMiddleware('auth', VerifyCsrfToken::class);
Route::withoutMiddleware('auth', VerifyCsrfToken::class)->post('/refunds', RefundController::class);
PHP]);

        $this->assertPassed($result);
    }

    public function test_reads_bootstrap_registrations_when_the_project_path_contains_a_routes_directory(): void
    {
        $tempDir = $this->createTempDirectory([
            'routes/shop/bootstrap/app.php' => <<<'PHP'
<?php

use App\Http\Middleware\VerifyCsrfToken;
use Illuminate\Foundation\Application;
use Illuminate\Support\Facades\Route;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        then: function () {
            Route::middleware('web')->withoutMiddleware('web')->group(base_path('routes/partner.php'));
        },
    )
    ->create();
PHP,
            'routes/shop/routes/partner.php' => "<?php\n\nRoute::post('/orders', [OrderController::class, 'store']);\n",
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir.'/routes/shop');
        $analyzer->setPaths(['routes']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('the CSRF middleware is excluded from it', $result);
    }

    public function test_file_api_php_requires_inside_a_web_group_is_covered_not_skipped(): void
    {
        $result = $this->analyzeRouteFiles([
            'routes/api.php' => <<<'PHP'
<?php

Route::middleware('web')->group(function () {
    require __DIR__.'/portal.php';
});
PHP,
            'routes/portal.php' => <<<'PHP'
<?php

Route::post('/portal/messages', [MessageController::class, 'store']);
Route::post('/portal/hooks', HookController::class)->withoutMiddleware('web');
PHP,
        ]);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('POST route excludes the CSRF middleware', $result);
    }

    public function test_route_file_group_on_the_container_router_reads_its_registrar_middleware(): void
    {
        $result = $this->analyzeRouteFiles([
            'routes/admin.php' => <<<'PHP'
<?php

app()->make('router')->middleware('web')->middleware('auth')->group(function () {
    require __DIR__.'/admin-users.php';
});
PHP,
            'routes/admin-users.php' => "<?php\n\nRoute::post('/users', [UserController::class, 'store']);\n",
        ]);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertStringEndsWith('admin-users.php', (string) $result->getIssues()[0]->location?->file);
    }

    public function test_group_path_in_a_variable_callback_is_reached_by_the_group_running_it(): void
    {
        $result = $this->analyzeRouteFiles([
            'routes/web.php' => <<<'PHP'
<?php

$hooks = function () {
    Route::group([], base_path('routes/hooks.php'));
};
Route::withoutMiddleware('web')->group($hooks);
PHP,
            'routes/hooks.php' => "<?php\n\nRoute::post('/hooks', HookController::class);\n",
            'routes/portal.php' => <<<'PHP'
<?php

$portal = function () {
    Route::group([], base_path('routes/portal-web.php'));
};
Route::middleware('web')->group($portal);
PHP,
            'routes/portal-web.php' => "<?php\n\nRoute::post('/portal', PortalController::class);\n",
        ]);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertStringEndsWith('hooks.php', (string) $result->getIssues()[0]->location?->file);
        $this->assertHasIssueContaining('the CSRF middleware is excluded from it', $result);
    }

    public function test_group_path_in_a_stripping_group_strips_the_file_it_loads(): void
    {
        $result = $this->analyzeRouteFiles([
            'routes/web.php' => "<?php\n\nRoute::withoutMiddleware('web')->group(base_path('routes/hooks.php'));\n",
            'routes/hooks.php' => "<?php\n\nRoute::middleware('web')->post('/hooks', HookController::class);\n",
        ]);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('the CSRF middleware is excluded from it', $result);
    }

    public function test_file_the_api_routes_load_under_web_strips_what_it_requires_outside_web(): void
    {
        $result = $this->analyzeRouteFiles([
            'routes/api.php' => "<?php\n\nRoute::middleware('web')->group(base_path('routes/portal.php'));\n",
            'routes/portal.php' => <<<'PHP'
<?php

Route::withoutMiddleware('web')->group(function () {
    require __DIR__.'/portal-hooks.php';
});
PHP,
            'routes/portal-hooks.php' => "<?php\n\nRoute::post('/portal/hooks', HookController::class);\n",
        ]);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertStringEndsWith('portal-hooks.php', (string) $result->getIssues()[0]->location?->file);
    }

    // ==================== Router Roots Other Than Route:: ====================

    public function test_reads_web_group_opened_on_app_router(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

app('router')->middleware('web')->group(function () {
    Route::post('/orders', [OrderController::class, 'store']);
});

app()->make(\Illuminate\Routing\Router::class)->middleware('web')->group(function () {
    Route::post('/refunds', [RefundController::class, 'store']);
});
PHP);

        $this->assertPassed($result);
    }

    public function test_reports_routes_registered_on_other_router_roots(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

use Illuminate\Contracts\Routing\Registrar;
use Illuminate\Routing\Router;

app('router')->post('/orders', [OrderController::class, 'store']);
resolve(Router::class)->put('/orders', [OrderController::class, 'update']);
$this->router->patch('/orders', [OrderController::class, 'update']);

$register = function (Router $routes) {
    $routes->delete('/orders', [OrderController::class, 'destroy']);
};

function registerRefunds(Registrar $registrar): void
{
    $registrar->post('/refunds', [RefundController::class, 'store']);
}

$routes = app('router');
$routes->any('/payments', PaymentController::class);

$client->post('/orders', ['amount' => 10]);
$this->client->post('/orders', ['amount' => 10]);
PHP);

        $this->assertFailed($result);
        $this->assertSame(
            ['POST', 'PUT', 'PATCH', 'DELETE', 'POST', 'ANY'],
            array_map(fn ($issue) => $issue->metadata['method'], $result->getIssues()),
        );
    }

    public function test_reads_nullable_router_parameter_and_ignores_make_on_a_resolved_service(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

use Illuminate\Routing\Router;

$register = function (?Router $routes) {
    $routes->post('/orders', [OrderController::class, 'store']);
};

app('cache')->make('router')->post('/refunds', ['amount' => 10]);
PHP);

        $this->assertFailed($result);
        $this->assertSame([6], array_map(fn ($issue) => $issue->location?->line, $result->getIssues()));
    }

    public function test_reads_routes_on_a_variable_holding_the_container_router(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

$routes = app()->make('router');
$routes->post('/orders', [OrderController::class, 'store']);

app('\Illuminate\Routing\Router')->post('/refunds', [RefundController::class, 'store']);
PHP);

        $this->assertFailed($result);
        $this->assertSame([4, 6], array_map(fn ($issue) => $issue->location?->line, $result->getIssues()));
    }

    public function test_only_make_on_the_container_reads_as_the_router(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

app()->bind('router')->post('/orders', [OrderController::class, 'store']);
app()->make('router')->post('/refunds', [RefundController::class, 'store']);
PHP);

        $this->assertFailed($result);
        $this->assertSame([4], array_map(fn ($issue) => $issue->location?->line, $result->getIssues()));
    }

    public function test_reads_aliased_route_facade(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

use Illuminate\Support\Facades\Route as Routes;

Routes::middleware('web')->group(function () {
    Routes::post('/orders', [OrderController::class, 'store']);
});

Routes::post('/refunds', [RefundController::class, 'store']);
PHP);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame(9, $result->getIssues()[0]->location?->line);
    }

    public function test_group_callback_parameter_is_the_router(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::middleware('web')->group(function ($routes) {
    $routes->post('/orders', [OrderController::class, 'store']);
});

Route::middleware('auth')->group(function ($routes) {
    $routes->post('/refunds', [RefundController::class, 'store']);
});

$notify = function ($client) {
    $client->post('/hooks', ['event' => 'paid']);
};
PHP);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame(8, $result->getIssues()[0]->location?->line);
    }

    public function test_variable_group_callback_is_reached_by_groups_around_the_call_running_it(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

$billing = function ($routes) {
    $routes->post('/invoices', [InvoiceController::class, 'store']);
};

Route::middleware('web')->group(function () use ($billing) {
    Route::prefix('billing')->group($billing);
});
PHP);

        $this->assertPassed($result);
    }

    public function test_only_the_first_group_callback_parameter_is_the_router(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::middleware('auth')->group(function ($routes, $client) {
    $client->post('/hooks', ['event' => 'paid']);
});
PHP);

        $this->assertPassed($result);
    }

    public function test_router_variable_captured_by_closure_and_arrow_function(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

$routes = app('router');

$register = function () use ($routes) {
    $routes->post('/orders', [OrderController::class, 'store']);
};

$registerRefunds = fn () => $routes->post('/refunds', [RefundController::class, 'store']);

$detached = function () {
    $routes->post('/payments', [PaymentController::class, 'store']);
};
PHP);

        $this->assertFailed($result);
        $this->assertSame([6, 9], array_map(fn ($issue) => $issue->location?->line, $result->getIssues()));
    }

    public function test_reassigned_router_variable_no_longer_reads_as_router(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

$routes = app('router');
$routes->post('/orders', [OrderController::class, 'store']);

$routes = new HttpClient;
$routes->post('/hooks', ['event' => 'paid']);
PHP);

        $this->assertFailed($result);
        $this->assertSame([4], array_map(fn ($issue) => $issue->location?->line, $result->getIssues()));
    }

    public function test_variable_group_callback_parameter_is_the_router(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

$billing = function ($routes) {
    $routes->post('/invoices', [InvoiceController::class, 'store']);
};
Route::prefix('billing')->group($billing);

$orders = function ($routes) {
    $routes->post('/orders', [OrderController::class, 'store']);
};
Route::middleware('web')->group($orders);
PHP);

        $this->assertFailed($result);
        $this->assertSame([4], array_map(fn ($issue) => $issue->location?->line, $result->getIssues()));
    }

    // ==================== Resource Forms ====================

    public function test_reports_api_resource_and_plural_resource_forms(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::apiResource('orders', OrderController::class);
Route::resources(['invoices' => InvoiceController::class]);
Route::apiResources(['receipts' => ReceiptController::class]);
Route::softDeletableResources(['refunds' => RefundController::class]);
Route::middleware('auth')->apiResource('payments', PaymentController::class);
PHP);

        $this->assertFailed($result);
        $this->assertSame(
            [3, 4, 5, 6, 7],
            array_map(fn ($issue) => $issue->location?->line, $result->getIssues()),
        );
        $this->assertSame('RESOURCE', $result->getIssues()[0]->metadata['method']);
    }

    public function test_passes_read_only_api_resource_and_plural_resource_forms(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::apiResource('orders', OrderController::class)->only(['index', 'show']);
Route::apiResource('refunds', RefundController::class, ['except' => ['store', 'update', 'destroy']]);
Route::resources(['invoices' => InvoiceController::class], ['only' => ['index']]);
Route::apiResources(['receipts' => ReceiptController::class], ['except' => ['store', 'update', 'destroy']]);
Route::resources([]);
Route::resources($resources);
Route::apiResource('payments', PaymentController::class)->middleware('web');
Route::resources(['credits' => CreditController::class], ['middleware' => 'web']);
PHP);

        $this->assertPassed($result);
    }

    public function test_reports_singleton_update_and_creatable_writes(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::singleton('profile', ProfileController::class);
Route::apiSingleton('settings', SettingsController::class)->creatable()->except('update');
Route::singleton('avatar', AvatarController::class)->destroyable()->only(['show', 'destroy']);
Route::singletons(['account' => AccountController::class]);
Route::apiSingletons(['plan' => PlanController::class]);
Route::singleton('team', TeamController::class, ['creatable' => true, 'except' => ['update']]);
Route::singleton('logo', LogoController::class, ['destroyable' => true, 'except' => ['update']]);
PHP);

        $this->assertFailed($result);
        $this->assertSame(
            [3, 4, 5, 6, 7, 8, 9],
            array_map(fn ($issue) => $issue->location?->line, $result->getIssues()),
        );
        $this->assertSame('SINGLETON', $result->getIssues()[0]->metadata['method']);
    }

    public function test_passes_read_only_singletons(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::singleton('profile', ProfileController::class)->only('show');
Route::singleton('avatar', AvatarController::class)->except(['update']);
Route::apiSingleton('settings', SettingsController::class, ['only' => ['show']]);
Route::singleton('plan', PlanController::class)->destroyable()->only(['show', 'edit']);
Route::singletons(['account' => AccountController::class], ['except' => ['update']]);
PHP);

        $this->assertPassed($result);
    }

    public function test_resource_middleware_for_covers_only_listed_methods(): void
    {
        // middlewareFor() adds to the resource middleware, before or after middleware() is called
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::apiResource('orders', OrderController::class)->middlewareFor(['store', 'update', 'destroy'], 'web');
Route::apiResource('refunds', RefundController::class)->middlewareFor('store', 'web');
Route::apiResource('payments', PaymentController::class)->middleware('web')->middlewareFor('destroy', 'auth');
Route::apiResource('credits', CreditController::class)->middlewareFor('destroy', 'auth')->middleware('web');
Route::apiResource('vouchers', VoucherController::class)->middlewareFor('destroy', 'web');
Route::apiResource('coupons', CouponController::class)->middlewareFor(['update', 'destroy'], \App\Http\Middleware\VerifyCsrfToken::class);
PHP);

        $this->assertFailed($result);
        $this->assertSame([4, 7, 8], array_map(fn ($issue) => $issue->location?->line, $result->getIssues()));
    }

    public function test_resource_without_middleware_for_strips_csrf_from_a_write(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

use App\Http\Middleware\VerifyCsrfToken;

Route::middleware('web')->group(function () {
    Route::apiResource('orders', OrderController::class)->withoutMiddlewareFor('store', VerifyCsrfToken::class);
    Route::apiResource('refunds', RefundController::class)->withoutMiddlewareFor('index', VerifyCsrfToken::class);
    Route::singleton('profile', ProfileController::class)->withoutMiddleware('web');
    Route::apiResource('payments', PaymentController::class)->withoutMiddlewareFor($methods, VerifyCsrfToken::class);
});
PHP);

        $this->assertFailed($result);
        $this->assertSame([6, 8, 9], array_map(fn ($issue) => $issue->location?->line, $result->getIssues()));
        $this->assertHasIssueContaining('the CSRF middleware is excluded from it', $result);
    }

    public function test_registrar_middleware_is_replaced_by_a_later_resource_middleware_call(): void
    {
        // RouteRegistrar passes its attributes as the resource's options, so a later
        // middleware() call on the pending registration replaces 'web'
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::middleware('web')->apiResource('orders', OrderController::class)->middleware('auth');
Route::middleware('auth')->resource('refunds', RefundController::class, ['middleware' => 'web']);
Route::middleware('web')->singleton('profile', ProfileController::class);
Route::middleware('web', 'auth')->resource('payments', PaymentController::class);
Route::middleware('web')->withoutMiddleware('web')->resource('credits', CreditController::class);
Route::middleware('auth')->middleware('web')->resource('receipts', ReceiptController::class);
Route::middleware('web')->middleware('auth')->resource('vouchers', VoucherController::class);
PHP);

        $this->assertFailed($result);
        $this->assertSame([3, 4, 7, 9], array_map(fn ($issue) => $issue->location?->line, $result->getIssues()));
    }

    public function test_registrar_attributes_between_middleware_calls_keep_the_replace_rule(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::middleware('web')->prefix('admin')->middleware('auth')->group(function () {
    Route::post('/users', [UserController::class, 'store']);
});
Route::middleware('web')->name('billing.')->middleware('auth')->post('/invoices', [InvoiceController::class, 'store']);
Route::middleware('web')->domain('app.myapp.com')->as('app.')->post('/orders', [OrderController::class, 'store']);
PHP);

        $this->assertFailed($result);
        $this->assertSame([4, 6], array_map(fn ($issue) => $issue->location?->line, $result->getIssues()));
    }

    public function test_callback_two_groups_run_is_judged_by_the_weaker_registration(): void
    {
        // Laravel registers the callback's routes once per group; the prefix copy has no 'web'
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

$orders = function () {
    Route::post('/orders', [OrderController::class, 'store']);
};
Route::prefix('legacy')->group($orders);
Route::middleware('web')->group($orders);

$refunds = function () {
    Route::post('/refunds', [RefundController::class, 'store']);
};
Route::middleware('web')->group($refunds);
Route::middleware(['web', 'auth'])->prefix('admin')->group($refunds);
PHP);

        $this->assertFailed($result);
        $this->assertSame([4], array_map(fn ($issue) => $issue->location?->line, $result->getIssues()));
    }

    /**
     * @dataProvider reusedCallbackRegistrationOrderProvider
     */
    #[DataProvider('reusedCallbackRegistrationOrderProvider')]
    public function test_each_registration_of_a_reused_callback_is_judged_with_its_own_groups(string $first, string $second): void
    {
        // Only the registration inside the web group gets 'web'; the legacy one runs without it
        $result = $this->analyzeRouteFile(<<<PHP
<?php

\$admin = function () {
    Route::post('/admin/orders', [OrderController::class, 'store']);
};
{$first}
{$second}
PHP);

        $this->assertFailed($result);
        $this->assertSame([4], array_map(fn ($issue) => $issue->location?->line, $result->getIssues()));
        $this->assertHasIssueContaining('no "web" middleware detected', $result);
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function reusedCallbackRegistrationOrderProvider(): array
    {
        $web = "Route::middleware('web')->group(function () use (\$admin) {\n    Route::prefix('admin')->group(\$admin);\n});";
        $legacy = "Route::prefix('legacy')->group(\$admin);";
        $direct = "Route::middleware('web')->group(\$admin);";

        return [
            'web group around the first call' => [$web, $legacy],
            'web group around the second call' => [$legacy, $web],
            'web on the first call' => [$direct, $legacy],
        ];
    }

    public function test_reused_callback_reports_its_weakest_registration(): void
    {
        $result = $this->analyzeRouteFiles([
            'routes/web.php' => <<<'PHP'
<?php

$hooks = function () {
    require __DIR__.'/hooks.php';
};
Route::middleware('web')->group($hooks);
Route::middleware('web')->withoutMiddleware('web')->group($hooks);
PHP,
            'routes/hooks.php' => "<?php\n\nRoute::post('/hooks', HookController::class);\n",
            'routes/admin.php' => <<<'PHP'
<?php

$admin = function () {
    Route::post('/admin/orders', [OrderController::class, 'store']);
};
Route::middleware('web')->withoutMiddleware('web')->group($admin);
Route::prefix('legacy')->group($admin);
PHP,
        ]);

        // hooks.php is loaded once with web and once stripped of it; the admin route is stripped
        // in one registration and has no web at all in the other, which is the weaker
        $messages = [];
        foreach ($result->getIssues() as $issue) {
            $messages[basename((string) $issue->location?->file)] = str_contains($issue->message, 'excluded from it') ? 'stripped' : 'missing';
        }
        ksort($messages);
        $this->assertSame(['admin.php' => 'missing', 'hooks.php' => 'stripped'], $messages);
    }

    /**
     * @dataProvider reusedCallbackLoadOrderProvider
     */
    #[DataProvider('reusedCallbackLoadOrderProvider')]
    public function test_file_a_reused_callback_loads_is_judged_per_registration(string $load, bool $strippedFirst): void
    {
        $plain = "Route::middleware('web')->prefix('a')->group(\$partner);";
        $stripping = "Route::middleware('web')->withoutMiddleware('web')->prefix('b')->group(\$partner);";
        [$first, $second] = $strippedFirst ? [$stripping, $plain] : [$plain, $stripping];

        $result = $this->analyzeRouteFiles([
            'routes/web.php' => "<?php\n\n\$partner = function (\$router) {\n    {$load}\n};\n{$first}\n{$second}\n",
            'routes/partner.php' => "<?php\n\nRoute::post('/partner', PartnerController::class);\n",
        ]);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertStringEndsWith('partner.php', (string) $result->getIssues()[0]->location?->file);
        $this->assertHasIssueContaining('the CSRF middleware is excluded from it', $result);
    }

    /**
     * @return array<string, array{string, bool}>
     */
    public static function reusedCallbackLoadOrderProvider(): array
    {
        $path = "\$router->group([], base_path('routes/partner.php'));";
        $require = "require __DIR__.'/partner.php';";

        return [
            'group() path, stripping registration last' => [$path, false],
            'group() path, stripping registration first' => [$path, true],
            'require, stripping registration last' => [$require, false],
            'require, stripping registration first' => [$require, true],
        ];
    }

    public function test_deeply_nested_reused_callbacks_stay_bounded(): void
    {
        // Each level runs the next twice, so every path would number 2^22; the walk stops at its cap
        $routes = "<?php\n\n\$level0 = function () {\n    Route::post('/orders', OrderController::class);\n};\n";
        for ($level = 1; $level <= 22; $level++) {
            $previous = $level - 1;
            $routes .= "\$level{$level} = function () use (\$level{$previous}) {\n    Route::group([], \$level{$previous});\n    Route::prefix('b')->group(\$level{$previous});\n};\n";
        }
        $routes .= "Route::middleware('web')->group(\$level22);\n";

        $this->assertPassed($this->analyzeRouteFile($routes));
    }

    public function test_reused_callback_follows_its_full_cap_of_registrations(): void
    {
        // Only the 64th registration leaves the route without 'web'
        $routes = "<?php\n\n\$orders = function () {\n    Route::post('/orders', OrderController::class);\n};\n"
            .str_repeat("Route::middleware('web')->group(\$orders);\n", 63)
            ."Route::prefix('legacy')->group(\$orders);\n";

        $result = $this->analyzeRouteFile($routes);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
    }

    public function test_callback_that_registers_itself_as_a_group_is_walked_once(): void
    {
        // Broken at runtime, but the walk must still end and report the route
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

$admin = function ($routes) {
    $routes->post('/admin/orders', [OrderController::class, 'store']);
    $routes->prefix('nested')->group($admin);
};
Route::group([], $admin);
PHP);

        $this->assertFailed($result);
        $this->assertSame([4], array_map(fn ($issue) => $issue->location?->line, $result->getIssues()));
    }

    public function test_each_registration_of_a_reused_callback_may_protect_it_its_own_way(): void
    {
        $result = $this->analyzeRouteFiles([
            'app/Http/Middleware/VerifyCsrfToken.php' => self::APP_VERIFY_CSRF_TOKEN,
            'routes/admin.php' => <<<'PHP'
<?php

use App\Http\Middleware\VerifyCsrfToken;

$admin = function () {
    Route::post('/admin/orders', [OrderController::class, 'store']);
};
Route::middleware('web')->group($admin);
Route::middleware(['auth', VerifyCsrfToken::class])->prefix('internal')->group($admin);

Route::apiResource('refunds', RefundController::class)
    ->middlewareFor('store', 'web')
    ->middlewareFor(['update', 'destroy'], VerifyCsrfToken::class);
PHP,
        ]);

        $this->assertPassed($result);
    }

    public function test_resource_filter_that_cannot_be_read_is_skipped(): void
    {
        $result = $this->analyzeRouteFile("<?php\n\nRoute::resource('orders', OrderController::class)->only(\$methods);\nRoute::apiResource('refunds', RefundController::class, ['except' => [\$excluded]]);\n");

        $this->assertPassed($result);
    }

    public function test_where_helpers_keep_the_chain_on_the_registrar(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::middleware('web')->whereNumber('id')->middleware('auth')->post('/orders/{id}', [OrderController::class, 'update']);
Route::middleware('web')->whereNumber('id')->post('/refunds/{id}', [RefundController::class, 'update']);
PHP);

        $this->assertFailed($result);
        $this->assertSame([3], array_map(fn ($issue) => $issue->location?->line, $result->getIssues()));
    }

    public function test_later_registrar_middleware_call_replaces_web_on_routes_and_groups(): void
    {
        // RouteRegistrar::attribute() overwrites 'middleware'; a route's own middleware() adds
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::middleware('web')->middleware('auth')->post('/orders', [OrderController::class, 'store']);
Route::middleware('web')->middleware('auth')->group(function () {
    Route::post('/refunds', [RefundController::class, 'store']);
});
Route::middleware('auth')->middleware('web')->post('/payments', [PaymentController::class, 'store']);
Route::middleware('web')->post('/credits', [CreditController::class, 'store'])->middleware('auth');
Route::middleware('web')->prefix('billing')->name('billing.')->post('/invoices', [InvoiceController::class, 'store']);
PHP);

        $this->assertFailed($result);
        $this->assertSame([3, 5], array_map(fn ($issue) => $issue->location?->line, $result->getIssues()));
    }

    public function test_registrar_without_middleware_replaces_the_excluded_middleware_option(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::middleware('web')->group(function () {
    Route::withoutMiddleware('auth')->resource('orders', OrderController::class, ['excluded_middleware' => ['web']]);
});
PHP);

        $this->assertPassed($result);
    }

    // ==================== Middleware in a Route's Action Array ====================

    /**
     * @dataProvider actionArrayApplyingCsrfProvider
     */
    #[DataProvider('actionArrayApplyingCsrfProvider')]
    public function test_passes_route_whose_action_array_applies_csrf(string $route): void
    {
        // Route::middleware() reads the action's 'middleware' key as the route's own middleware
        $this->assertPassed($this->analyzeRouteFile("<?php\n\n{$route}\n"));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function actionArrayApplyingCsrfProvider(): array
    {
        return [
            'web as a string' => ["Route::post('/invoices', ['middleware' => 'web', 'uses' => 'InvoiceController@store']);"],
            'web in a list' => ["Route::put('/invoices/{id}', ['middleware' => ['auth', 'web'], 'uses' => 'InvoiceController@update']);"],
            'positional closure' => ["Route::patch('/invoices/{id}', ['middleware' => 'web', fn () => 'patched']);"],
            'closure under uses' => ["Route::delete('/invoices/{id}', ['middleware' => 'web', 'uses' => fn () => 'deleted']);"],
            'match, action third' => ["Route::match(['put', 'post'], '/invoices', ['middleware' => 'web', 'uses' => 'InvoiceController@store']);"],
            'any' => ["Route::any('/invoices', ['middleware' => 'web', 'uses' => 'InvoiceController@handle']);"],
            'CSRF class' => ["Route::post('/invoices', ['middleware' => \\App\\Http\\Middleware\\VerifyCsrfToken::class, 'uses' => 'InvoiceController@store']);"],
            'held in a variable' => ["\$action = ['middleware' => 'web', 'uses' => 'InvoiceController@store'];\nRoute::post('/invoices', \$action);"],
            'named action argument' => ["Route::post(uri: '/invoices', action: ['middleware' => 'web', 'uses' => 'InvoiceController@store']);"],
            'after registrar attributes' => ["Route::prefix('billing')->name('billing.')->post('/invoices', ['middleware' => 'web', 'uses' => 'InvoiceController@store']);"],
            // RouteRegistrar::compileAction() merges the action over the registrar's attributes
            'replacing registrar middleware' => ["Route::middleware('auth')->post('/invoices', ['middleware' => 'web', 'uses' => 'InvoiceController@store']);"],
            // An action middleware that cannot be read keeps the registrar's alongside it
            'unreadable action middleware' => ["Route::middleware('web')->post('/invoices', ['middleware' => \$stack, 'uses' => 'InvoiceController@store']);"],
            'unreadable entry in the action middleware' => ["Route::middleware('web')->post('/invoices', ['middleware' => ['auth', STACK], 'uses' => 'InvoiceController@store']);"],
            // compileAction() turns a callable list into uses and controller before merging, so the registrar's attributes stay
            'controller callable list after registrar web' => ["Route::middleware('web')->post('/invoices', [InvoiceController::class, 'store']);"],
        ];
    }

    /**
     * @dataProvider actionArrayWithoutCsrfProvider
     */
    #[DataProvider('actionArrayWithoutCsrfProvider')]
    public function test_reports_route_whose_action_array_does_not_apply_web(string $route): void
    {
        $result = $this->analyzeRouteFile("<?php\n\n{$route}\n");

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertStringContainsString('no "web" middleware detected', $result->getIssues()[0]->message);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function actionArrayWithoutCsrfProvider(): array
    {
        return [
            'uses only' => ["Route::post('/invoices', ['uses' => 'InvoiceController@store']);"],
            'name and uses' => ["Route::post('/invoices', ['as' => 'invoices.store', 'uses' => 'InvoiceController@store']);"],
            'controller callable list' => ["Route::post('/invoices', [InvoiceController::class, 'store']);"],
            'other middleware' => ["Route::post('/invoices', ['middleware' => 'auth', 'uses' => 'InvoiceController@store']);"],
            // Only the action argument is read: second for a verb, third for match()
            'array after the action' => ["Route::post('/invoices', 'InvoiceController@store', ['middleware' => 'web']);"],
            'match array after the action' => ["Route::match(['post'], '/invoices', 'InvoiceController@store', ['middleware' => 'web']);"],
            // RouteRegistrar::compileAction() merges the action over the registrar's attributes
            'replacing registrar web' => ["Route::middleware('web')->post('/invoices', ['middleware' => 'auth', 'uses' => 'InvoiceController@store']);"],
            // array_merge() replaces the registrar's list with an empty one, so no middleware is left
            'empty list replacing registrar web' => ["Route::middleware('web')->post('/invoices', ['middleware' => [], 'uses' => 'InvoiceController@store']);"],
            // RouteAction::parse() keeps only uses and controller of an action Reflector::isCallable() accepts
            'controller callable with further keys' => ["Route::post('/invoices', [InvoiceController::class, 'store', 'middleware' => 'web']);"],
            // Not a list, so compileAction() merges it over the registrar's attributes before RouteAction::parse() drops them all
            'controller callable with further keys after registrar web' => ["Route::middleware('web')->post('/invoices', [InvoiceController::class, 'store', 'middleware' => 'web']);"],
            'named match methods' => ["Route::match(uri: '/invoices', action: ['uses' => 'InvoiceController@store'], methods: ['post']);"],
        ];
    }

    public function test_reports_custom_file_route_whose_action_array_excludes_web(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::post('/invoices', ['middleware' => 'web', 'excluded_middleware' => ['web'], 'uses' => 'InvoiceController@store']);
PHP);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame('POST route in custom route file missing CSRF protection - the CSRF middleware is excluded from it', $result->getIssues()[0]->message);
    }

    /**
     * @dataProvider webPhpActionArrayExclusionProvider
     */
    #[DataProvider('webPhpActionArrayExclusionProvider')]
    public function test_reports_web_php_route_whose_action_array_excludes_csrf(string $route): void
    {
        $result = $this->analyzeRouteFiles(['routes/web.php' => "<?php\n\nuse App\\Http\\Middleware\\VerifyCsrfToken;\n\n{$route}\n"]);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $issue = $result->getIssues()[0];
        $this->assertSame('POST route excludes the CSRF middleware through withoutMiddleware() or excluded_middleware', $issue->message);
        $this->assertSame(5, $issue->location?->line);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function webPhpActionArrayExclusionProvider(): array
    {
        return [
            'web' => ["Route::post('/invoices', ['excluded_middleware' => ['web'], 'uses' => 'InvoiceController@store']);"],
            'CSRF class' => ["Route::post('/invoices', ['excluded_middleware' => [VerifyCsrfToken::class], 'uses' => 'InvoiceController@store']);"],
            'web as a string' => ["Route::post('/invoices', ['excluded_middleware' => 'web', 'uses' => 'InvoiceController@store']);"],
        ];
    }

    /**
     * @dataProvider webPhpActionArrayKeepingCsrfProvider
     */
    #[DataProvider('webPhpActionArrayKeepingCsrfProvider')]
    public function test_passes_web_php_route_whose_action_array_keeps_csrf(string $route): void
    {
        $this->assertPassed($this->analyzeRouteFiles(['routes/web.php' => "<?php\n\n{$route}\n"]));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function webPhpActionArrayKeepingCsrfProvider(): array
    {
        return [
            // A GET route is not state-changing, so CSRF does not guard it
            'GET route' => ["Route::get('/invoices', ['excluded_middleware' => ['web'], 'uses' => 'InvoiceController@index']);"],
            'other exclusion' => ["Route::post('/invoices', ['excluded_middleware' => ['throttle'], 'uses' => 'InvoiceController@store']);"],
            // RouteRegistrar::compileAction() merges the action over the registrar's attributes
            'replacing registrar exclusion' => ["Route::withoutMiddleware('web')->post('/invoices', ['excluded_middleware' => ['throttle'], 'uses' => 'InvoiceController@store']);"],
            'empty list replacing registrar exclusion' => ["Route::withoutMiddleware('web')->post('/invoices', ['excluded_middleware' => [], 'uses' => 'InvoiceController@store']);"],
            // An exclusion that cannot be read removes nothing the analyzer can name, and still replaces the registrar's
            'unreadable exclusion replacing registrar exclusion' => ["Route::withoutMiddleware('web')->post('/invoices', ['excluded_middleware' => \$skipped, 'uses' => 'InvoiceController@store']);"],
        ];
    }

    public function test_passes_match_route_whose_named_methods_are_not_state_changing(): void
    {
        // The methods: argument is read by name, wherever it is written
        $this->assertPassed($this->analyzeRouteFile(<<<'PHP'
<?php

Route::match(uri: '/invoices', action: ['uses' => 'InvoiceController@index'], methods: ['get', 'head']);
PHP));
    }

    /**
     * @param  array<string, string>  $files
     */
    private function analyzeRouteFiles(array $files): ResultInterface
    {
        $tempDir = $this->createTempDirectory($files);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);

        return $analyzer->analyze();
    }

    private function analyzeRouteFile(string $routes): ResultInterface
    {
        return $this->analyzeRouteFiles(['routes/billing.php' => $routes]);
    }

    // ==================== api Groups in Route Files ====================

    public function test_skips_api_group_in_a_route_file_bootstrap_loads_under_a_plain_prefix(): void
    {
        $result = $this->analyzeRouteFiles([
            'bootstrap/app.php' => <<<'PHP'
<?php

use Illuminate\Foundation\Application;
use Illuminate\Support\Facades\Route;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        then: fn () => Route::prefix('suppliers')->group(base_path('routes/supplier.php')),
    )
    ->create();
PHP,
            'routes/supplier.php' => <<<'PHP'
<?php

Route::middleware('api')->group(function () {
    Route::post('/shipments', [ShipmentController::class, 'store']);
    Route::apiResource('quotes', QuoteController::class);
});
PHP,
        ]);

        $this->assertPassed($result);
    }

    public function test_skips_api_group_in_a_route_file_nothing_registers(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::middleware('api')->group(function () {
    Route::post('/shipments', [ShipmentController::class, 'store']);
    Route::apiResource('quotes', QuoteController::class);
});
PHP);

        $this->assertPassed($result);
    }

    public function test_skips_api_group_applied_through_a_middleware_list(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::middleware(['api'])->group(function () {
    Route::put('/shipments/{shipment}', [ShipmentController::class, 'update']);
});
PHP);

        $this->assertPassed($result);
    }

    public function test_skips_api_group_applied_through_a_group_attribute_array(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::group(['middleware' => 'api'], function () {
    Route::delete('/shipments/{shipment}', [ShipmentController::class, 'destroy']);
});
PHP);

        $this->assertPassed($result);
    }

    public function test_skips_route_that_applies_api_on_its_own_chain(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::post('/shipments', [ShipmentController::class, 'store'])->middleware('api');
PHP);

        $this->assertPassed($result);
    }

    public function test_skips_nested_group_inside_an_api_group(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::middleware('api')->group(function () {
    Route::prefix('v3')->middleware('auth:sanctum')->group(function () {
        Route::patch('/shipments/{shipment}', [ShipmentController::class, 'update']);
    });
});
PHP);

        $this->assertPassed($result);
    }

    public function test_skips_file_a_route_file_loads_inside_an_api_group(): void
    {
        $result = $this->analyzeRouteFiles([
            'routes/supplier.php' => <<<'PHP'
<?php

Route::middleware('api')->group(base_path('routes/supplier-api.php'));
Route::middleware('api')->group(function () {
    require __DIR__.'/supplier-legacy.php';
});
PHP,
            'routes/supplier-api.php' => "<?php\n\nRoute::post('/shipments', [ShipmentController::class, 'store']);\n",
            'routes/supplier-legacy.php' => "<?php\n\nRoute::post('/manifests', [ManifestController::class, 'store']);\n",
        ]);

        $this->assertPassed($result);
    }

    public function test_reports_file_a_route_file_loads_both_inside_an_api_group_and_plainly(): void
    {
        $result = $this->analyzeRouteFiles([
            'routes/supplier.php' => <<<'PHP'
<?php

Route::middleware('api')->group(base_path('routes/supplier-shared.php'));
Route::prefix('dock')->group(base_path('routes/supplier-shared.php'));
PHP,
            'routes/supplier-shared.php' => "<?php\n\nRoute::post('/arrivals', [ArrivalController::class, 'store']);\n",
        ]);

        $this->assertFailed($result);
        $lines = array_map(fn ($issue) => basename((string) $issue->location?->file).':'.$issue->location?->line, $result->getIssues());
        $this->assertSame(['supplier-shared.php:3'], $lines);
        $this->assertHasIssueContaining('no "web" middleware detected', $result);
    }

    public function test_api_group_load_in_an_unloaded_file_does_not_hide_a_plain_bootstrap_registration(): void
    {
        $result = $this->analyzeRouteFiles([
            'bootstrap/app.php' => <<<'PHP'
<?php

use Illuminate\Foundation\Application;
use Illuminate\Support\Facades\Route;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        web: __DIR__.'/../routes/web.php',
        then: fn () => Route::prefix('dock')->group(base_path('routes/supplier-shared.php')),
    )
    ->create();
PHP,
            'routes/web.php' => "<?php\n",
            'routes/supplier-unused.php' => "<?php\n\nRoute::middleware('api')->group(base_path('routes/supplier-shared.php'));\n",
            'routes/supplier-shared.php' => "<?php\n\nRoute::post('/arrivals', [ArrivalController::class, 'store']);\n",
        ]);

        $this->assertFailed($result);
        $lines = array_map(fn ($issue) => basename((string) $issue->location?->file).':'.$issue->location?->line, $result->getIssues());
        $this->assertSame(['supplier-shared.php:3'], $lines);
        $this->assertHasIssueContaining('no "web" middleware detected', $result);
    }

    public function test_skips_file_route_files_load_only_inside_api_groups(): void
    {
        $result = $this->analyzeRouteFiles([
            'routes/supplier.php' => "<?php\n\nRoute::middleware('api')->group(base_path('routes/supplier-shared.php'));\n",
            'routes/carrier.php' => "<?php\n\nRoute::middleware(['api'])->prefix('carrier')->group(base_path('routes/supplier-shared.php'));\n",
            'routes/supplier-shared.php' => <<<'PHP'
<?php

Route::post('/arrivals', [ArrivalController::class, 'store']);
require __DIR__.'/supplier-shared-extra.php';
PHP,
            'routes/supplier-shared-extra.php' => "<?php\n\nRoute::post('/departures', [DepartureController::class, 'store']);\n",
        ]);

        $this->assertPassed($result);
    }

    public function test_reports_file_bootstrap_requires_plainly_when_a_route_file_also_loads_it_inside_an_api_group(): void
    {
        $result = $this->analyzeRouteFiles([
            'bootstrap/app.php' => <<<'PHP'
<?php

use Illuminate\Foundation\Application;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        then: function () {
            require base_path('routes/supplier-shared.php');
        },
    )
    ->create();
PHP,
            'routes/supplier.php' => "<?php\n\nRoute::middleware('api')->group(base_path('routes/supplier-shared.php'));\n",
            'routes/supplier-shared.php' => "<?php\n\nRoute::post('/arrivals', [ArrivalController::class, 'store']);\n",
        ]);

        $this->assertFailed($result);
        $lines = array_map(fn ($issue) => basename((string) $issue->location?->file).':'.$issue->location?->line, $result->getIssues());
        $this->assertSame(['supplier-shared.php:3'], $lines);
        $this->assertHasIssueContaining('no "web" middleware detected', $result);
    }

    public function test_reports_file_bootstrap_requires_plainly_without_any_api_load(): void
    {
        $result = $this->analyzeRouteFiles([
            'bootstrap/app.php' => <<<'PHP'
<?php

use Illuminate\Foundation\Application;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        then: function () {
            require base_path('routes/supplier-shared.php');
        },
    )
    ->create();
PHP,
            'routes/supplier-shared.php' => "<?php\n\nRoute::post('/arrivals', [ArrivalController::class, 'store']);\n",
        ]);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('no "web" middleware detected', $result);
    }

    public function test_reports_file_a_provider_loads_with_load_routes_from_when_a_route_file_also_loads_it_inside_an_api_group(): void
    {
        $result = $this->analyzeRouteFiles([
            'app/Providers/SupplierServiceProvider.php' => <<<'PHP'
<?php

namespace App\Providers;

use Illuminate\Support\ServiceProvider;

class SupplierServiceProvider extends ServiceProvider
{
    public function boot(): void
    {
        $this->loadRoutesFrom(base_path('routes/supplier-shared.php'));
    }
}
PHP,
            'routes/supplier.php' => "<?php\n\nRoute::middleware('api')->group(base_path('routes/supplier-shared.php'));\n",
            'routes/supplier-shared.php' => "<?php\n\nRoute::post('/arrivals', [ArrivalController::class, 'store']);\n",
        ]);

        $this->assertFailed($result);
        $lines = array_map(fn ($issue) => basename((string) $issue->location?->file).':'.$issue->location?->line, $result->getIssues());
        $this->assertSame(['supplier-shared.php:3'], $lines);
        $this->assertHasIssueContaining('no "web" middleware detected', $result);
    }

    public function test_reports_file_a_provider_requires_when_a_route_file_also_loads_it_inside_an_api_group(): void
    {
        $result = $this->analyzeRouteFiles([
            'app/Providers/SupplierServiceProvider.php' => <<<'PHP'
<?php

namespace App\Providers;

use Illuminate\Support\ServiceProvider;

class SupplierServiceProvider extends ServiceProvider
{
    public function boot(): void
    {
        require base_path('routes/supplier-shared.php');
    }
}
PHP,
            'routes/supplier.php' => "<?php\n\nRoute::middleware('api')->group(base_path('routes/supplier-shared.php'));\n",
            'routes/supplier-shared.php' => "<?php\n\nRoute::post('/arrivals', [ArrivalController::class, 'store']);\n",
        ]);

        $this->assertFailed($result);
        $lines = array_map(fn ($issue) => basename((string) $issue->location?->file).':'.$issue->location?->line, $result->getIssues());
        $this->assertSame(['supplier-shared.php:3'], $lines);
        $this->assertHasIssueContaining('no "web" middleware detected', $result);
    }

    public function test_skips_file_a_provider_loads_with_load_routes_from_inside_an_api_group(): void
    {
        $result = $this->analyzeRouteFiles([
            'app/Providers/SupplierServiceProvider.php' => <<<'PHP'
<?php

namespace App\Providers;

use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;

class SupplierServiceProvider extends ServiceProvider
{
    public function boot(): void
    {
        Route::middleware('api')->group(function () {
            $this->loadRoutesFrom(base_path('routes/supplier-shared.php'));
        });
    }
}
PHP,
            'routes/supplier.php' => "<?php\n\nRoute::middleware('api')->group(base_path('routes/supplier-shared.php'));\n",
            'routes/supplier-shared.php' => "<?php\n\nRoute::post('/arrivals', [ArrivalController::class, 'store']);\n",
        ]);

        $this->assertPassed($result);
    }

    public function test_reports_route_excluding_api_in_a_file_loaded_inside_an_api_group(): void
    {
        $result = $this->analyzeRouteFiles([
            'routes/supplier.php' => "<?php\n\nRoute::middleware('api')->group(base_path('routes/supplier-shared.php'));\n",
            'routes/supplier-shared.php' => <<<'PHP'
<?php

Route::post('/arrivals', [ArrivalController::class, 'store'])->withoutMiddleware('api');
Route::post('/departures', [DepartureController::class, 'store']);
PHP,
        ]);

        $this->assertFailed($result);
        $lines = array_map(fn ($issue) => basename((string) $issue->location?->file).':'.$issue->location?->line, $result->getIssues());
        $this->assertSame(['supplier-shared.php:3'], $lines);
        $this->assertHasIssueContaining('no "web" middleware detected', $result);
    }

    public function test_reports_file_loaded_inside_a_group_excluding_api_from_a_file_loaded_inside_an_api_group(): void
    {
        $result = $this->analyzeRouteFiles([
            'routes/supplier.php' => "<?php\n\nRoute::middleware('api')->group(base_path('routes/supplier-mid.php'));\n",
            'routes/supplier-mid.php' => "<?php\n\nRoute::withoutMiddleware('api')->group(base_path('routes/supplier-shared.php'));\n",
            'routes/supplier-shared.php' => "<?php\n\nRoute::post('/arrivals', [ArrivalController::class, 'store']);\n",
        ]);

        $this->assertFailed($result);
        $lines = array_map(fn ($issue) => basename((string) $issue->location?->file).':'.$issue->location?->line, $result->getIssues());
        $this->assertSame(['supplier-shared.php:3'], $lines);
        $this->assertHasIssueContaining('no "web" middleware detected', $result);
    }

    public function test_reports_routes_outside_the_api_group_of_a_route_file(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::middleware('api')->group(function () {
    Route::post('/shipments', [ShipmentController::class, 'store']);
});

Route::prefix('dock')->group(function () {
    Route::post('/arrivals', [ArrivalController::class, 'store']);
});

Route::post('/manifests', [ManifestController::class, 'store']);
PHP);

        $this->assertFailed($result);
        $lines = array_map(fn ($issue) => $issue->location?->line, $result->getIssues());
        sort($lines);
        $this->assertSame([8, 11], $lines);
        $this->assertHasIssueContaining('no "web" middleware detected', $result);
    }

    public function test_reports_route_that_excludes_api_from_its_group(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::middleware('api')->group(function () {
    Route::post('/shipments', [ShipmentController::class, 'store'])->withoutMiddleware('api');
});
PHP);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('no "web" middleware detected', $result);
    }

    public function test_route_that_web_and_api_reach_is_judged_as_web(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::middleware(['api', 'web'])->group(function () {
    Route::post('/shipments', [ShipmentController::class, 'store']);
    Route::post('/hooks', HookController::class)->withoutMiddleware('web');
});
PHP);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('the CSRF middleware is excluded from it', $result);
    }

    public function test_file_a_route_file_loads_inside_a_web_and_api_group_is_covered_not_skipped(): void
    {
        $result = $this->analyzeRouteFiles([
            'routes/supplier.php' => "<?php\n\nRoute::middleware(['web', 'api'])->group(base_path('routes/supplier-portal.php'));\n",
            'routes/supplier-portal.php' => <<<'PHP'
<?php

Route::post('/messages', [MessageController::class, 'store']);
Route::post('/hooks', HookController::class)->withoutMiddleware('web');
PHP,
        ]);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('POST route excludes the CSRF middleware', $result);
    }

    // ==================== Excluded Paths Tests (3 tests) ====================

    public function test_skips_blade_files_under_excluded_paths(): void
    {
        $blade = <<<'BLADE'
<form method="POST" action="/newsletter">
    <input type="email" name="email">
</form>
BLADE;

        $tempDir = $this->createTempDirectory([
            'resources/views/legacy/signup.blade.php' => $blade,
            'resources/views/current/signup.blade.php' => $blade,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);
        $analyzer->setExcludePatterns(['resources/views/legacy/*']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertIssuesOnlyUnder('resources/views/current/', $result);
    }

    public function test_skips_javascript_files_under_excluded_paths(): void
    {
        $tempDir = $this->createTempDirectory([
            'resources/js/legacy/newsletter.js' => $this->unprotectedFetch(),
            'resources/js/current/newsletter.js' => $this->unprotectedFetch(),
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);
        $analyzer->setExcludePatterns(['resources/js/legacy/*']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertIssuesOnlyUnder('resources/js/current/', $result);
    }

    public function test_skips_javascript_files_under_absolute_excluded_paths(): void
    {
        $tempDir = $this->createTempDirectory([
            'resources/js/legacy/newsletter.js' => $this->unprotectedFetch(),
            'resources/js/current/newsletter.js' => $this->unprotectedFetch(),
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);
        $analyzer->setExcludePatterns([$tempDir.'/resources/js/legacy/*']);

        $result = $analyzer->analyze();

        $this->assertWarning($result);
        $this->assertIssuesOnlyUnder('resources/js/current/', $result);
    }

    private function unprotectedFetch(): string
    {
        return <<<'JS'
fetch('/newsletter', {
    method: 'POST',
    body: JSON.stringify({ email: 'reader@example.test' })
});
JS;
    }

    /**
     * @param  non-empty-string  $directory
     */
    private function assertIssuesOnlyUnder(string $directory, ResultInterface $result): void
    {
        $this->assertNotEmpty($result->getIssues());

        foreach ($result->getIssues() as $issue) {
            $this->assertStringStartsWith($directory, $issue->location->file ?? '');
        }
    }

    // ==================== shouldRun Tests (4 tests) ====================

    public function test_should_run_when_blade_files_exist(): void
    {
        $tempDir = $this->createTempDirectory([
            'resources/views/test.blade.php' => '<div>Test</div>',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $this->assertTrue($analyzer->shouldRun());
    }

    public function test_should_run_when_js_files_exist(): void
    {
        $tempDir = $this->createTempDirectory([
            'resources/js/app.js' => 'console.log("test");',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $this->assertTrue($analyzer->shouldRun());
    }

    public function test_should_run_when_csrf_middleware_exists(): void
    {
        $tempDir = $this->createTempDirectory([
            'app/Http/Middleware/VerifyCsrfToken.php' => '<?php class VerifyCsrfToken {}',
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['app']);

        $this->assertTrue($analyzer->shouldRun());
    }

    public function test_should_not_run_when_no_files_exist(): void
    {
        $tempDir = $this->createTempDirectory([]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);

        $this->assertFalse($analyzer->shouldRun());
    }

    // ==================== Metadata Tests (3 tests) ====================

    public function test_includes_metadata_for_form_issue(): void
    {
        $blade = '<form method="POST"><input name="test"></form>';

        $tempDir = $this->createTempDirectory(['resources/views/form.blade.php' => $blade]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['resources']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $issues = $result->getIssues();
        $this->assertNotEmpty($issues);
        $metadata = $issues[0]->metadata;
        $this->assertArrayHasKey('file', $metadata);
        $this->assertArrayHasKey('form_method', $metadata);
        $this->assertArrayHasKey('line', $metadata);
    }

    // Removed test_includes_metadata_for_wildcard_exception - redundant with earlier wildcard tests that already verify metadata

    public function test_includes_metadata_for_route_issue(): void
    {
        $routes = '<?php Route::post("/test", function () {});';

        $tempDir = $this->createTempDirectory(['routes/custom.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $issues = $result->getIssues();
        $this->assertNotEmpty($issues);
        $metadata = $issues[0]->metadata;
        $this->assertArrayHasKey('method', $metadata);
        $this->assertArrayHasKey('file', $metadata);
        $this->assertArrayHasKey('line', $metadata);
    }

    // ==================== withRouting(then: ...) False Positive Tests ====================

    public function test_skips_route_file_required_from_web_php(): void
    {
        // auth.php has a POST route with no 'web' middleware — but it's require'd from
        // web.php, so it inherits web middleware (including CSRF) automatically.
        $webPhp = <<<'PHP'
<?php
require __DIR__.'/auth.php';
PHP;

        $authPhp = <<<'PHP'
<?php
Route::post('/login', [LoginController::class, 'store']);
PHP;

        $tempDir = $this->createTempDirectory([
            'routes/web.php' => $webPhp,
            'routes/auth.php' => $authPhp,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);

        $result = $analyzer->analyze();

        // Should pass — auth.php inherits web middleware from the require in web.php
        $this->assertPassed($result);
    }

    public function test_skips_route_file_registered_with_web_middleware_in_bootstrap(): void
    {
        // auth.php registered via Route::middleware('web')->group(...) in bootstrap/app.php
        $bootstrapApp = <<<'PHP'
<?php

use Illuminate\Foundation\Application;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        web: __DIR__.'/../routes/web.php',
        then: function () {
            Route::middleware('web')
                ->group(base_path('routes/auth.php'));
        },
    )
    ->create();
PHP;

        $authPhp = <<<'PHP'
<?php
Route::post('/login', [LoginController::class, 'store']);
Route::post('/register', [RegisterController::class, 'store']);
PHP;

        $tempDir = $this->createTempDirectory([
            'bootstrap/app.php' => $bootstrapApp,
            'routes/web.php' => '<?php // main web routes',
            'routes/auth.php' => $authPhp,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);

        $result = $analyzer->analyze();

        // Should pass — auth.php is registered with 'web' middleware externally
        $this->assertPassed($result);
    }

    public function test_skips_route_file_registered_with_web_as_a_later_middleware_argument(): void
    {
        $bootstrapApp = <<<'PHP'
<?php

use Illuminate\Foundation\Application;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        then: function () {
            Route::middleware('auth', 'web')
                ->group(base_path('routes/partner.php'));
        },
    )
    ->create();
PHP;

        $tempDir = $this->createTempDirectory([
            'bootstrap/app.php' => $bootstrapApp,
            'routes/partner.php' => "<?php\nRoute::post('/orders', [OrderController::class, 'store']);",
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);

        $result = $analyzer->analyze();

        $this->assertPassed($result);
    }

    public function test_skips_route_file_registered_with_web_in_a_group_attribute_array(): void
    {
        $bootstrapApp = <<<'PHP'
<?php

use Illuminate\Foundation\Application;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        then: function () {
            Route::group(['middleware' => 'web'], base_path('routes/partner.php'));
        },
    )
    ->create();
PHP;

        $tempDir = $this->createTempDirectory([
            'bootstrap/app.php' => $bootstrapApp,
            'routes/partner.php' => "<?php\nRoute::post('/orders', [OrderController::class, 'store']);",
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);

        $this->assertPassed($analyzer->analyze());
    }

    public function test_skips_route_file_registered_with_api_in_a_group_attribute_array(): void
    {
        $bootstrapApp = <<<'PHP'
<?php

use Illuminate\Foundation\Application;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        then: function () {
            Route::group(['middleware' => ['api']], base_path('routes/partner-api.php'));
        },
    )
    ->create();
PHP;

        $tempDir = $this->createTempDirectory([
            'bootstrap/app.php' => $bootstrapApp,
            'routes/partner-api.php' => "<?php\nRoute::post('/orders', [OrderController::class, 'store']);",
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);

        // Should pass: a file registered under 'api' uses token authentication, not CSRF
        $this->assertPassed($analyzer->analyze());
    }

    public function test_skips_route_file_required_through_base_path_inside_a_provider_api_group(): void
    {
        $provider = <<<'PHP'
<?php

namespace App\Providers;

use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;

class PartnerRouteServiceProvider extends ServiceProvider
{
    public function boot(): void
    {
        Route::middleware('api')->group(function () {
            require base_path('routes/partner.php');
        });
    }
}
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Providers/PartnerRouteServiceProvider.php' => $provider,
            'routes/partner.php' => "<?php\nRoute::post('/orders', [OrderController::class, 'store']);",
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);

        $this->assertPassed($analyzer->analyze());
    }

    public function test_fails_route_file_registered_in_a_group_attribute_array_without_web(): void
    {
        $bootstrapApp = <<<'PHP'
<?php

use Illuminate\Foundation\Application;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        then: function () {
            Route::group(['middleware' => 'auth'], base_path('routes/partner.php'));
        },
    )
    ->create();
PHP;

        $tempDir = $this->createTempDirectory([
            'bootstrap/app.php' => $bootstrapApp,
            'routes/partner.php' => "<?php\nRoute::post('/orders', [OrderController::class, 'store']);",
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('POST route in custom route file missing CSRF protection - no "web" middleware detected', $result);
    }

    /**
     * @dataProvider externalGroupRegistrationProvider
     */
    #[DataProvider('externalGroupRegistrationProvider')]
    public function test_route_file_registered_by_a_group_in_bootstrap(string $registration, bool $protected): void
    {
        $bootstrapApp = <<<PHP
<?php

use Illuminate\\Foundation\\Application;
use App\\Http\\Middleware\\VerifyCsrfToken;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        then: function () {
            {$registration}
        },
    )
    ->withMiddleware(function (\$middleware) {
        \$middleware->group('web', [VerifyCsrfToken::class]);
    })
    ->create();
PHP;

        $tempDir = $this->createTempDirectory([
            'bootstrap/app.php' => $bootstrapApp,
            'routes/partner.php' => "<?php\nRoute::post('/orders', [OrderController::class, 'store']);",
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);

        $result = $analyzer->analyze();

        if ($protected) {
            $this->assertPassed($result);
        } else {
            $this->assertFailed($result);
            $this->assertIssueCount(1, $result);
            $this->assertHasIssueContaining('POST route in custom route file missing CSRF protection - the CSRF middleware is excluded from it', $result);
        }
    }

    /**
     * @return array<string, array{string, bool}>
     */
    public static function externalGroupRegistrationProvider(): array
    {
        $file = "base_path('routes/partner.php')";

        return [
            'CSRF class in the attribute array' => ["Route::group(['middleware' => [VerifyCsrfToken::class]], {$file});", true],
            'CSRF class on the chain' => ["Route::middleware(VerifyCsrfToken::class)->group({$file});", true],
            'web from an enclosing group' => ["Route::middleware('web')->group(function () { Route::group(['prefix' => 'partner'], {$file}); });", true],
            'file given relative to __DIR__' => ["Route::middleware('web')->group(__DIR__.'/../routes/partner.php');", true],
            'CSRF class excluded by excluded_middleware' => ["Route::group(['middleware' => 'web', 'excluded_middleware' => [VerifyCsrfToken::class]], {$file});", false],
            'CSRF class excluded on the chain' => ["Route::middleware('web')->withoutMiddleware(VerifyCsrfToken::class)->group({$file});", false],
            'web excluded by an enclosing group' => ["Route::withoutMiddleware('web')->group(function () { Route::middleware('web')->group({$file}); });", false],
        ];
    }

    /**
     * @dataProvider groupRouteListProvider
     */
    #[DataProvider('groupRouteListProvider')]
    public function test_route_files_listed_on_a_group_in_bootstrap(string $registration, string $expected): void
    {
        $bootstrapApp = <<<PHP
<?php

use App\\Http\\Middleware\\VerifyCsrfToken;
use Illuminate\\Foundation\\Application;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        then: function () {
            {$registration}
        },
    )
    ->withMiddleware(function (\$middleware) {
        \$middleware->group('web', [VerifyCsrfToken::class]);
    })
    ->create();
PHP;

        $tempDir = $this->createTempDirectory([
            'bootstrap/app.php' => $bootstrapApp,
            'routes/partner.php' => "<?php\nRoute::post('/orders', [OrderController::class, 'store']);",
            'routes/billing.php' => "<?php\nRoute::post('/invoices', [InvoiceController::class, 'store']);",
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);

        $result = $analyzer->analyze();

        if ($expected === '') {
            $this->assertPassed($result);
        } else {
            $this->assertFailed($result);
            $this->assertIssueCount(2, $result);
            $this->assertHasIssueContaining($expected, $result);
        }
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function groupRouteListProvider(): array
    {
        $list = "[base_path('routes/partner.php'), __DIR__.'/../routes/billing.php']";

        return [
            'web on the chain' => ["Route::middleware('web')->group({$list});", ''],
            'web in the attribute array' => ["Route::group(['middleware' => ['web']], {$list});", ''],
            'api in the attribute array' => ["Route::group(['middleware' => 'api', 'prefix' => 'api'], {$list});", ''],
            'CSRF class excluded' => ["Route::middleware('web')->withoutMiddleware(VerifyCsrfToken::class)->group({$list});", 'the CSRF middleware is excluded from it'],
            'no web' => ["Route::middleware('auth')->group({$list});", 'no "web" middleware detected'],
        ];
    }

    /**
     * @dataProvider groupRouteVariableProvider
     */
    #[DataProvider('groupRouteVariableProvider')]
    public function test_route_file_held_in_a_variable_on_a_group_in_bootstrap(string $registration, bool $covered): void
    {
        $bootstrapApp = <<<PHP
<?php

use Illuminate\\Foundation\\Application;
use Illuminate\\Support\\Facades\\Route;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        then: function () {
            {$registration}
        },
    )
    ->create();
PHP;

        $tempDir = $this->createTempDirectory([
            'bootstrap/app.php' => $bootstrapApp,
            'routes/admin.php' => "<?php\n\nRoute::post('/settings', [SettingsController::class, 'update']);\n",
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);

        $result = $analyzer->analyze();

        if ($covered) {
            $this->assertPassed($result);
        } else {
            $this->assertFailed($result);
            $this->assertHasIssueContaining('no "web" middleware detected', $result);
        }
    }

    /**
     * @return array<string, array{string, bool}>
     */
    public static function groupRouteVariableProvider(): array
    {
        return [
            'list variable' => ["\$files = [base_path('routes/admin.php')]; Route::middleware('web')->group(\$files);", true],
            'scalar variable' => ["\$file = base_path('routes/admin.php'); Route::middleware('web')->group(\$file);", true],
            'variable reassigned to an unresolvable value' => ["\$file = base_path('routes/admin.php'); \$file = config('routes.admin'); Route::middleware('web')->group(\$file);", false],
            'variable assigned in another closure' => ["\$load = function () { \$file = base_path('routes/admin.php'); }; Route::middleware('web')->group(\$file);", false],
        ];
    }

    /**
     * @dataProvider registrarVariableRegistrationProvider
     */
    #[DataProvider('registrarVariableRegistrationProvider')]
    public function test_registrar_held_in_a_variable_on_a_group_in_bootstrap(string $registration, bool $covered): void
    {
        $result = $this->analyzeRouteFiles([
            'bootstrap/app.php' => <<<PHP
<?php

use Illuminate\\Foundation\\Application;
use Illuminate\\Support\\Facades\\Route;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        then: function () {
            {$registration}
        },
    )
    ->create();
PHP,
            'routes/members.php' => "<?php\n\nRoute::post('/profile', [ProfileController::class, 'update']);\n",
        ]);

        if ($covered) {
            $this->assertPassed($result);
        } else {
            $this->assertFailed($result);
            $this->assertHasIssueContaining('POST route in custom route file missing CSRF protection - no "web" middleware detected', $result);
        }
    }

    /**
     * @return array<string, array{string, bool}>
     */
    public static function registrarVariableRegistrationProvider(): array
    {
        $group = "->group(base_path('routes/members.php'));";

        return [
            'registrar variable' => ["\$members = Route::middleware('web'); \$members{$group}", true],
            'middleware set by a later statement' => ["\$members = Route::prefix('members'); \$members->middleware('web'); \$members{$group}", true],
            'middleware kept through another call on the group chain' => ["\$members = Route::middleware('web'); \$members->prefix('members'){$group}", true],
            'path variable on a registrar variable' => ["\$members = Route::middleware('web'); \$file = base_path('routes/members.php'); \$members->group(\$file);", true],
            'path variable on the facade root' => ["\$routes = Route::getFacadeRoot(); \$file = base_path('routes/members.php'); \$routes->middleware('web')->group(\$file);", true],
            'middleware replaced by a later statement' => ["\$members = Route::middleware('web'); \$members->middleware('auth'); \$members{$group}", false],
            'router variable call as its own statement' => ["\$router = app('router'); \$router->middleware('web'); \$router->prefix('members'){$group}", false],
        ];
    }

    /**
     * @dataProvider registrarVariableClosureProvider
     */
    #[DataProvider('registrarVariableClosureProvider')]
    public function test_registrar_held_in_a_variable_on_a_closure_group_in_a_route_file(string $registrar, bool $covered): void
    {
        $result = $this->analyzeRouteFile(<<<PHP
<?php

{$registrar}
\$members->group(function () {
    Route::post('/profile', [ProfileController::class, 'update']);
});
PHP);

        if ($covered) {
            $this->assertPassed($result);
        } else {
            $this->assertFailed($result);
            $this->assertHasIssueContaining('POST route in custom route file missing CSRF protection - no "web" middleware detected', $result);
        }
    }

    /**
     * @return array<string, array{string, bool}>
     */
    public static function registrarVariableClosureProvider(): array
    {
        return [
            'web on the registrar' => ["\$members = Route::middleware('web');", true],
            'web set by a later statement' => ["\$members = Route::prefix('members');\n\$members->middleware('web');", true],
            'web replaced by a later statement' => ["\$members = Route::middleware('web');\n\$members->middleware('auth');", false],
            'web set in a branch' => ["\$members = Route::prefix('members');\nif (app()->isLocal()) {\n    \$members->middleware('web');\n}", false],
            'web replaced through the registrar group() returns' => ["\$members = Route::middleware('web');\n\$copy = \$members->group(function () {});\n\$copy->middleware('auth');", false],
            'web replaced through a variable variable' => ["\$members = Route::middleware('web');\n\$name = 'members';\n\$\$name->middleware('auth');", false],
            'web replaced through attribute()' => ["\$members = Route::middleware('web');\n\$members->attribute('middleware', ['auth']);", false],
            'web set through attribute()' => ["\$members = Route::prefix('members');\n\$members->attribute('middleware', 'web');", true],
            'web given as an extra attribute() argument' => ["\$members = Route::prefix('members');\n\$members->attribute('middleware', 'verified', 'web');", false],
            'web beside a global statement' => ["\$members = Route::middleware('web');\nfunction members_config(): array\n{\n    global \$config;\n\n    return \$config;\n}", true],
            'web beside \$GLOBALS' => ["\$members = Route::middleware('web');\n\$GLOBALS['members_loaded'] = true;", true],
        ];
    }

    /**
     * @dataProvider guardedRegistrarGroupProvider
     */
    #[DataProvider('guardedRegistrarGroupProvider')]
    public function test_registrar_variable_group_in_a_nested_block(string $open, string $close): void
    {
        $this->assertPassed($this->analyzeRouteFile("<?php\n\n\$members = Route::middleware('web');\n{$open}\n\$members->group(function () {\n    Route::post('/profile', [ProfileController::class, 'update']);\n});\n{$close}\n"));
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function guardedRegistrarGroupProvider(): array
    {
        return [
            'branch' => ["if (config('members.enabled')) {", '}'],
            'loop' => ['foreach ([1] as $pass) {', '}'],
            'try block' => ['try {', "} finally {\n}"],
        ];
    }

    public function test_fluent_attribute_with_a_key_in_a_variable_keeps_web(): void
    {
        $this->assertPassed($this->analyzeRouteFile("<?php\n\n\$key = 'prefix';\nRoute::middleware('web')->attribute(\$key, 'members')->group(function () {\n    Route::post('/profile', [ProfileController::class, 'update']);\n});\n"));
    }

    /**
     * @dataProvider providerRouterVariableProvider
     */
    #[DataProvider('providerRouterVariableProvider')]
    public function test_router_variable_in_a_provider_covers_its_group_file(string $router): void
    {
        $result = $this->analyzeRouteFiles([
            'app/Providers/MembersRouteProvider.php' => <<<PHP
<?php

namespace App\\Providers;

use Illuminate\\Support\\ServiceProvider;

class MembersRouteProvider extends ServiceProvider
{
    public function boot(): void
    {
        \$router = {$router};
        \$router->middleware('web')->group(base_path('routes/members.php'));
    }
}
PHP,
            'routes/members.php' => "<?php\n\nRoute::post('/profile', [ProfileController::class, 'update']);\n",
        ]);

        $this->assertPassed($result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function providerRouterVariableProvider(): array
    {
        // \$router names the router by its name, whatever it is assigned
        return [
            'a getter' => ['$this->getRouter()'],
            'another container' => ["\$application->make('router')"],
            'a null-coalesced property' => ["\$this->router ?? app('router')"],
        ];
    }

    public function test_a_group_on_a_registrar_variable_reads_only_the_calls_before_it(): void
    {
        $analyzer = new CsrfAnalyzer($this->parser);
        $analyzer->setBasePath($this->createTempDirectory([
            'bootstrap/app.php' => $this->bootstrapWithThen("Route::prefix('c')->group(base_path('routes/custom.php'));"),
            'routes/web.php' => '<?php',
            'routes/custom.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n\$r = Route::prefix('m');\n\$r->group(function () {\n    Route::post('/a', [A::class, 'store']);\n})->middleware('web');\n\$r->group(function () {\n    Route::post('/b', [B::class, 'store']);\n});\n",
        ]));
        $analyzer->setPaths(['bootstrap', 'routes']);

        $this->assertSame([7], array_map(fn ($issue) => $issue->location?->line, $analyzer->analyze()->getIssues()));
    }

    public function test_a_file_group_on_a_registrar_variable_reads_only_the_calls_before_it(): void
    {
        $result = $this->analyzeRouteFiles([
            'bootstrap/app.php' => $this->bootstrapWithThen("Route::prefix('c')->group(base_path('routes/custom.php'));"),
            'routes/web.php' => '<?php',
            'routes/custom.php' => "<?php\n\n\$r = Route::prefix('m');\n\$r->group(base_path('routes/a.php'))->middleware('web');\n\$r->group(base_path('routes/b.php'));\n",
            'routes/a.php' => "<?php\n\nRoute::post('/a', [A::class, 'store']);\n",
            'routes/b.php' => "<?php\n\nRoute::post('/b', [B::class, 'store']);\n",
        ]);

        $this->assertSame(['a.php:3'], array_map(fn ($issue) => basename((string) $issue->location?->file).':'.$issue->location?->line, $result->getIssues()));
    }

    /**
     * @dataProvider escapingRegistrarGroupProvider
     */
    #[DataProvider('escapingRegistrarGroupProvider')]
    public function test_a_group_whose_registrar_escapes_reads_it(string $files): void
    {
        $result = $this->analyzeRouteFiles([
            ...($files === 'provider' ? ['app/Providers/PortalRouteProvider.php' => <<<'PHP'
<?php

namespace App\Providers;

use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;

class PortalRouteProvider extends ServiceProvider
{
    public function boot(): void
    {
        $this->portal();
    }

    private function portal(): mixed
    {
        $r = Route::middleware('web');

        return $r->group(base_path('routes/portal.php'));
    }
}
PHP] : ['bootstrap/app.php' => $this->bootstrapWithThen("\$r = Route::middleware('web');\nreturn \$r->group(base_path('routes/portal.php'));")]),
            'routes/portal.php' => "<?php\n\nRoute::post('/profile', [ProfileController::class, 'update']);\n",
        ]);

        $this->assertPassed($result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function escapingRegistrarGroupProvider(): array
    {
        return [
            'bootstrap' => ['bootstrap'],
            'provider' => ['provider'],
        ];
    }

    private function bootstrapWithThen(string $registration): string
    {
        return "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Support\\Facades\\Route;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(\n        web: __DIR__.'/../routes/web.php',\n        then: function () {\n            {$registration}\n        },\n    )\n    ->create();\n";
    }

    public function test_registrar_variable_group_inside_a_longer_chain(): void
    {
        $this->assertPassed($this->analyzeRouteFile("<?php\n\$m = Route::middleware('web');\n\$m->group(function () {\n    Route::post('/profile', [ProfileController::class, 'update']);\n})->middleware('auth');\n"));
    }

    public function test_fluent_middleware_replaced_through_attribute_is_not_web(): void
    {
        $result = $this->analyzeRouteFile("<?php\n\nRoute::middleware('web')->attribute('middleware', ['auth'])->group(function () {\n    Route::post('/profile', [ProfileController::class, 'update']);\n});\n");

        $this->assertFailed($result);
        $this->assertHasIssueContaining('no "web" middleware detected', $result);
    }

    /**
     * @dataProvider providerRouteVariableProvider
     */
    #[DataProvider('providerRouteVariableProvider')]
    public function test_route_file_held_in_a_variable_on_a_group_in_a_provider(string $value): void
    {
        $result = $this->analyzeRouteFiles([
            'app/Providers/RouteServiceProvider.php' => <<<PHP
<?php

namespace App\\Providers;

use Illuminate\\Support\\Facades\\Route;

class RouteServiceProvider
{
    public function boot(): void
    {
        \$this->routes(function () {
            \$admin = {$value};
            Route::middleware('web')->group(\$admin);
        });
    }
}
PHP,
            'routes/admin.php' => "<?php\n\nRoute::post('/settings', [SettingsController::class, 'update']);\n",
        ]);

        $this->assertPassed($result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function providerRouteVariableProvider(): array
    {
        return [
            'scalar' => ["base_path('routes/admin.php')"],
            'list' => ["[base_path('routes/admin.php')]"],
        ];
    }

    public function test_route_file_variable_overwritten_by_a_foreach_is_not_read_as_its_earlier_value(): void
    {
        $result = $this->analyzeRouteFiles([
            'app/Providers/RouteServiceProvider.php' => <<<'PHP'
<?php

namespace App\Providers;

use Illuminate\Support\Facades\Route;

class RouteServiceProvider
{
    public function boot(): void
    {
        $this->routes(function () {
            $file = base_path('routes/admin.php');
            Route::middleware('auth')->prefix('admin')->group($file);
            foreach (glob(base_path('routes/web/*.php')) as $file) {
                Route::middleware('web')->group($file);
            }
        });
    }
}
PHP,
            'routes/admin.php' => "<?php\n\nRoute::post('/settings', [SettingsController::class, 'update']);\n",
            'routes/web/shop.php' => '<?php',
        ]);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame(3, $result->getIssues()[0]->location?->line);
        $this->assertHasIssueContaining('no "web" middleware detected', $result);
    }

    public function test_route_file_variable_written_in_one_branch_is_not_read_in_another(): void
    {
        $bootstrapApp = <<<'PHP'
<?php

use Illuminate\Foundation\Application;
use Illuminate\Support\Facades\Route;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        then: function () {
            $routes = base_path('routes/public.php');
            if (config('app.admin')) {
                $routes = base_path('routes/admin.php');
                Route::middleware('auth')->group($routes);
            } else {
                Route::middleware('web')->group($routes);
            }
        },
    )
    ->create();
PHP;

        $result = $this->analyzeRouteFiles([
            'bootstrap/app.php' => $bootstrapApp,
            'routes/public.php' => '<?php',
            'routes/admin.php' => "<?php\n\nRoute::post('/settings', [SettingsController::class, 'update']);\n",
        ]);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame(3, $result->getIssues()[0]->location?->line);
        $this->assertHasIssueContaining('no "web" middleware detected', $result);
    }

    /**
     * @dataProvider rewrittenRouteVariableProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('rewrittenRouteVariableProvider')]
    public function test_route_file_variable_rewritten_after_a_group_reads_it_is_not_credited_web(array $files): void
    {
        $result = $this->analyzeRouteFiles($files + [
            'routes/admin.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/settings', [SettingsController::class, 'update']);\n",
            'routes/mobile.php' => "<?php\n",
        ]);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('no "web" middleware detected', $result);
    }

    /**
     * @return array<string, array{array<string, string>}>
     */
    public static function rewrittenRouteVariableProvider(): array
    {
        $provider = fn (string $boot): string => "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Support\\Facades\\Route;\n\nclass RouteServiceProvider\n{\n    public function boot(): void\n    {\n{$boot}\n    }\n}\n";

        return [
            'provider: imported path overwritten by a foreach' => [[
                'app/Providers/RouteServiceProvider.php' => $provider(<<<'PHP'
        $admin = base_path('routes/admin.php');
        $this->routes(function () use ($admin) {
            Route::prefix('admin')->group($admin);
            foreach ([base_path('routes/mobile.php')] as $admin) {
                Route::middleware('web')->group($admin);
            }
        });
PHP),
            ]],
            'provider: list rewritten through a by-reference foreach' => [[
                'app/Providers/RouteServiceProvider.php' => $provider(<<<'PHP'
        $this->routes(function () {
            $files = [base_path('routes/admin.php')];
            Route::prefix('admin')->group($files);
            foreach ($files as &$file) {
                $file = base_path('routes/mobile.php');
            }
            unset($file);
            Route::middleware('web')->group($files);
        });
PHP),
            ]],
            'route file: path passed by reference to another class\'s group()' => [[
                'app/Support/RouteFiles.php' => "<?php\n\nnamespace App\\Support;\n\nclass RouteFiles\n{\n    public function group(&\$file): void\n    {\n        \$file = base_path('routes/mobile.php');\n    }\n}\n",
                'routes/portal.php' => "<?php\n\nuse App\\Support\\RouteFiles;\nuse Illuminate\\Support\\Facades\\Route;\n\n\$file = base_path('routes/admin.php');\n(new RouteFiles)->group(\$file);\nRoute::middleware('web')->group(\$file);\n",
            ]],
            'bootstrap: global path rewritten by a declared function' => [[
                'bootstrap/app.php' => <<<'PHP'
<?php

use Illuminate\Foundation\Application;
use Illuminate\Support\Facades\Route;

$admin = base_path('routes/admin.php');
function useMobileRoutes(): void { $GLOBALS['admin'] = base_path('routes/mobile.php'); }
useMobileRoutes();

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(then: function () use ($admin) { Route::middleware('web')->group($admin); })
    ->create();
PHP,
            ]],
            'route file: path held in a reference the closure imports' => [[
                'routes/portal.php' => <<<'PHP'
<?php

use Illuminate\Support\Facades\Route;

$load = function () use (&$file) {
    $file = base_path('routes/admin.php');
    swapRoutes();
    Route::middleware('web')->group($file);
};
$load();
PHP,
            ]],
            'route file: list rewritten through a by-reference foreach' => [[
                'routes/portal.php' => <<<'PHP'
<?php

use Illuminate\Support\Facades\Route;

$files = [base_path('routes/admin.php')];
Route::prefix('admin')->group($files);
foreach ($files as &$file) {
    $file = base_path('routes/mobile.php');
}
unset($file);
Route::middleware('web')->group($files);
PHP,
            ]],
        ];
    }

    public function test_variable_callback_inside_a_closure_reads_the_closure_it_captured(): void
    {
        $result = $this->analyzeRouteFiles([
            'routes/custom.php' => <<<'PHP'
<?php

$cb = function () { Route::post('/pay', [PayController::class, 'store']); };
$wrap = function () use ($cb) { Route::middleware('web')->group($cb); };
$cb = function () { Route::post('/refund', [RefundController::class, 'store']); };
Route::prefix('r')->group($cb);
Route::prefix('w')->group($wrap);
PHP,
        ]);

        $this->assertFailed($result);
        $this->assertSame([5], array_map(fn ($issue) => $issue->location?->line, $result->getIssues()));
    }

    /**
     * @dataProvider routeFileRouteVariableProvider
     */
    #[DataProvider('routeFileRouteVariableProvider')]
    public function test_file_web_php_loads_through_a_group_path_held_in_a_variable(string $value): void
    {
        $result = $this->analyzeRouteFiles([
            'routes/web.php' => "<?php\n\n\$f = {$value};\nRoute::prefix('billing')->group(\$f);\n",
            'routes/billing.php' => "<?php\n\nRoute::post('/invoices', [InvoiceController::class, 'store']);\n",
            'routes/unused.php' => "<?php\n\nRoute::post('/receipts', [ReceiptController::class, 'store']);\n",
        ]);

        // routes/unused.php is loaded by nothing, so its route still has no 'web'
        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame('unused.php', basename((string) $result->getIssues()[0]->location?->file));
        $this->assertHasIssueContaining('no "web" middleware detected', $result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function routeFileRouteVariableProvider(): array
    {
        return [
            'scalar' => ["base_path('routes/billing.php')"],
            'list' => ["[__DIR__.'/billing.php']"],
        ];
    }

    public function test_in_file_group_given_a_list_covers_each_callback(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

$billingRoutes = function () {
    Route::post('/invoices', [InvoiceController::class, 'store']);
};

Route::middleware('web')->group([function () {
    Route::post('/orders', [OrderController::class, 'store']);
}, $billingRoutes, fn () => Route::post('/refunds', [RefundController::class, 'store'])]);

Route::middleware('auth')->group([function () {
    Route::post('/receipts', [ReceiptController::class, 'store']);
}]);
PHP);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame(12, $result->getIssues()[0]->location?->line);
    }

    public function test_csrf_exclusion_on_a_route_file_reaches_the_files_it_loads(): void
    {
        $bootstrapApp = <<<'PHP'
<?php

use Illuminate\Foundation\Application;
use App\Http\Middleware\VerifyCsrfToken;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        then: function () {
            Route::withoutMiddleware(VerifyCsrfToken::class)->group(base_path('routes/partner.php'));
        },
    )
    ->withMiddleware(function ($middleware) {
        $middleware->group('web', [VerifyCsrfToken::class]);
    })
    ->create();
PHP;

        $tempDir = $this->createTempDirectory([
            'bootstrap/app.php' => $bootstrapApp,
            'routes/partner.php' => "<?php\nRoute::middleware('web')->group(function () {\n    require __DIR__.'/orders.php';\n});",
            'routes/orders.php' => "<?php\nRoute::post('/orders', [OrderController::class, 'store']);",
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertHasIssueContaining('the CSRF middleware is excluded from it', $result);
        $this->assertStringEndsWith('orders.php', (string) $result->getIssues()[0]->location?->file);
    }

    public function test_group_in_an_unloaded_route_file_does_not_strip_a_web_registered_file(): void
    {
        $bootstrapApp = <<<'PHP'
<?php

use Illuminate\Foundation\Application;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        then: function () {
            Route::middleware('web')->group(base_path('routes/partner.php'));
        },
    )
    ->create();
PHP;

        $tempDir = $this->createTempDirectory([
            'bootstrap/app.php' => $bootstrapApp,
            'routes/legacy.php' => "<?php\nRoute::withoutMiddleware('web')->group(base_path('routes/partner.php'));",
            'routes/partner.php' => "<?php\nRoute::post('/orders', [OrderController::class, 'store']);",
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);

        $this->assertPassed($analyzer->analyze());
    }

    public function test_skips_route_file_required_inside_web_group_closure_in_bootstrap(): void
    {
        // Compass pattern: auth.php is require'd inside a ->group(Closure) on a
        // Route::domain()->middleware('web') chain (not via ->group(base_path())).
        $bootstrapApp = <<<'PHP'
<?php

use Illuminate\Foundation\Application;
use Illuminate\Support\Facades\Route;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        web: __DIR__.'/../routes/web.php',
        then: function () {
            Route::domain(config('app.domain'))
                ->middleware('web')
                ->group(function () {
                    require __DIR__.'/../routes/auth.php';
                });
        },
    )
    ->create();
PHP;

        $authPhp = <<<'PHP'
<?php
Route::post('/login', [LoginController::class, 'store']);
Route::post('/register', [RegisterController::class, 'store']);
PHP;

        $tempDir = $this->createTempDirectory([
            'bootstrap/app.php' => $bootstrapApp,
            'routes/web.php' => '<?php // main web routes',
            'routes/auth.php' => $authPhp,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);

        // Should pass — auth.php inherits 'web' middleware from the enclosing closure group.
        $this->assertPassed($analyzer->analyze());
    }

    public function test_passes_api_route_file_registered_with_api_middleware_array(): void
    {
        // Platform's exact pattern: ->middleware(['api', 'throttle:api.rest'])->group(base_path('routes/api-v1.php'))
        // API route files must NOT be flagged — they use Sanctum token auth, not CSRF.
        $bootstrapApp = <<<'PHP'
<?php

use Illuminate\Foundation\Application;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        web: __DIR__.'/../routes/web.php',
        then: function () {
            Route::prefix('api/v1')
                ->middleware(['api', 'throttle:api.rest'])
                ->group(base_path('routes/api-v1.php'));
        },
    )
    ->create();
PHP;

        $apiV1Php = <<<'PHP'
<?php
Route::post('/users', [UserController::class, 'store']);
Route::put('/users/{id}', [UserController::class, 'update']);
Route::delete('/users/{id}', [UserController::class, 'destroy']);
PHP;

        $tempDir = $this->createTempDirectory([
            'bootstrap/app.php' => $bootstrapApp,
            'routes/web.php' => '<?php // main web routes',
            'routes/api-v1.php' => $apiV1Php,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);

        $result = $analyzer->analyze();

        // Should pass — api-v1.php is registered under 'api' middleware (token auth, not CSRF)
        $this->assertPassed($result);
    }

    public function test_skips_route_file_registered_with_api_middleware_in_bootstrap(): void
    {
        // auth.php registered via Route::middleware('api')->group(...) — uses token auth, not CSRF
        $bootstrapApp = <<<'PHP'
<?php

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        then: function () {
            Route::middleware('api')
                ->group(base_path('routes/auth.php'));
        },
    )
    ->create();
PHP;

        $authPhp = <<<'PHP'
<?php
Route::post('/login', [LoginController::class, 'store']);
PHP;

        $tempDir = $this->createTempDirectory([
            'bootstrap/app.php' => $bootstrapApp,
            'routes/web.php' => '<?php // main web routes',
            'routes/auth.php' => $authPhp,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);

        $result = $analyzer->analyze();

        // Should pass — 'api' middleware means token-based auth (Sanctum), CSRF does not apply
        $this->assertPassed($result);
    }

    public function test_skips_versioned_api_routes_file_via_bootstrap_with_routing(): void
    {
        // Pure API app using withRouting(api: [...]) with versioned route files
        $bootstrapApp = <<<'PHP'
<?php

use Illuminate\Foundation\Application;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        api: [__DIR__.'/../routes/v1/api.php', __DIR__.'/../routes/v2/api.php'],
    )
    ->create();
PHP;

        $v1Routes = <<<'PHP'
<?php
Route::post('/v1/users', [UserController::class, 'store']);
PHP;

        $v2Routes = <<<'PHP'
<?php
Route::post('/v2/users', [UserController::class, 'store']);
PHP;

        $tempDir = $this->createTempDirectory([
            'bootstrap/app.php' => $bootstrapApp,
            'routes/v1/api.php' => $v1Routes,
            'routes/v2/api.php' => $v2Routes,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);

        $result = $analyzer->analyze();

        // Should pass — both files are declared as API routes via withRouting(api: [...])
        $this->assertPassed($result);
    }

    public function test_skips_versioned_api_routes_registered_in_provider(): void
    {
        // Laravel 9/10 pattern: RouteServiceProvider registers versioned API files
        $provider = <<<'PHP'
<?php

namespace App\Providers;

use Illuminate\Foundation\Support\Providers\RouteServiceProvider as ServiceProvider;
use Illuminate\Support\Facades\Route;

class RoutingServiceProvider extends ServiceProvider
{
    public function boot(): void
    {
        $this->routes(function () {
            Route::middleware('api')
                ->prefix('api/v1')
                ->group(base_path('routes/v1/api.php'));

            Route::middleware('api')
                ->prefix('api/v2')
                ->group(base_path('routes/v2/api.php'));
        });
    }
}
PHP;

        $v1Routes = <<<'PHP'
<?php
Route::post('/users', [UserController::class, 'store']);
PHP;

        $v2Routes = <<<'PHP'
<?php
Route::post('/users', [UserController::class, 'store']);
Route::delete('/users/{id}', [UserController::class, 'destroy']);
PHP;

        $tempDir = $this->createTempDirectory([
            'app/Providers/RoutingServiceProvider.php' => $provider,
            'routes/v1/api.php' => $v1Routes,
            'routes/v2/api.php' => $v2Routes,
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes', 'app']);

        $result = $analyzer->analyze();

        // Should pass — both versioned API files are registered under 'api' middleware in provider
        $this->assertPassed($result);
    }

    // ==================== Each Load of a Route File ====================

    /**
     * @dataProvider csrfClassExcludedUnderApiProvider
     *
     * @param  array<string, string>  $files
     * @param  string  $line  The reported route as file:line
     */
    #[DataProvider('csrfClassExcludedUnderApiProvider')]
    public function test_reports_route_excluding_the_csrf_class_its_api_group_applies(array $files, string $line): void
    {
        $result = $this->analyzeRouteFiles($files);

        $this->assertFailed($result);
        $this->assertSame([$line], $this->issueLines($result));
    }

    /**
     * Each case: an api group that applies the CSRF class, loading a route that excludes it,
     * whether bootstrap/app.php or the route file itself declares the group.
     *
     * @return array<string, array{array<string, string>, string}>
     */
    public static function csrfClassExcludedUnderApiProvider(): array
    {
        $csrf = '\\Illuminate\\Foundation\\Http\\Middleware\\ValidateCsrfToken::class';
        $route = "Route::post('/spa/carts', CartController::class)->withoutMiddleware({$csrf});";

        return [
            'group in bootstrap/app.php' => [[
                'bootstrap/app.php' => self::bootstrapThen("Route::middleware(['api', {$csrf}])->group(base_path('routes/spa.php'));"),
                'routes/spa.php' => "<?php\n\n{$route}\n",
            ], 'spa.php:3'],
            'group in the route file' => [[
                'routes/spa.php' => "<?php\n\nRoute::middleware(['api', {$csrf}])->group(function () {\n    {$route}\n});\n",
            ], 'spa.php:4'],
        ];
    }

    public function test_csrf_class_a_route_applies_survives_a_load_excluding_a_class_it_does_not_extend(): void
    {
        $csrf = '\\Illuminate\\Foundation\\Http\\Middleware\\ValidateCsrfToken::class';
        $result = $this->onLaravelMajor(12, fn (): ResultInterface => $this->analyzeRouteFiles([
            'app/Http/Middleware/VerifyCsrfToken.php' => self::APP_VERIFY_CSRF_TOKEN,
            'bootstrap/app.php' => self::bootstrapThen("Route::middleware('web')->withoutMiddleware({$csrf})->group(base_path('routes/partner.php'));"),
            'routes/partner.php' => "<?php\n\nRoute::post('/partner/quotes', QuoteController::class)->middleware(\\App\\Http\\Middleware\\VerifyCsrfToken::class);\nRoute::post('/partner/invoices', InvoiceController::class);\n",
        ]));

        // Before Laravel 13 ValidateCsrfToken extends VerifyCsrfToken, so excluding it leaves the
        // application class the first route applies; the second route has no check left
        $this->assertFailed($result);
        $this->assertSame(['partner.php:4'], $this->issueLines($result));
        $this->assertHasIssueContaining('the CSRF middleware is excluded from it', $result);
    }

    /**
     * @dataProvider loadsWithoutWebProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('loadsWithoutWebProvider')]
    public function test_reports_route_file_one_of_its_loads_leaves_without_web(array $files): void
    {
        $result = $this->analyzeRouteFiles($files);

        $this->assertFailed($result);
        $this->assertSame(['shop.php:3'], $this->issueLines($result));
        $this->assertHasIssueContaining('no "web" middleware detected', $result);
    }

    /**
     * Each case: a route file one load registers under 'web' and another without it, which
     * Laravel registers once per load.
     *
     * @return array<string, array{array<string, string>}>
     */
    public static function loadsWithoutWebProvider(): array
    {
        $shop = "<?php\n\nRoute::post('/checkout', CheckoutController::class);\n";

        return [
            'two groups in bootstrap/app.php' => [[
                'bootstrap/app.php' => self::bootstrapThen("Route::middleware('web')->group(base_path('routes/shop.php'));\n            Route::prefix('legacy')->group(base_path('routes/shop.php'));"),
                'routes/shop.php' => $shop,
            ]],
            'two plain loads and a web load' => [[
                'bootstrap/app.php' => self::bootstrapThen("Route::middleware('web')->group(base_path('routes/shop.php'));\n            Route::prefix('legacy')->group(base_path('routes/shop.php'));\n            Route::prefix('archive')->group(base_path('routes/shop.php'));"),
                'routes/shop.php' => $shop,
            ]],
            'two route files, one inside a web group' => [[
                'routes/storefront.php' => "<?php\n\nRoute::middleware('web')->group(function () {\n    require __DIR__.'/shop.php';\n});\n",
                'routes/legacy.php' => "<?php\n\nRoute::prefix('legacy')->group(function () {\n    require __DIR__.'/shop.php';\n});\n",
                'routes/shop.php' => $shop,
            ]],
            'one route file, inside and outside a web group' => [[
                'routes/storefront.php' => "<?php\n\nRoute::middleware('web')->group(base_path('routes/shop.php'));\nRoute::prefix('legacy')->group(base_path('routes/shop.php'));\n",
                'routes/shop.php' => $shop,
            ]],
            'a provider routes() closure' => [[
                'app/Providers/RouteServiceProvider.php' => self::routeServiceProvider("public function boot(): void\n    {\n        \$this->routes(function () {\n            Route::middleware('web')->group(base_path('routes/shop.php'));\n            Route::prefix('legacy')->group(base_path('routes/shop.php'));\n        });\n    }"),
                'routes/shop.php' => $shop,
            ]],
            'provider methods map() calls' => [[
                'app/Providers/RouteServiceProvider.php' => self::routeServiceProvider("public function map(): void\n    {\n        \$this->mapWebRoutes();\n        \$this->mapLegacyRoutes();\n    }\n\n    protected function mapWebRoutes(): void\n    {\n        Route::middleware('web')->group(base_path('routes/shop.php'));\n    }\n\n    protected function mapLegacyRoutes(): void\n    {\n        Route::prefix('legacy')->group(base_path('routes/shop.php'));\n    }"),
                'routes/shop.php' => $shop,
            ]],
            'a later plain load replacing a web load made by loadRoutesFrom() in a group' => [[
                'app/Providers/AppServiceProvider.php' => "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Support\\Facades\\Route;\n\nclass AppServiceProvider extends \\Illuminate\\Support\\ServiceProvider\n{\n    public function boot(): void\n    {\n        Route::middleware('web')->group(function () {\n            \$this->loadRoutesFrom(base_path('routes/shop.php'));\n        });\n        Route::group([], base_path('routes/shop.php'));\n    }\n}\n",
                'routes/shop.php' => $shop,
            ]],
            'a later plain load through a path variable' => [[
                'bootstrap/app.php' => self::bootstrapThen("\$shop = base_path('routes/shop.php');\n            Route::middleware('web')->group(base_path('routes/shop.php'));\n            Route::group([], \$shop);"),
                'routes/shop.php' => $shop,
            ]],
            'a later plain load through a variable holding a list of paths' => [[
                'bootstrap/app.php' => self::bootstrapThen("\$files = [base_path('routes/shop.php')];\n            Route::middleware('web')->group(base_path('routes/shop.php'));\n            Route::group([], \$files);"),
                'routes/shop.php' => $shop,
            ]],
            'a using: callback beside then: null, which Laravel keeps' => [[
                'app/Providers/AppServiceProvider.php' => "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Support\\Facades\\Route;\n\nclass AppServiceProvider extends \\Illuminate\\Support\\ServiceProvider\n{\n    public function boot(): void\n    {\n        Route::middleware('web')->group(base_path('routes/shop.php'));\n    }\n}\n",
                'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Support\\Facades\\Route;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(\n        using: function () {\n            Route::prefix('legacy')->group(base_path('routes/shop.php'));\n        },\n        then: null,\n    )\n    ->create();\n",
                'routes/shop.php' => $shop,
            ]],
            'a later plain load replacing a web load of the same routes' => [[
                'bootstrap/app.php' => self::bootstrapThen("Route::middleware('web')->group(base_path('routes/shop.php'));\n            Route::group([], base_path('routes/shop.php'));"),
                'routes/shop.php' => $shop,
            ]],
        ];
    }

    /**
     * @dataProvider loadsUnderWebProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('loadsUnderWebProvider')]
    public function test_skips_route_file_every_load_registers_under_web(array $files): void
    {
        $this->assertPassed($this->analyzeRouteFiles($files));
    }

    /**
     * Each case: a route file every load of which registers under 'web', including through
     * require cycles, which must end.
     *
     * @return array<string, array{array<string, string>}>
     */
    public static function loadsUnderWebProvider(): array
    {
        $shop = "<?php\n\nRoute::post('/checkout', CheckoutController::class);\n";

        return [
            'one web group in bootstrap/app.php' => [[
                'bootstrap/app.php' => self::bootstrapThen("Route::middleware('web')->group(base_path('routes/shop.php'));"),
                'routes/shop.php' => $shop,
            ]],
            'two web groups in bootstrap/app.php' => [[
                'bootstrap/app.php' => self::bootstrapThen("Route::middleware('web')->group(base_path('routes/shop.php'));\n            Route::middleware('web')->prefix('legacy')->group(base_path('routes/shop.php'));"),
                'routes/shop.php' => $shop,
            ]],
            'routes/web.php and a web group in another route file' => [[
                'routes/web.php' => "<?php\n\nrequire __DIR__.'/shop.php';\n",
                'routes/storefront.php' => "<?php\n\nRoute::middleware('web')->prefix('store')->group(base_path('routes/shop.php'));\n",
                'routes/shop.php' => $shop,
            ]],
            'routes/web.php and a require from a route file nothing loads' => [[
                'routes/web.php' => "<?php\n\nrequire __DIR__.'/shop.php';\n",
                'routes/legacy.php' => "<?php\n\nrequire __DIR__.'/shop.php';\n",
                'routes/shop.php' => $shop,
            ]],
            'routes/web.php required by a route file nothing loads' => [[
                'routes/web.php' => $shop,
                'routes/mirror.php' => "<?php\n\nRoute::prefix('m')->group(function () {\n    require __DIR__.'/web.php';\n});\n",
            ]],
            'a require_once of a file routes/web.php already required' => [[
                'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Support\\Facades\\Route;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(\n        web: __DIR__.'/../routes/web.php',\n        then: function () {\n            Route::prefix('legacy')->group(base_path('routes/legacy.php'));\n        },\n    )\n    ->create();\n",
                'routes/web.php' => "<?php\n\nrequire_once __DIR__.'/shop.php';\n",
                'routes/legacy.php' => "<?php\n\nrequire_once __DIR__.'/shop.php';\n",
                'routes/shop.php' => $shop,
            ]],
            'a provider method nothing calls' => [[
                'app/Providers/RouteServiceProvider.php' => self::routeServiceProvider("public function boot(): void\n    {\n        Route::middleware('web')->group(base_path('routes/shop.php'));\n    }\n\n    protected function mapLegacyRoutes(): void\n    {\n        Route::prefix('legacy')->group(base_path('routes/shop.php'));\n    }"),
                'routes/shop.php' => $shop,
            ]],
            'a load whose middleware cannot be read' => [[
                'bootstrap/app.php' => self::bootstrapThen("Route::middleware('web')->group(base_path('routes/shop.php'));\n            Route::middleware(config('shop.middleware'))->prefix('m')->group(base_path('routes/shop.php'));"),
                'routes/shop.php' => $shop,
            ]],
            'a later web load replacing a plain load of the same routes' => [[
                'bootstrap/app.php' => self::bootstrapThen("Route::group([], base_path('routes/shop.php'));\n            Route::middleware('web')->group(base_path('routes/shop.php'));"),
                'routes/shop.php' => $shop,
            ]],
            'map() beside a routes() closure, which Laravel then never calls' => [[
                'app/Providers/RouteServiceProvider.php' => self::routeServiceProvider("public function boot(): void\n    {\n        \$this->routes(function () {\n            Route::middleware('web')->group(base_path('routes/shop.php'));\n        });\n    }\n\n    public function map(): void\n    {\n        Route::prefix('legacy')->group(base_path('routes/shop.php'));\n    }"),
                'routes/shop.php' => $shop,
            ]],
            'map() on a provider that is not a RouteServiceProvider' => [[
                'bootstrap/app.php' => self::bootstrapThen("Route::middleware('web')->group(base_path('routes/shop.php'));"),
                'app/Providers/AppServiceProvider.php' => "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Support\\Facades\\Route;\n\nclass AppServiceProvider extends \\Illuminate\\Support\\ServiceProvider\n{\n    public function map(): void\n    {\n        Route::prefix('legacy')->group(base_path('routes/shop.php'));\n    }\n}\n",
                'routes/shop.php' => $shop,
            ]],
            'a require_once after a plain require' => [[
                'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Support\\Facades\\Route;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(\n        web: __DIR__.'/../routes/web.php',\n        then: function () {\n            Route::prefix('legacy')->group(base_path('routes/legacy.php'));\n        },\n    )\n    ->create();\n",
                'routes/web.php' => "<?php\n\nrequire __DIR__.'/shop.php';\n",
                'routes/legacy.php' => "<?php\n\nrequire_once __DIR__.'/shop.php';\n",
                'routes/shop.php' => $shop,
            ]],
            'a chained prefix() replacing the one before it' => [[
                'bootstrap/app.php' => self::bootstrapThen("Route::prefix('x')->prefix('legacy')->group(base_path('routes/shop.php'));\n            Route::middleware('web')->prefix('legacy')->group(base_path('routes/shop.php'));"),
                'routes/shop.php' => $shop,
            ]],
            'a require in map() beside a routes() closure' => [[
                'app/Providers/RouteServiceProvider.php' => self::routeServiceProvider("public function boot(): void\n    {\n        \$this->routes(function () {\n            Route::middleware('web')->group(base_path('routes/shop.php'));\n        });\n    }\n\n    public function map(): void\n    {\n        require base_path('routes/shop.php');\n    }"),
                'routes/shop.php' => $shop,
            ]],
            'loadRoutesFrom() in a provider method nothing calls' => [[
                'app/Providers/RouteServiceProvider.php' => self::routeServiceProvider("public function boot(): void\n    {\n        Route::middleware('web')->group(base_path('routes/shop.php'));\n    }\n\n    protected function legacyRoutes(): void\n    {\n        \$this->loadRoutesFrom(base_path('routes/shop.php'));\n    }"),
                'routes/shop.php' => $shop,
            ]],
            'a group in a provider method nothing calls' => [[
                'app/Providers/RouteServiceProvider.php' => self::routeServiceProvider("public function boot(): void\n    {\n        Route::middleware('web')->group(base_path('routes/shop.php'));\n    }\n\n    protected function legacyRoutes(): void\n    {\n        Route::group([], base_path('routes/shop.php'));\n    }"),
                'routes/shop.php' => $shop,
            ]],
            'a later web load replacing a require inside a group callback' => [[
                'bootstrap/app.php' => self::bootstrapThen("Route::group([], function () {\n                require base_path('routes/shop.php');\n            });\n            Route::middleware('web')->group(base_path('routes/shop.php'));"),
                'routes/shop.php' => $shop,
            ]],
            'a later web load replacing a load under an empty prefix' => [[
                'bootstrap/app.php' => self::bootstrapThen("Route::prefix('/')->group(base_path('routes/shop.php'));\n            Route::middleware('web')->prefix('')->group(base_path('routes/shop.php'));"),
                'routes/shop.php' => $shop,
            ]],
            'a using: callback beside then:, which Laravel discards' => [[
                'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Support\\Facades\\Route;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(\n        using: function () {\n            Route::prefix('legacy')->group(base_path('routes/shop.php'));\n        },\n        then: function () {\n            Route::middleware('web')->group(base_path('routes/shop.php'));\n        },\n    )\n    ->create();\n",
                'routes/shop.php' => $shop,
            ]],
            'a routes() closure load replacing a load boot() makes first' => [[
                'app/Providers/RouteServiceProvider.php' => self::routeServiceProvider("public function boot(): void\n    {\n        Route::group([], base_path('routes/shop.php'));\n        \$this->routes(function () {\n            Route::middleware('web')->group(base_path('routes/shop.php'));\n        });\n    }"),
                'routes/shop.php' => $shop,
            ]],
            'a later web load through a path variable' => [[
                'bootstrap/app.php' => self::bootstrapThen("\$shop = base_path('routes/shop.php');\n            Route::group([], base_path('routes/shop.php'));\n            Route::middleware('web')->group(\$shop);"),
                'routes/shop.php' => $shop,
            ]],
            'a later web load through a variable holding a list of paths' => [[
                'bootstrap/app.php' => self::bootstrapThen("\$files = [base_path('routes/shop.php')];\n            Route::group([], base_path('routes/shop.php'));\n            Route::middleware('web')->group(\$files);"),
                'routes/shop.php' => $shop,
            ]],
            'a positional using callback beside then:' => [[
                'bootstrap/app.php' => "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Support\\Facades\\Route;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(\n        function () {\n            Route::prefix('legacy')->group(base_path('routes/shop.php'));\n        },\n        then: function () {\n            Route::middleware('web')->group(base_path('routes/shop.php'));\n        },\n    )\n    ->create();\n",
                'routes/shop.php' => $shop,
            ]],
            'a require cycle under routes/web.php' => [[
                'routes/web.php' => "<?php\n\nrequire __DIR__.'/shop.php';\n",
                'routes/shop.php' => "<?php\n\nRoute::post('/checkout', CheckoutController::class);\nRoute::prefix('again')->group(function () {\n    require_once __DIR__.'/cart.php';\n});\n",
                'routes/cart.php' => "<?php\n\nRoute::post('/cart', CartController::class);\nRoute::prefix('more')->group(function () {\n    require_once __DIR__.'/shop.php';\n});\n",
            ]],
        ];
    }

    public function test_reports_route_once_when_several_loads_leave_it_unprotected(): void
    {
        $result = $this->analyzeRouteFiles([
            'bootstrap/app.php' => self::bootstrapThen("Route::middleware('web')->withoutMiddleware('web')->group(base_path('routes/shop.php'));\n            Route::prefix('legacy')->group(base_path('routes/shop.php'));\n            Route::prefix('archive')->group(base_path('routes/shop.php'));"),
            'routes/shop.php' => "<?php\n\nRoute::post('/checkout', CheckoutController::class);\n",
        ]);

        $this->assertFailed($result);
        $this->assertSame(['shop.php:3'], $this->issueLines($result));
    }

    public function test_require_cycle_outside_any_known_load_ends(): void
    {
        $result = $this->analyzeRouteFiles([
            'routes/shop.php' => "<?php\n\nRoute::post('/checkout', CheckoutController::class);\nRoute::middleware('web')->group(function () {\n    require __DIR__.'/cart.php';\n});\n",
            'routes/cart.php' => "<?php\n\nRoute::post('/cart', CartController::class);\nrequire __DIR__.'/shop.php';\n",
        ]);

        $this->assertFailed($result);
        $this->assertSame(['shop.php:3'], $this->issueLines($result));
    }

    /**
     * bootstrap/app.php registering routes in withRouting(then: ...).
     */
    private static function bootstrapThen(string $then): string
    {
        return "<?php\n\nuse Illuminate\\Foundation\\Application;\nuse Illuminate\\Support\\Facades\\Route;\n\nreturn Application::configure(basePath: dirname(__DIR__))\n    ->withRouting(\n        then: function () {\n            {$then}\n        },\n    )\n    ->create();\n";
    }

    /**
     * app/Providers/RouteServiceProvider.php with $body as its class body.
     */
    private static function routeServiceProvider(string $body): string
    {
        return "<?php\n\nnamespace App\\Providers;\n\nuse Illuminate\\Support\\Facades\\Route;\n\nclass RouteServiceProvider extends \\Illuminate\\Foundation\\Support\\Providers\\RouteServiceProvider\n{\n    {$body}\n}\n";
    }

    /**
     * Each issue as file:line, the file by its base name.
     *
     * @return list<string>
     */
    private function issueLines(ResultInterface $result): array
    {
        return array_values(array_map(fn ($issue) => basename((string) $issue->location?->file).':'.$issue->location?->line, $result->getIssues()));
    }

    // ==================== Middleware Added Through a Route Variable ====================

    /**
     * @dataProvider routeVariableMiddlewareProvider
     */
    #[DataProvider('routeVariableMiddlewareProvider')]
    public function test_middleware_added_through_the_variable_holding_a_route(string $statements, ?string $message): void
    {
        $result = $this->analyzeRouteFile(<<<PHP
<?php

use App\Http\Middleware\VerifyCsrfToken;

\$route = Route::post('/ledgers', [LedgerController::class, 'store']);
{$statements}
PHP);

        if ($message === null) {
            $this->assertPassed($result);

            return;
        }

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame($message, $result->getIssues()[0]->message);
        $this->assertSame(5, $result->getIssues()[0]->location?->line);
    }

    /**
     * @return array<string, array{string, string|null}>
     */
    public static function routeVariableMiddlewareProvider(): array
    {
        $missing = 'POST route in custom route file missing CSRF protection - no "web" middleware detected';
        $stripped = 'POST route in custom route file missing CSRF protection - the CSRF middleware is excluded from it';

        return [
            'web added' => ["\$route->middleware('web');", null],
            'web added as a list' => ["\$route->middleware(['web']);", null],
            'web added after another call' => ["\$route->name('ledgers.store')->middleware('web');", null],
            'web added by a later statement' => ["\$route->name('ledgers.store');\n\$route->middleware('web');", null],
            'web added beside other middleware' => ["\$route->middleware('auth');\n\$route->middleware('web');", null],
            'nothing added' => ['', $missing],
            'other middleware added' => ["\$route->middleware('auth');", $missing],
            'web added in a branch' => ["if (config('ledgers.enabled')) {\n    \$route->middleware('web');\n}", $missing],
            'web added then excluded' => ["\$route->middleware('web');\n\$route->withoutMiddleware('web');", $stripped],
            'web added then its CSRF class excluded' => ["\$route->middleware('web');\n\$route->withoutMiddleware(VerifyCsrfToken::class);", $stripped],
            'web added and excluded in one chain' => ["\$route->middleware('web')->withoutMiddleware([VerifyCsrfToken::class]);", $stripped],
            'web added after a Route method outside the registrar attributes' => ["\$route->withTrashed();\n\$route->middleware('web');", null],
            'web added after a where constraint' => ["\$route->whereNumber('ledger');\n\$route->middleware('web');", null],
            'web added through a nullsafe call' => ["\$route?->middleware('web');", null],
            'web added through a nullsafe chain' => ["\$route?->name('ledgers.store')->middleware('web');", null],
            'web added through a nullsafe call then excluded' => ["\$route?->middleware('web');\n\$route->withoutMiddleware('web');", $stripped],
        ];
    }

    public function test_web_added_through_a_route_variable_matches_the_chained_form(): void
    {
        $this->assertPassed($this->analyzeRouteFile(<<<'PHP'
<?php

Route::post('/ledgers', [LedgerController::class, 'store'])->middleware('web');
PHP));
    }

    public function test_web_added_through_a_reassigned_route_variable_reaches_only_the_route_it_holds(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

$route = Route::post('/ledgers', [LedgerController::class, 'store']);
$route = Route::put('/ledgers/{ledger}', [LedgerController::class, 'update']);
$route->middleware('web');
PHP);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame('POST route in custom route file missing CSRF protection - no "web" middleware detected', $result->getIssues()[0]->message);
        $this->assertSame(3, $result->getIssues()[0]->location?->line);
    }

    public function test_web_added_through_a_route_variable_before_it_holds_the_route_is_not_credited(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

$route = new LedgerRouteOptions();
$route->middleware('web');
$route = Route::post('/ledgers', [LedgerController::class, 'store']);
PHP);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame(5, $result->getIssues()[0]->location?->line);
    }

    public function test_web_added_through_a_variable_holding_something_else_credits_no_route(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

Route::post('/ledgers', [LedgerController::class, 'store']);
$route = new LedgerRouteOptions();
$route->middleware('web');
PHP);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame('POST route in custom route file missing CSRF protection - no "web" middleware detected', $result->getIssues()[0]->message);
        $this->assertSame(3, $result->getIssues()[0]->location?->line);
    }

    public function test_web_added_through_a_registrar_variable_route_reaches_each_route_alone(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

$ledgers = Route::prefix('ledgers');
$store = $ledgers->post('/', [LedgerController::class, 'store']);
$ledgers->put('/{ledger}', [LedgerController::class, 'update']);
$store->middleware('web');
PHP);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame('PUT route in custom route file missing CSRF protection - no "web" middleware detected', $result->getIssues()[0]->message);
        $this->assertSame(5, $result->getIssues()[0]->location?->line);
    }

    public function test_routes_on_a_registrar_variable_are_each_reported_at_their_own_line(): void
    {
        $result = $this->analyzeRouteFile(<<<'PHP'
<?php

$invoices = Route::prefix('invoices');
$invoices->post('/', [InvoiceController::class, 'store']);
$invoices->put('/{invoice}', [InvoiceController::class, 'update']);
PHP);

        $this->assertFailed($result);
        $this->assertIssueCount(2, $result);
        $issues = $result->getIssues();
        $this->assertSame('POST route in custom route file missing CSRF protection - no "web" middleware detected', $issues[0]->message);
        $this->assertSame(4, $issues[0]->location?->line);
        $this->assertSame('PUT route in custom route file missing CSRF protection - no "web" middleware detected', $issues[1]->message);
        $this->assertSame(5, $issues[1]->location?->line);
    }

    /**
     * @dataProvider sharedRouterCallProvider
     */
    #[DataProvider('sharedRouterCallProvider')]
    public function test_routes_made_on_a_variable_holding_a_router_call_are_each_judged_alone(string $assignment, string $variable): void
    {
        $result = $this->analyzeRouteFile(<<<PHP
<?php

{$assignment}
{$variable}->post('/invoices', [InvoiceController::class, 'store']);
{$variable}->put('/invoices/{invoice}', [InvoiceController::class, 'update']);
{$variable}->delete('/invoices/{invoice}', [InvoiceController::class, 'destroy'])->middleware('web');
PHP);

        $this->assertFailed($result);
        $this->assertIssueCount(2, $result);
        $issues = $result->getIssues();
        $this->assertSame('POST route in custom route file missing CSRF protection - no "web" middleware detected', $issues[0]->message);
        $this->assertSame(4, $issues[0]->location?->line);
        $this->assertSame('PUT route in custom route file missing CSRF protection - no "web" middleware detected', $issues[1]->message);
        $this->assertSame(5, $issues[1]->location?->line);
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function sharedRouterCallProvider(): array
    {
        return [
            'facade root in $router' => ['$router = Route::getFacadeRoot();', '$router'],
            'facade root in another variable' => ['$invoiceRoutes = Route::getFacadeRoot();', '$invoiceRoutes'],
            'router macro' => ['$tenant = Route::tenant();', '$tenant'],
        ];
    }

    public function test_route_action_middleware_is_read_on_a_route_made_on_the_facade_root(): void
    {
        $this->assertPassed($this->analyzeRouteFile(<<<'PHP'
<?php

Route::getFacadeRoot()->post('/invoices', ['middleware' => 'web', 'uses' => 'InvoiceController@store']);
PHP));
    }

    /**
     * @dataProvider loopRouteVariableProvider
     */
    #[DataProvider('loopRouteVariableProvider')]
    public function test_middleware_added_through_a_route_variable_in_a_loop_body(string $body, string $after, bool $covered): void
    {
        $result = $this->analyzeRouteFile(<<<PHP
<?php

foreach (['/invoices', '/credit-notes'] as \$path) {
    \$route = Route::post(\$path, [InvoiceController::class, 'store']);
{$body}
}
{$after}
PHP);

        if ($covered) {
            $this->assertPassed($result);

            return;
        }

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame('POST route in custom route file missing CSRF protection - no "web" middleware detected', $result->getIssues()[0]->message);
        $this->assertSame(4, $result->getIssues()[0]->location?->line);
    }

    /**
     * @return array<string, array{string, string, bool}>
     */
    public static function loopRouteVariableProvider(): array
    {
        return [
            'web added in the same body' => ["    \$route->middleware('web');", '', true],
            'web added after another call in the same body' => ["    \$route->name('invoices.store');\n    \$route->middleware('web');", '', true],
            'web added in a branch of the body' => ["    if (config('invoices.enabled')) {\n        \$route->middleware('web');\n    }", '', false],
            'web added after the loop' => ['', "\$route->middleware('web');", false],
            'web added after a continue' => ["    if (\$path === '/credit-notes') {\n        continue;\n    }\n    \$route->middleware('web');", '', false],
            'nothing added' => ['', '', false],
        ];
    }

    public function test_web_php_route_excluding_csrf_through_its_variable_is_reported(): void
    {
        $result = $this->analyzeRouteFiles(['routes/web.php' => <<<'PHP'
<?php

use App\Http\Middleware\VerifyCsrfToken;

Route::post('/ledgers', [LedgerController::class, 'store']);

$notify = Route::post('/ledgers/notify', LedgerNotifyController::class);
$notify->withoutMiddleware(VerifyCsrfToken::class);
PHP]);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame('POST route excludes the CSRF middleware through withoutMiddleware() or excluded_middleware', $result->getIssues()[0]->message);
        $this->assertSame(7, $result->getIssues()[0]->location?->line);
    }

    /**
     * @dataProvider earlyExitRouteVariableProvider
     */
    #[DataProvider('earlyExitRouteVariableProvider')]
    public function test_web_added_through_a_route_variable_after_an_early_exit_is_not_credited(string $code, int $line): void
    {
        $result = $this->analyzeRouteFile("<?php\n\n{$code}\n");

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame('POST route in custom route file missing CSRF protection - no "web" middleware detected', $result->getIssues()[0]->message);
        $this->assertSame($line, $result->getIssues()[0]->location?->line);
    }

    /**
     * @return array<string, array{string, int}>
     */
    public static function earlyExitRouteVariableProvider(): array
    {
        return [
            'return in a branch' => ["\$route = Route::post('/payouts', [PayoutController::class, 'store']);\nif (! config('payouts.web')) {\n    return;\n}\n\$route->middleware('web');", 3],
            'throw expression' => ["\$route = Route::post('/payouts', [PayoutController::class, 'store']);\nconfig('payouts.web') or throw new RuntimeException('Payouts are disabled');\n\$route->middleware('web');", 3],
            'exit in a branch' => ["\$route = Route::post('/payouts', [PayoutController::class, 'store']);\nif (! config('payouts.web')) {\n    exit;\n}\n\$route->middleware('web');", 3],
            'return in a loop body' => ["foreach (['/payouts'] as \$path) {\n    \$route = Route::post(\$path, [PayoutController::class, 'store']);\n    if (\$path === '/payouts') {\n        return;\n    }\n    \$route->middleware('web');\n}", 4],
        ];
    }

    public function test_web_added_through_a_route_variable_after_an_exit_in_a_closure_is_credited(): void
    {
        $this->assertPassed($this->analyzeRouteFile(<<<'PHP'
<?php

$route = Route::post('/payouts', [PayoutController::class, 'store']);
$guard = function () {
    return config('payouts.web');
};
$route->middleware('web');
PHP));
    }

    /**
     * @dataProvider creditedRouteVariableProvider
     */
    #[DataProvider('creditedRouteVariableProvider')]
    public function test_web_added_through_a_route_variable_is_credited(string $code): void
    {
        $this->assertPassed($this->analyzeRouteFile("<?php\n\n{$code}\n"));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function creditedRouteVariableProvider(): array
    {
        return [
            'nullsafe verb on a router variable' => ["\$payouts = app('router');\n\$route = \$payouts?->post('/payouts', [PayoutController::class, 'store']);\n\$route->middleware('web');"],
            'nullsafe call in the assignment' => ["\$route = Route::post('/payouts', [PayoutController::class, 'store'])?->name('payouts.store');\n\$route->middleware('web');"],
            'sibling loop bodies reuse the variable' => ["foreach (['/payouts'] as \$path) {\n    \$route = Route::post(\$path, [PayoutController::class, 'store']);\n    \$route->middleware('web');\n}\nforeach (['/refunds'] as \$path) {\n    \$route = Route::put(\$path, [RefundController::class, 'update']);\n    \$route->middleware('web');\n}"],
            'assigned in the scope and in a loop body' => ["\$route = Route::post('/payouts', [PayoutController::class, 'store']);\n\$route->middleware('web');\nforeach (['/refunds'] as \$path) {\n    \$route = Route::put(\$path, [RefundController::class, 'update']);\n    \$route->middleware('web');\n}"],
            'break of an inner loop' => ["foreach (['/payouts'] as \$path) {\n    \$route = Route::post(\$path, [PayoutController::class, 'store']);\n    foreach ([1] as \$attempt) {\n        break;\n    }\n    \$route->middleware('web');\n}"],
            'break of a switch' => ["foreach (['/payouts'] as \$path) {\n    \$route = Route::post(\$path, [PayoutController::class, 'store']);\n    switch (\$path) {\n        case '/payouts':\n            \$kind = 'payout';\n            break;\n    }\n    \$route->middleware('web');\n}"],
            'resource narrowed to reads' => ["\$photos = Route::resource('photos', PhotoController::class);\n\$photos->only(['index', 'show']);"],
            'resource narrowed to reads chained' => ["Route::resource('photos', PhotoController::class)->only(['index', 'show']);"],
        ];
    }

    /**
     * @dataProvider loopExitAfterTheMiddlewareProvider
     */
    #[DataProvider('loopExitAfterTheMiddlewareProvider')]
    public function test_web_added_through_a_route_variable_before_a_loop_exit_is_credited(string $code): void
    {
        $this->assertPassed($this->analyzeRouteFile("<?php\n\n{$code}\n"));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function loopExitAfterTheMiddlewareProvider(): array
    {
        $route = "\$route = Route::post(\$path, [PayoutController::class, 'store']);\n";
        $web = "\$route->middleware('web');\n";
        $exit = fn (string $exit): string => "if (\$path === '/refunds') {\n    {$exit};\n}\n";
        $loop = fn (string $body): string => "foreach (['/payouts', '/refunds'] as \$path) {\n{$body}}";

        return [
            'break in a branch' => [$loop($route.$web.$exit('break'))],
            'continue in a branch' => [$loop($route.$web.$exit('continue'))],
            'break ending the body' => [$loop($route.$web."break;\n")],
            'continue ending the body' => [$loop($route.$web."continue;\n")],
            'continue before the route is made' => [$loop($exit('continue').$route.$web)],
            'break before the route is made' => [$loop($exit('break').$route.$web)],
            'break 2 in a nested loop' => [$loop("foreach (['eu', 'us'] as \$region) {\n".$route.$web.$exit('break 2')."}\n")],
            'continue 2 in a nested loop' => [$loop("foreach (['eu', 'us'] as \$region) {\n".$route.$web.$exit('continue 2')."}\n")],
            'break 2 in a loop after the middleware' => [$loop($route.$web."foreach (['eu', 'us'] as \$region) {\n".$exit('break 2')."}\n")],
            'break in an inner loop before the middleware' => [$loop($route."foreach (['eu', 'us'] as \$region) {\n".$exit('break')."}\n".$web)],
            'continue 2 in a switch after the middleware' => [$loop($route.$web."switch (\$path) {\n    case '/refunds':\n        continue 2;\n}\n")],
            'break in a loop before the middleware, at the top of the file' => ["\$path = '/payouts';\n".$route."foreach (['eu', 'us'] as \$region) {\n    break;\n}\n".$web],
            'break in a for loop' => ["for (\$i = 0; \$i < 3; \$i++) {\n\$path = \"/payouts/{\$i}\";\n".$route.$web."if (\$i === 1) {\n    break;\n}\n}"],
            'break in a while loop' => ["while (\$path = array_shift(\$paths)) {\n".$route.$web.$exit('break').'}'],
            'break in a do loop' => ["do {\n\$path = '/payouts';\n".$route.$web.$exit('break').'} while (false);'],
            'a second route after the break' => [$loop($route.$web.$exit('break')."\$route = Route::put(\$path, [PayoutController::class, 'update']);\n".$web)],
            'a second loop reusing the variable' => [$loop($route.$web.$exit('break'))."\n".$loop(str_replace('post', 'put', $route).$web.$exit('continue'))],
        ];
    }

    /**
     * @dataProvider loopExitBeforeTheMiddlewareProvider
     *
     * @param  list<int>  $lines
     */
    #[DataProvider('loopExitBeforeTheMiddlewareProvider')]
    public function test_web_a_loop_exit_may_skip_is_not_credited(string $code, array $lines): void
    {
        $result = $this->analyzeRouteFile("<?php\n\n{$code}\n");

        $this->assertFailed($result);
        $this->assertSame($lines, array_map(fn ($issue) => $issue->location?->line, $result->getIssues()));
        foreach ($result->getIssues() as $issue) {
            $this->assertStringContainsString('no "web" middleware detected', $issue->message);
        }
    }

    /**
     * @return array<string, array{string, list<int>}>
     */
    public static function loopExitBeforeTheMiddlewareProvider(): array
    {
        $route = "\$route = Route::post(\$path, [PayoutController::class, 'store']);\n";
        $web = "\$route->middleware('web');\n";
        $exit = fn (string $exit): string => "if (\$path === '/refunds') {\n    {$exit};\n}\n";
        $loop = fn (string $body): string => "foreach (['/payouts', '/refunds'] as \$path) {\n{$body}}";

        return [
            'break between' => [$loop($route.$exit('break').$web), [4]],
            'continue between' => [$loop($route.$exit('continue').$web), [4]],
            'break between in a for loop' => ["for (\$i = 0; \$i < 3; \$i++) {\n".$route."if (\$i === 1) {\n    break;\n}\n".$web.'}', [4]],
            'continue between in a do loop' => ["do {\n".$route.$exit('continue').$web.'} while (false);', [4]],
            'break 2 between in a nested loop' => [$loop("foreach (['eu', 'us'] as \$region) {\n".$route.$exit('break 2').$web."}\n"), [5]],
            'break 2 in an inner loop between' => [$loop($route."foreach (['eu', 'us'] as \$region) {\n".$exit('break 2')."}\n".$web), [4]],
            'break 2 in an inner loop before its own route' => [$loop($route."foreach (['eu', 'us'] as \$region) {\n".$exit('break 2')."\$region = 'eu';\n}\n".$web), [4]],
            'break 3 in a switch in an inner loop between' => [$loop($route."foreach (['eu', 'us'] as \$region) {\nswitch (\$region) {\n    case 'us':\n        break 3;\n}\n}\n".$web), [4]],
            'unconditional break between' => [$loop($route."break;\n".$web), [4]],
            'web only in the branch that breaks' => [$loop($route."if (\$path === '/refunds') {\n    \$route->middleware('web');\n    break;\n}\n"), [4]],
            'other middleware and a break' => [$loop($route."\$route->middleware('auth');\n".$exit('break')), [4]],
            'no middleware and a break' => [$loop($route.$exit('break')), [4]],
            'the first of two routes' => [$loop($route.$exit('break')."\$route = Route::post(\$path.'/void', [PayoutController::class, 'void']);\n".$web), [4]],
            'web added in another loop' => [$loop($route.$exit('break'))."\n".$loop($web), [4]],
            'web excluded after the break' => [$loop($route.$web.$exit('break')."\$route->withoutMiddleware('web');\n"), [4]],
        ];
    }

    /**
     * @dataProvider callbackRouterRouteVariableProvider
     */
    #[DataProvider('callbackRouterRouteVariableProvider')]
    public function test_web_added_through_a_route_variable_made_on_a_callback_router_is_credited(string $code): void
    {
        $this->assertPassed($this->analyzeRouteFile("<?php\n\nuse Illuminate\\Contracts\\Routing\\Registrar;\nuse Illuminate\\Routing\\Router;\n\n{$code}\n"));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function callbackRouterRouteVariableProvider(): array
    {
        $body = fn (string $router): string => "    \$route = \${$router}->post('/', [PayoutController::class, 'store']);\n    \$route->middleware('web');\n";

        return [
            'typed Router' => ["Route::prefix('payouts')->group(function (Router \$r) {\n".$body('r').'});'],
            'nullable Router' => ["Route::prefix('payouts')->group(function (?Router \$r) {\n".$body('r').'});'],
            'typed Registrar' => ["Route::prefix('payouts')->group(function (Registrar \$registrar) {\n".$body('registrar').'});'],
            'untyped' => ["Route::prefix('payouts')->group(function (\$r) {\n".$body('r').'});'],
            'named $router' => ["Route::prefix('payouts')->group(function (\$router) {\n".$body('router').'});'],
            'static closure' => ["Route::prefix('payouts')->group(static function (\$r) {\n".$body('r').'});'],
            'attribute array group' => ["Route::group(['prefix' => 'payouts'], function (\$r) {\n".$body('r').'});'],
            'nested group' => ["Route::prefix('payouts')->group(function (\$r) {\n    \$r->prefix('eu')->group(function (\$nested) {\n".$body('nested')."    });\n});"],
            'captured by a nested closure' => ["Route::prefix('payouts')->group(function (\$r) {\n    Route::prefix('eu')->group(function () use (\$r) {\n".$body('r')."    });\n});"],
            'loop in the callback' => ["Route::prefix('payouts')->group(function (\$r) {\n    foreach (['/eu', '/us'] as \$path) {\n".$body('r')."        if (\$path === '/eu') {\n            continue;\n        }\n    }\n});"],
            'typed closure held in a variable' => ["\$payouts = function (Router \$r) {\n".$body('r')."};\nRoute::prefix('payouts')->group(\$payouts);"],
            'arrow function around a nested callback' => ["Route::prefix('payouts')->group(fn (\$r) => \$r->prefix('eu')->group(function (\$nested) {\n".$body('nested').'}));'],
            'nullsafe verb' => ["Route::prefix('payouts')->group(function (?Router \$r) {\n    \$route = \$r?->post('/', [PayoutController::class, 'store']);\n    \$route?->middleware('web');\n});"],
            'before a group on the router' => ["Route::prefix('payouts')->group(function (\$r) {\n".$body('r')."    \$r->prefix('eu')->group(function (\$nested) {\n        \$nested->get('/', [PayoutController::class, 'index']);\n    });\n});"],
            'after a group on the router' => ["Route::prefix('payouts')->group(function (\$r) {\n    \$r->prefix('eu')->group(function (\$nested) {\n        \$nested->get('/', [PayoutController::class, 'index']);\n    });\n".$body('r').'});'],
            'web group on a registrar it builds' => ["Route::prefix('payouts')->group(function (\$r) {\n    \$web = \$r->middleware('web');\n    \$web->group(function () {\n        Route::post('/', [PayoutController::class, 'store']);\n    });\n});"],
        ];
    }

    /**
     * @dataProvider uncreditedCallbackRouterRouteVariableProvider
     */
    #[DataProvider('uncreditedCallbackRouterRouteVariableProvider')]
    public function test_a_route_variable_made_on_a_callback_router_without_web_is_reported(string $group, string $body, string $reason): void
    {
        $result = $this->analyzeRouteFile(<<<PHP
<?php

Route::{$group}->group(function (\$r) {
    \$route = \$r->post('/', [PayoutController::class, 'store']);
    {$body}
});
PHP);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertStringContainsString($reason, $result->getIssues()[0]->message);
        $this->assertSame(4, $result->getIssues()[0]->location?->line);
    }

    /**
     * @return array<string, array{string, string, string}>
     */
    public static function uncreditedCallbackRouterRouteVariableProvider(): array
    {
        $missing = 'no "web" middleware detected';
        $stripped = 'the CSRF middleware is excluded from it';

        return [
            'nothing added' => ["prefix('payouts')", '', $missing],
            'other middleware added' => ["prefix('payouts')", "\$route->middleware('auth');", $missing],
            'web added after a return' => ["prefix('payouts')", "if (config('payouts.api')) {\n        return;\n    }\n    \$route->middleware('web');", $missing],
            'web added then excluded' => ["prefix('payouts')", "\$route->middleware('web');\n    \$route->withoutMiddleware('web');", $stripped],
            'group web excluded' => ["middleware('web')", "\$route->withoutMiddleware('web');", $stripped],
            'web added then the route handed to a list' => ["prefix('payouts')", "\$route->middleware('web');\n    \$routes = [\$route];\n    \$routes[0]->withoutMiddleware('web');", $missing],
            'web added then the route handed to another variable' => ["prefix('payouts')", "\$route->middleware('web');\n    \$alias = \$route;\n    \$alias->withoutMiddleware('web');", $missing],
        ];
    }

    /**
     * @dataProvider unreadRegistrarVariableProvider
     */
    #[DataProvider('unreadRegistrarVariableProvider')]
    public function test_a_route_variable_in_a_group_on_a_registrar_that_is_not_read_is_left_alone(string $code): void
    {
        // Whether the registrar gives the route web is not known, so the calls on the route
        // alone do not tell that it lacks it
        $group = "\$portal->group(function (\$r) {\n    \$entry = \$r->post('/payouts', [PayoutController::class, 'store']);\n    \$entry->name('payouts.store');\n});";

        $this->assertPassed($this->analyzeRouteFile("<?php\n\n".str_replace('{group}', $group, $code)."\n"));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function unreadRegistrarVariableProvider(): array
    {
        return [
            'before a require' => ["\$portal = Route::middleware('web');\n{group}\nrequire __DIR__.'/extra.php';"],
            'made in a loop' => ["foreach (['eu', 'us'] as \$area) {\n    \$portal = Route::middleware('web')->prefix(\$area);\n    {group}\n}"],
            'imported by its own group' => ["Route::prefix('eu')->group(function (\$routes) {\n    \$portal = \$routes->middleware('web');\n    \$portal->group(function (\$r) use (\$portal) {\n        \$entry = \$r->post('/payouts', [PayoutController::class, 'store']);\n        \$entry->name('payouts.store');\n    });\n});"],
            'in a group on a registrar that is read' => ["Route::prefix('eu')->group(function () {\n    foreach (['a', 'b'] as \$area) {\n        \$portal = Route::middleware('web');\n        {group}\n    }\n});"],
        ];
    }

    public function test_web_added_through_a_route_variable_in_a_group_on_the_router_variable_is_credited(): void
    {
        $this->assertPassed($this->analyzeRouteFile(<<<'PHP'
<?php

$router->prefix('payouts')->group(function ($r) {
    $route = $r->post('/payouts', [PayoutController::class, 'store']);
    $route->middleware('web');
});
PHP));
    }

    public function test_a_group_on_a_registrar_that_is_not_read_leaves_a_later_group_read(): void
    {
        $this->assertPassed($this->analyzeRouteFile(<<<'PHP'
<?php

foreach (['eu', 'us'] as $area) {
    $portal = Route::prefix($area);
    $portal->group(function () {});
}
Route::prefix('payouts')->group(function ($r) {
    $route = $r->post('/payouts', [PayoutController::class, 'store']);
    $route->middleware('web');
});
PHP));
    }

    public function test_a_route_variable_in_a_group_nested_in_one_that_is_not_read_is_left_alone(): void
    {
        $this->assertPassed($this->analyzeRouteFile(<<<'PHP'
<?php

foreach (['eu', 'us'] as $area) {
    $portal = Route::middleware('web')->prefix($area);
    $portal->group(function ($q) {
        $q->name('payouts.')->group(function ($r) {
            $route = $r->post('/payouts', [PayoutController::class, 'store']);
            $route->name('store');
        });
    });
}
PHP));
    }

    /**
     * @dataProvider variableNotHoldingTheRouterProvider
     */
    #[DataProvider('variableNotHoldingTheRouterProvider')]
    public function test_a_route_like_call_on_a_variable_not_known_to_hold_the_router_changes_no_route(string $code): void
    {
        $this->assertPassed($this->analyzeRouteFile("<?php\n\n{$code}\n"));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function variableNotHoldingTheRouterProvider(): array
    {
        $body = "    \$sent = \$client->post('/payouts', ['amount' => 5]);\n    \$sent->withoutMiddleware('web');\n";

        return [
            'second callback parameter' => ["Route::middleware('web')->group(function (\$r, \$client) {\n{$body}});"],
            'callback router overwritten' => ["Route::middleware('web')->group(function (\$client) {\n    \$client = new PayoutClient();\n{$body}});"],
            'parameter of a closure no group runs' => ["\$send = function (\$client) {\n{$body}};"],
        ];
    }

    /**
     * @dataProvider uncreditedLoopRouteVariableProvider
     */
    #[DataProvider('uncreditedLoopRouteVariableProvider')]
    public function test_web_added_through_a_loop_route_variable_is_not_credited(string $code, int $issues): void
    {
        $result = $this->analyzeRouteFile("<?php\n\n{$code}\n");

        $this->assertFailed($result);
        $this->assertIssueCount($issues, $result);
    }

    /**
     * @return array<string, array{string, int}>
     */
    public static function uncreditedLoopRouteVariableProvider(): array
    {
        return [
            'break 2 out of the loop' => ["foreach (['/payouts'] as \$path) {\n    \$route = Route::post(\$path, [PayoutController::class, 'store']);\n    foreach ([1] as \$attempt) {\n        break 2;\n    }\n    \$route->middleware('web');\n}", 1],
            'continue 2 out of the loop' => ["foreach (['/payouts'] as \$path) {\n    \$route = Route::post(\$path, [PayoutController::class, 'store']);\n    switch (\$path) {\n        case '/payouts':\n            continue 2;\n    }\n    \$route->middleware('web');\n}", 1],
            'web added in a body before the assignment' => ["\$route = Route::post('/payouts', [PayoutController::class, 'store']);\nforeach (['/refunds'] as \$path) {\n    \$route->middleware('web');\n    \$route = Route::put(\$path, [RefundController::class, 'update']);\n}", 2],
            'resource narrowed to a write' => ["\$photos = Route::resource('photos', PhotoController::class);\n\$photos->only(['index', 'store']);", 1],
        ];
    }

    /**
     * @dataProvider routeVariableChangedAfterItsLoopProvider
     */
    #[DataProvider('routeVariableChangedAfterItsLoopProvider')]
    public function test_route_variable_changed_after_its_loop_is_not_credited(string $file, string $after, string $message): void
    {
        $result = $this->analyzeRouteFiles([$file => <<<PHP
<?php

use App\Http\Middleware\VerifyCsrfToken;

foreach (['/invoices', '/credit-notes'] as \$path) {
    \$route = Route::post(\$path, [InvoiceController::class, 'store']);
    \$route->middleware('web');
}
{$after}
PHP]);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame($message, $result->getIssues()[0]->message);
        $this->assertSame(6, $result->getIssues()[0]->location?->line);
    }

    /**
     * @return array<string, array{string, string, string}>
     */
    public static function routeVariableChangedAfterItsLoopProvider(): array
    {
        return [
            'web excluded in a custom file' => ['routes/billing.php', "\$route->withoutMiddleware('web');", 'POST route in custom route file missing CSRF protection - no "web" middleware detected'],
            'web excluded through a nested statement' => ['routes/billing.php', "if (config('invoices.strip')) {\n    \$route->withoutMiddleware('web');\n}", 'POST route in custom route file missing CSRF protection - no "web" middleware detected'],
        ];
    }

    /**
     * @dataProvider resourceVariableAfterAnEarlyExitProvider
     */
    #[DataProvider('resourceVariableAfterAnEarlyExitProvider')]
    public function test_web_added_through_a_resource_variable_after_an_early_exit_is_not_credited(string $after): void
    {
        $result = $this->analyzeRouteFile(<<<PHP
<?php

\$photos = Route::resource('photos', PhotoController::class);
if (! config('photos.web')) {
    return;
}
{$after}
PHP);

        $this->assertFailed($result);
        $this->assertIssueCount(1, $result);
        $this->assertSame('RESOURCE route in custom route file missing CSRF protection - no "web" middleware detected', $result->getIssues()[0]->message);
        $this->assertSame(3, $result->getIssues()[0]->location?->line);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function resourceVariableAfterAnEarlyExitProvider(): array
    {
        return [
            'web added' => ["\$photos->middleware('web');"],
            'narrowed to reads' => ["\$photos->only(['index', 'show']);"],
        ];
    }

    /**
     * @dataProvider moreCreditedRouteVariableProvider
     */
    #[DataProvider('moreCreditedRouteVariableProvider')]
    public function test_web_added_through_more_route_variable_shapes_is_credited(string $code): void
    {
        $this->assertPassed($this->analyzeRouteFile("<?php\n\n{$code}\n"));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function moreCreditedRouteVariableProvider(): array
    {
        return [
            'singleton' => ["\$profile = Route::singleton('profile', ProfileController::class);\n\$profile->middleware('web');"],
            'api singleton' => ["\$profile = Route::apiSingleton('profile', ProfileController::class);\n\$profile->middleware('web');"],
            'after setUri()' => ["\$route = Route::post('/orders', [PurchaseOrderController::class, 'store']);\n\$route->setUri('/purchase-orders');\n\$route->middleware('web');"],
            'after bind()' => ["\$route = Route::post('/orders', [PurchaseOrderController::class, 'store']);\n\$route->bind(request());\n\$route->middleware('web');"],
            'after setBindingFields()' => ["\$route = Route::post('/orders', [PurchaseOrderController::class, 'store']);\n\$route->setBindingFields(['order' => 'number']);\n\$route->middleware('web');"],
            'resource in a loop body' => ["foreach (['media', 'covers'] as \$name) {\n    \$media = Route::resource(\$name, MediaController::class);\n    \$media->only(['index', 'show']);\n}"],
        ];
    }

    public function test_app_files_of_a_project_under_a_routes_directory_are_not_route_files(): void
    {
        // Only the project's own routes/ directory holds route files, so a checkout that
        // happens to sit below a routes directory gives nothing to analyze here.
        $tempDir = $this->createTempDirectory([
            'srv/routes/shop/app/Services/Foo.php' => "<?php\n\nnamespace App\\Services;\n\nclass Foo\n{\n}\n",
        ]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir.'/srv/routes/shop');
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertSkipped($result);
    }

    public function test_still_reads_routes_web_php_of_a_project_under_a_routes_directory(): void
    {
        $routes = <<<'PHP'
<?php

use App\Http\Middleware\VerifyCsrfToken;

Route::post('/orders/notify', OrderNotifyController::class)
    ->withoutMiddleware(VerifyCsrfToken::class);
PHP;

        $tempDir = $this->createTempDirectory(['srv/routes/shop/routes/web.php' => $routes]);

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir.'/srv/routes/shop');
        $analyzer->setPaths(['.']);

        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('POST route excludes the CSRF middleware', $result);
    }

    public function test_except_pattern_in_metadata_survives_a_report_rooted_at_app(): void
    {
        $result = $this->analyzeCsrfMiddlewareExcept("['/app/*']");
        $this->assertSame('/app/*', $result->getIssues()[0]->metadata['exception']);

        $report = new AnalysisReport('p', '11.0.0', '1.0.0', collect([$result]), 1.0, new DateTimeImmutable, basePath: '/app');
        $results = $report->toArray()['results'];
        $this->assertIsArray($results);

        $this->assertSame('/app/*', $results[0]['issues'][0]['metadata']['exception']);
    }

    // ==================== Variables beside a require ====================

    /**
     * A file a route file requires may write its variables only from where it runs, so a
     * registrar or a route file path held in a variable is read up to the first require.
     *
     * @dataProvider variableBesideARequireProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('variableBesideARequireProvider')]
    public function test_a_variable_the_required_file_cannot_have_written_yet_is_read(array $files): void
    {
        $this->assertPassed($this->analyzeRouteFiles($files));
    }

    /**
     * @return array<string, array{array<string, string>}>
     */
    public static function variableBesideARequireProvider(): array
    {
        $extra = "<?php\n\nRoute::get('/extra', [ExtraController::class, 'index']);\n";
        $group = "\$section = Route::middleware('web');\n\$section->group(function () {\n    Route::post('/settings', [SettingsController::class, 'update']);\n});\n";
        $load = "\$file = base_path('routes/members.php');\nRoute::middleware('web')->group(\$file);\n";
        $members = "<?php\n\nRoute::post('/profile', [ProfileController::class, 'update']);\n";
        $web = fn (string $body): array => [
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n{$body}",
            'routes/auth.php' => "<?php\n\nRoute::get('/sign-in', [SessionController::class, 'create']);\n",
            'routes/members.php' => $members,
        ];

        return [
            'registrar variable, require after its group' => [['routes/admin.php' => "<?php\n\n{$group}\nrequire __DIR__.'/extra.php';\n", 'routes/extra.php' => $extra]],
            'api registrar variable, require after its group' => [['routes/admin.php' => "<?php\n\n".str_replace("'web'", "'api'", $group)."\nrequire __DIR__.'/extra.php';\n", 'routes/extra.php' => $extra]],
            'registrar variable, require in a branch after its group' => [['routes/admin.php' => "<?php\n\n{$group}\nif (app()->isLocal()) {\n    require __DIR__.'/extra.php';\n}\n", 'routes/extra.php' => $extra]],
            'path variable, require after its group' => [$web("{$load}\nrequire __DIR__.'/auth.php';\n")],
        ];
    }

    /**
     * From a require on, no variable of the scope is read, as the required file may have
     * written it, nor anything a loop running the require reaches, and a route, a closure or a
     * captured registrar the file may change or run again is not read at all.
     *
     * @dataProvider variableARequireMayHaveWrittenProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('variableARequireMayHaveWrittenProvider')]
    public function test_a_variable_the_required_file_may_have_written_is_not_read(array $files): void
    {
        $result = $this->analyzeRouteFiles($files);

        $this->assertFailed($result);
        $this->assertHasIssueContaining('no "web" middleware detected', $result);
    }

    /**
     * @return array<string, array{array<string, string>}>
     */
    public static function variableARequireMayHaveWrittenProvider(): array
    {
        $extra = "<?php\n\nRoute::get('/extra', [ExtraController::class, 'index']);\n";
        $closure = "function () {\n    Route::post('/settings', [SettingsController::class, 'update']);\n}";
        $head = "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n";
        $members = "<?php\n\nRoute::post('/profile', [ProfileController::class, 'update']);\n";

        return [
            'registrar variable without web' => [['routes/admin.php' => "<?php\n\n\$section = Route::middleware('auth');\n\$section->group({$closure});\n\nrequire __DIR__.'/extra.php';\n", 'routes/extra.php' => $extra]],
            'registrar variable grouped past a require' => [['routes/admin.php' => "<?php\n\n\$section = Route::middleware('web');\nrequire __DIR__.'/extra.php';\n\$section->group({$closure});\n", 'routes/extra.php' => "<?php\n\n\$section = Route::prefix('extra');\n"]],
            'registrar variable in a loop running a require' => [['routes/admin.php' => "<?php\n\nforeach (['a', 'b'] as \$name) {\n    \$section = Route::middleware('web');\n    \$section->group({$closure});\n    require __DIR__.'/extra.php';\n}\n", 'routes/extra.php' => $extra]],
            'registrar variable grouped in a loop running a require' => [['routes/admin.php' => "<?php\n\n\$section = Route::middleware('web');\nforeach (['a', 'b'] as \$name) {\n    \$section->group({$closure});\n    require __DIR__.'/extra.php';\n}\n", 'routes/extra.php' => "<?php\n\n\$section = Route::prefix('extra');\n"]],
            'registrar grouped in a do-while running a require in its condition' => [['routes/admin.php' => "{$head}\$section = Route::middleware('web');\n\$i = 0;\ndo {\n    \$section->group({$closure});\n} while ((require __DIR__.'/extra.php') && ++\$i < 2);\n", 'routes/extra.php' => "<?php\n\n\$section = Route::prefix('extra');\n\nreturn true;\n"]],
            'registrar grouped past a require in an argument of its chain' => [['routes/admin.php' => "{$head}\$section = Route::middleware('web');\n\$section->prefix(require __DIR__.'/extra.php')->group({$closure});\n", 'routes/extra.php' => "<?php\n\n\$section->withoutMiddleware('web');\n\nreturn 'admin';\n"]],
            'registrar an arrow function captures, run past a require' => [['routes/admin.php' => "{$head}\$section = Route::middleware('web');\n\$run = fn () => \$section->group({$closure});\nrequire __DIR__.'/extra.php';\n\$run();\n", 'routes/extra.php' => "<?php\n\n\$section->withoutMiddleware('web');\n"]],
            'registrar a by-reference closure from a required file rebinds' => [['routes/admin.php' => "{$head}require __DIR__.'/extra.php';\n\$section = Route::middleware('web');\n\$reset();\n\$section->group({$closure});\n", 'routes/extra.php' => "<?php\n\n\$reset = function () use (&\$section) { \$section = Route::prefix('extra'); };\n"]],
            'registrar a reference from a required file rebinds' => [['routes/admin.php' => "{$head}require __DIR__.'/extra.php';\n\$section = Route::middleware('web');\n\$other = Route::prefix('extra');\n\$section->group({$closure});\n", 'routes/extra.php' => "<?php\n\n\$section = &\$other;\n"]],
            'registrar a reference from a file a required file requires rebinds' => [['routes/admin.php' => "{$head}require __DIR__.'/extra.php';\n\$section = Route::middleware('web');\n\$other = Route::prefix('extra');\n\$section->group({$closure});\n", 'routes/extra.php' => "<?php\n\nrequire __DIR__.'/aliases.php';\n", 'routes/aliases.php' => "<?php\n\n\$section = &\$other;\n"]],
            'registrar assigned after a require of a file that cannot be read' => [['routes/admin.php' => "{$head}require \$base.'/extra.php';\n\$section = Route::middleware('web');\n\$section->group({$closure});\n", 'routes/extra.php' => $extra]],
            'registrar off a callback router a required file may rebind' => [['routes/admin.php' => "{$head}Route::prefix('admin')->group(function (\$r) {\n    require __DIR__.'/extra.php';\n    \$section = \$r->middleware('web');\n    \$section->group({$closure});\n});\n", 'routes/extra.php' => "<?php\n\n\$r = app('ledger.registry');\n"]],
            'registrar a by-reference parameter from a required file rebinds' => [['routes/admin.php' => "{$head}require __DIR__.'/extra.php';\n\$section = Route::middleware('web');\n\$holder->next();\n\$section->group({$closure});\n", 'routes/extra.php' => "<?php\n\nfunction holdSlot(&\$slot) { yield 1; \$slot = \\Illuminate\\Support\\Facades\\Route::prefix('extra'); yield 2; }\n\$holder = holdSlot(\$section);\n\$holder->current();\n"]],
            'registrar a reference from the file including it rebinds' => [['routes/console.php' => "{$head}\$panel = &\$spare;\nrequire __DIR__.'/admin.php';\n", 'routes/admin.php' => "{$head}\$panel = Route::middleware('web');\n\$spare = Route::prefix('open');\n\$panel->group({$closure});\n\nrequire __DIR__.'/extra.php';\n", 'routes/extra.php' => $extra]],
            'path variable without web' => [['routes/portal.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n\$file = base_path('routes/members.php');\nRoute::middleware('auth')->group(\$file);\n\nrequire __DIR__.'/extra.php';\n", 'routes/extra.php' => $extra, 'routes/members.php' => $members]],
            'path variable grouped past a require' => [['routes/portal.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\n\$file = base_path('routes/members.php');\nrequire __DIR__.'/extra.php';\nRoute::middleware('web')->group(\$file);\n", 'routes/extra.php' => "<?php\n\n\$file = base_path('routes/extra.php');\n", 'routes/members.php' => $members]],
        ];
    }

    public function test_a_registrar_assigned_after_a_require_in_a_symlinked_route_file_is_not_read(): void
    {
        $tempDir = $this->createTempDirectory([
            'shared/admin.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nrequire __DIR__.'/extra.php';\n\$section = Route::middleware('web');\n\$open = Route::prefix('open');\n\$section->group(function () {\n    Route::post('/settings', [SettingsController::class, 'update']);\n});\n",
            'shared/extra.php' => "<?php\n\n\$section = &\$open;\n",
            'routes/extra.php' => "<?php\n\n\$unused = 1;\n",
        ]);
        if (! @symlink($tempDir.'/shared/admin.php', $tempDir.'/routes/admin.php')) {
            $this->markTestSkipped('symlinks are not available');
        }

        $analyzer = $this->createAnalyzer();
        $analyzer->setBasePath($tempDir);
        $analyzer->setPaths(['routes']);
        $result = $analyzer->analyze();

        $this->assertFailed($result);
        $this->assertHasIssueContaining('no "web" middleware detected', $result);
    }

    /**
     * Whether another file may include a route file is read off every file under routes/, so
     * an entry there that cannot be read counts as one that may, and fails no analysis.
     *
     * @dataProvider unreadableRoutesEntryProvider
     */
    #[DataProvider('unreadableRoutesEntryProvider')]
    public function test_an_unreadable_entry_under_routes_beside_a_require_still_reports(string $entry): void
    {
        if (function_exists('posix_getuid') && posix_getuid() === 0) {
            $this->markTestSkipped('root reads a file whatever its mode');
        }

        $tempDir = $this->createTempDirectory([
            'routes/web.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::get('/', fn () => view('welcome'));\n\nRoute::middleware('auth')->group(function () {\n    Route::get('/profile', [ProfileController::class, 'edit']);\n});\n\nrequire __DIR__.'/auth.php';\n",
            'routes/auth.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::get('/sign-in', [SessionController::class, 'create']);\n",
            'routes/admin.php' => "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::post('/settings', [SettingsController::class, 'update']);\n",
            'routes/archive/notes.php' => "<?php\n",
        ]);
        chmod($tempDir.'/'.$entry, 0000);

        try {
            $analyzer = $this->createAnalyzer();
            $analyzer->setBasePath($tempDir);
            $analyzer->setPaths(['routes/web.php', 'routes/auth.php', 'routes/admin.php']);
            $result = $analyzer->analyze();
        } finally {
            chmod($tempDir.'/'.$entry, 0755);
        }

        $this->assertFailed($result);
        $this->assertHasIssueContaining('no "web" middleware detected', $result);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function unreadableRoutesEntryProvider(): array
    {
        return [
            'a file' => ['routes/archive/notes.php'],
            'a folder' => ['routes/archive'],
        ];
    }
}
