<?php

declare(strict_types=1);

namespace ShieldCI\Tests\Unit\Support;

use PHPUnit\Framework\Attributes\DataProvider;
use ShieldCI\AnalyzersCore\Contracts\AnalyzerInterface;
use ShieldCI\AnalyzersCore\Support\AstParser;
use ShieldCI\Support\VendorClassLocator;
use ShieldCI\Tests\AnalyzerTestCase;

class VendorClassLocatorTest extends AnalyzerTestCase
{
    protected function createAnalyzer(): AnalyzerInterface
    {
        throw new \LogicException('No analyzer under test.');
    }

    /**
     * @param  array<string, string>  $files
     */
    private function locator(array $files): VendorClassLocator
    {
        return new VendorClassLocator(new AstParser, $this->createTempDirectory($files));
    }

    private const CUSTOMER = "<?php\n\nnamespace Acme\\Payments;\n\nclass Customer extends ApiResource {}\n";

    public function test_finds_a_psr4_class_of_a_composer_2_package(): void
    {
        $found = $this->locator([
            'vendor/composer/installed.json' => '{"packages": [{"name": "acme/payments", "install-path": "../acme/payments", "autoload": {"psr-4": {"Acme\\\\Payments\\\\": "src/"}}}]}',
            'vendor/acme/payments/src/Customer.php' => self::CUSTOMER,
        ])->findClass('Acme\\Payments\\Customer');

        $this->assertNotNull($found);
        $this->assertSame('Customer', $found[0]->name?->toString());
        $this->assertSame('ApiResource', $found[0]->extends?->toString());
    }

    public function test_skips_package_entries_it_cannot_use_and_prefixes_that_do_not_match(): void
    {
        $found = $this->locator([
            'vendor/composer/installed.json' => '{"packages": ['
                .'"not-a-package", '
                .'{"autoload": {"psr-4": {"Acme\\\\Payments\\\\": "src/"}}}, '
                .'{"name": "other/billing", "install-path": "../other/billing", "autoload": {"psr-4": {"Other\\\\Billing\\\\": "src/"}}}, '
                .'{"name": "acme/payments", "install-path": "../acme/payments", "autoload": {"psr-4": {"Acme\\\\Payments\\\\": "src/"}}}'
                .']}',
            'vendor/acme/payments/src/Customer.php' => self::CUSTOMER,
        ])->findClass('Acme\\Payments\\Customer');

        $this->assertNotNull($found);
        $this->assertSame('Customer', $found[0]->name?->toString());
    }

    public function test_reads_composer_1_list_and_defaults_the_install_path_to_the_package_name(): void
    {
        $found = $this->locator([
            'vendor/composer/installed.json' => '[{"name": "acme/payments", "autoload": {"psr-4": {"Acme\\\\Payments\\\\": ["lib/", "src/"]}}}]',
            'vendor/acme/payments/src/Customer.php' => self::CUSTOMER,
        ])->findClass('\\Acme\\Payments\\Customer');

        $this->assertNotNull($found);
    }

    public function test_finds_a_class_of_a_path_repository_outside_vendor(): void
    {
        $found = $this->locator([
            'vendor/composer/installed.json' => '{"packages": [{"name": "acme/payments", "install-path": "../../packages/payments", "autoload": {"psr-4": {"Acme\\\\Payments\\\\": "src/"}}}]}',
            'packages/payments/src/Customer.php' => self::CUSTOMER,
        ])->findClass('Acme\\Payments\\Customer');

        $this->assertNotNull($found);
    }

    public function test_finds_a_psr0_class_with_underscores(): void
    {
        $found = $this->locator([
            'vendor/composer/installed.json' => '{"packages": [{"name": "acme/legacy", "install-path": "../acme/legacy", "autoload": {"psr-0": {"Acme_": "lib/"}}}]}',
            'vendor/acme/legacy/lib/Acme/Billing/Invoice.php' => "<?php\n\nclass Acme_Billing_Invoice {}\n",
        ])->findClass('Acme_Billing_Invoice');

        $this->assertNotNull($found);
    }

    public function test_prefers_the_longest_matching_prefix(): void
    {
        $found = $this->locator([
            'vendor/composer/installed.json' => '{"packages": [{"name": "acme/all", "install-path": "../acme/all", "autoload": {"psr-4": {"Acme\\\\": "src/"}}}, {"name": "acme/payments", "install-path": "../acme/payments", "autoload": {"psr-4": {"Acme\\\\Payments\\\\": "src/"}}}]}',
            'vendor/acme/all/src/Payments/Customer.php' => "<?php\n\nnamespace Acme\\Payments;\n\nclass Customer {}\n",
            'vendor/acme/payments/src/Customer.php' => self::CUSTOMER,
        ])->findClass('Acme\\Payments\\Customer');

        $this->assertNotNull($found);
        $this->assertSame('ApiResource', $found[0]->extends?->toString());
    }

    public function test_finds_a_class_in_the_second_namespace_of_a_file(): void
    {
        $found = $this->locator([
            'vendor/composer/installed.json' => '{"packages": [{"name": "acme/payments", "install-path": "../acme/payments", "autoload": {"psr-4": {"Acme\\\\Payments\\\\": "src/"}}}]}',
            'vendor/acme/payments/src/Customer.php' => "<?php\n\nnamespace Acme\\Payments\\Legacy {\n    class Customer extends OldResource {}\n}\n\nnamespace Acme\\Payments {\n    class Customer extends ApiResource {}\n}\n",
        ])->findClass('Acme\\Payments\\Customer');

        $this->assertNotNull($found);
        $this->assertSame('ApiResource', $found[0]->extends?->toString());
    }

    public function test_finds_a_class_in_the_global_namespace(): void
    {
        $found = $this->locator([
            'vendor/composer/installed.json' => '{"packages": [{"name": "acme/global", "install-path": "../acme/global", "autoload": {"psr-4": {"": "src/"}}}]}',
            'vendor/acme/global/src/Customer.php' => "<?php\n\nclass Customer {}\n",
        ])->findClass('Customer');

        $this->assertNotNull($found);
    }

    public function test_finds_a_namespaced_psr0_class(): void
    {
        $found = $this->locator([
            'vendor/composer/installed.json' => '{"packages": [{"name": "acme/legacy", "install-path": "../acme/legacy", "autoload": {"psr-0": {"Acme\\\\Legacy\\\\": "lib/"}}}]}',
            'vendor/acme/legacy/lib/Acme/Legacy/Invoice.php' => "<?php\n\nnamespace Acme\\Legacy;\n\nclass Invoice {}\n",
        ])->findClass('Acme\\Legacy\\Invoice');

        $this->assertNotNull($found);
    }

    public function test_defaults_the_install_path_of_a_composer_2_package_to_its_name(): void
    {
        $found = $this->locator([
            'vendor/composer/installed.json' => '{"packages": [{"name": "acme/payments", "autoload": {"psr-4": {"Acme\\\\Payments\\\\": "src/"}}}]}',
            'vendor/acme/payments/src/Customer.php' => self::CUSTOMER,
        ])->findClass('Acme\\Payments\\Customer');

        $this->assertNotNull($found);
    }

    public function test_matches_the_declared_class_name_without_case(): void
    {
        $found = $this->locator([
            'vendor/composer/installed.json' => '{"packages": [{"name": "acme/payments", "install-path": "../acme/payments", "autoload": {"psr-4": {"Acme\\\\Payments\\\\": "src/"}}}]}',
            'vendor/acme/payments/src/Customer.php' => "<?php\n\nnamespace ACME\\payments;\n\nclass CUSTOMER {}\n",
        ])->findClass('Acme\\Payments\\Customer');

        $this->assertNotNull($found);
    }

    public function test_stops_at_the_first_existing_file_even_when_it_declares_no_class(): void
    {
        $found = $this->locator([
            'vendor/composer/installed.json' => '{"packages": [{"name": "acme/billing", "install-path": "../acme/billing", "autoload": {"psr-4": {"Acme\\\\Billing\\\\": "src/"}}}, {"name": "acme/all", "install-path": "../acme/all", "autoload": {"psr-4": {"Acme\\\\": "src/"}}}]}',
            'vendor/acme/billing/src/Invoice.php' => "<?php\n\nnamespace Acme\\Billing;\n\ninterface Invoice {}\n",
            'vendor/acme/all/src/Billing/Invoice.php' => "<?php\n\nnamespace Acme\\Billing;\n\nclass Invoice {}\n",
        ])->findClass('Acme\\Billing\\Invoice');

        $this->assertNull($found);
    }

    public function test_tries_every_psr4_prefix_before_any_psr0_prefix(): void
    {
        $found = $this->locator([
            'vendor/composer/installed.json' => '{"packages": [{"name": "acme/legacy", "install-path": "../acme/legacy", "autoload": {"psr-0": {"Acme\\\\Billing\\\\": "lib/"}}}, {"name": "acme/all", "install-path": "../acme/all", "autoload": {"psr-4": {"Acme\\\\": "src/"}}}]}',
            'vendor/acme/legacy/lib/Acme/Billing/Invoice.php' => "<?php\n\nnamespace Acme\\Billing;\n\nclass Invoice {}\n",
            'vendor/acme/all/src/Billing/Invoice.php' => "<?php\n\nnamespace Acme\\Billing;\n\nclass Invoice extends \\Illuminate\\Database\\Eloquent\\Model {}\n",
        ])->findClass('Acme\\Billing\\Invoice');

        $this->assertNotNull($found);
        $this->assertNotNull($found[0]->extends);
    }

    public function test_finds_a_trait_and_no_class_of_its_name(): void
    {
        $locator = $this->locator([
            'vendor/composer/installed.json' => '{"packages": [{"name": "acme/payments", "install-path": "../acme/payments", "autoload": {"psr-4": {"Acme\\\\Payments\\\\": "src/"}}}]}',
            'vendor/acme/payments/src/Formats.php' => "<?php\n\nnamespace Acme\\Payments;\n\ntrait Formats {}\n",
            'vendor/acme/payments/src/Customer.php' => self::CUSTOMER,
        ]);

        $this->assertNotNull($locator->findTrait('Acme\\Payments\\Formats'));
        $this->assertNull($locator->findClass('Acme\\Payments\\Formats'));
        $this->assertNull($locator->findTrait('Acme\\Payments\\Customer'));
    }

    public function test_memoizes_each_answer(): void
    {
        $basePath = $this->createTempDirectory([
            'vendor/composer/installed.json' => '{"packages": [{"name": "acme/payments", "install-path": "../acme/payments", "autoload": {"psr-4": {"Acme\\\\Payments\\\\": "src/"}}}]}',
            'vendor/acme/payments/src/Customer.php' => self::CUSTOMER,
        ]);
        $locator = new VendorClassLocator(new AstParser, $basePath);

        $first = $locator->findClass('Acme\\Payments\\Customer');
        $this->assertNull($locator->findClass('Acme\\Payments\\Invoice'));

        unlink($basePath.'/vendor/acme/payments/src/Customer.php');
        file_put_contents($basePath.'/vendor/acme/payments/src/Invoice.php', "<?php\n\nnamespace Acme\\Payments;\n\nclass Invoice {}\n");

        $this->assertNotNull($first);
        $this->assertSame($first, $locator->findClass('Acme\\Payments\\Customer'));
        $this->assertNull($locator->findClass('Acme\\Payments\\Invoice'));
    }

    /**
     * @return array<string, array{array<string, string>}>
     */
    public static function unknownClassProvider(): array
    {
        $installed = '{"packages": [{"name": "acme/payments", "install-path": "../acme/payments", "autoload": {"psr-4": {"Acme\\\\Payments\\\\": "src/"}}}]}';

        return [
            'no installed.json' => [['vendor/acme/payments/src/Customer.php' => self::CUSTOMER]],
            'malformed installed.json' => [['vendor/composer/installed.json' => '{"packages": ', 'vendor/acme/payments/src/Customer.php' => self::CUSTOMER]],
            'file absent' => [['vendor/composer/installed.json' => $installed]],
            'an interface of the name' => [['vendor/composer/installed.json' => $installed, 'vendor/acme/payments/src/Customer.php' => "<?php\n\nnamespace Acme\\Payments;\n\ninterface Customer {}\n"]],
            'a trait of the name' => [['vendor/composer/installed.json' => $installed, 'vendor/acme/payments/src/Customer.php' => "<?php\n\nnamespace Acme\\Payments;\n\ntrait Customer {}\n"]],
            'a class of the name in another namespace' => [['vendor/composer/installed.json' => $installed, 'vendor/acme/payments/src/Customer.php' => "<?php\n\nnamespace Acme\\Billing;\n\nclass Customer {}\n"]],
            'an enum of the name' => [['vendor/composer/installed.json' => $installed, 'vendor/acme/payments/src/Customer.php' => "<?php\n\nnamespace Acme\\Payments;\n\nenum Customer {}\n"]],
            'a conditional declaration' => [['vendor/composer/installed.json' => $installed, 'vendor/acme/payments/src/Customer.php' => "<?php\n\nnamespace Acme\\Payments;\n\nif (! class_exists(Customer::class, false)) {\n    class Customer {}\n}\n"]],
            'a classmap only' => [['vendor/composer/installed.json' => '{"packages": [{"name": "acme/payments", "install-path": "../acme/payments", "autoload": {"classmap": ["src/"]}}]}', 'vendor/acme/payments/src/Customer.php' => self::CUSTOMER]],
        ];
    }

    /**
     * @dataProvider unknownClassProvider
     *
     * @param  array<string, string>  $files
     */
    #[DataProvider('unknownClassProvider')]
    public function test_finds_nothing_it_cannot_read_as_a_class(array $files): void
    {
        $this->assertNull($this->locator($files)->findClass('Acme\\Payments\\Customer'));
    }
}
