<?php

declare(strict_types=1);

namespace ShieldCI\Tests;

/**
 * Hides a COMPOSER_VENDOR_DIR exported in the shell from a test, in every place Env reads.
 */
trait ClearsComposerVendorDir
{
    private string|false $shellVendorDir = false;

    /** @var array{array<mixed>, array<mixed>} */
    private array $shellGlobals = [[], []];

    private function clearComposerVendorDir(): void
    {
        $this->shellVendorDir = getenv('COMPOSER_VENDOR_DIR');
        $this->shellGlobals = [$_SERVER, $_ENV];

        putenv('COMPOSER_VENDOR_DIR');
        unset($_SERVER['COMPOSER_VENDOR_DIR'], $_ENV['COMPOSER_VENDOR_DIR']);
    }

    private function restoreComposerVendorDir(): void
    {
        putenv('COMPOSER_VENDOR_DIR'.($this->shellVendorDir === false ? '' : '='.$this->shellVendorDir));

        if (isset($this->shellGlobals[0]['COMPOSER_VENDOR_DIR'])) {
            $_SERVER['COMPOSER_VENDOR_DIR'] = $this->shellGlobals[0]['COMPOSER_VENDOR_DIR'];
        }

        if (isset($this->shellGlobals[1]['COMPOSER_VENDOR_DIR'])) {
            $_ENV['COMPOSER_VENDOR_DIR'] = $this->shellGlobals[1]['COMPOSER_VENDOR_DIR'];
        }
    }
}
