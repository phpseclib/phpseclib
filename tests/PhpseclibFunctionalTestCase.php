<?php

/**
 * @author    Andreas Fischer <bantu@phpbb.com>
 * @copyright 2014-2026 Andreas Fischer
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests;

use function getenv;
use function sprintf;

abstract class PhpseclibFunctionalTestCase extends PhpseclibTestCase
{
    protected function requireEnv(string $variable, ?string $message = null): void
    {
        if ($this->_getEnv($variable) === false) {
            $msg = $message ?: sprintf(
                "This test requires the '%s' environment variable.",
                $this->_prefixEnvVariable($variable)
            );
            $this->markTestSkipped($msg);
        }
    }

    /**
     *
     */
    protected function getEnv(string $variable): string
    {
        $this->requireEnv($variable);
        return $this->_getEnv($variable);
    }

    private function _getEnv(string $variable): string|false
    {
        return getenv($this->_prefixEnvVariable($variable));
    }

    private function _prefixEnvVariable(string $variable): string
    {
        return 'PHPSECLIB_' . $variable;
    }
}
