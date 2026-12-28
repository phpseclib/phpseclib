<?php

/**
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Functional\Net;

use phpseclib4\Net\SSH2;
use phpseclib4\System\SSH\Agent;
use phpseclib4\Tests\PhpseclibFunctionalTestCase;

final class SSH2LoginTest extends PhpseclibFunctionalTestCase
{
    public function testKeyboardInteractiveLogin(): void
    {
        $ssh = new SSH2($this->getEnv('SSH_HOSTNAME'), (int) $this->getEnv('SSH_KBDINT_PORT'));

        $username = $this->getEnv('SSH_USERNAME');
        $password = $this->getEnv('SSH_PASSWORD');
        $this->assertTrue(
            $ssh->login($username, $password),
            'SSH2 login using keyboard-interactive auth failed.'
        );
    }

    public function test2FALogin(): void
    {
        if (!isset($_SERVER['SSH_AUTH_SOCK'])) {
            self::markTestSkipped('This test requires an SSH Agent (SSH_AUTH_SOCK env variable).');
        }

        $ssh = new SSH2($this->getEnv('SSH_HOSTNAME'), (int) $this->getEnv('SSH_2FA_PORT'));

        $username = $this->getEnv('SSH_USERNAME');
        $password = $this->getEnv('SSH_PASSWORD');
        $this->assertTrue(
            $ssh->login($username, $password, new Agent()),
            'SSH2 login using 2FA (keyboard interactive + publickey) auth failed.'
        );
    }
}
