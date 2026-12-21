<?php

/**
 * @author    Andreas Fischer <bantu@phpbb.com>
 * @copyright 2014-2026 Andreas Fischer
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Functional\Net;

use phpseclib4\Net\SSH2;
use phpseclib4\System\SSH\Agent;
use phpseclib4\Tests\PhpseclibFunctionalTestCase;

class SSH2AgentTest extends PhpseclibFunctionalTestCase
{
    public static function setUpBeforeClass(): void
    {
        if (!isset($_SERVER['SSH_AUTH_SOCK'])) {
            self::markTestSkipped(
                'This test requires an SSH Agent (SSH_AUTH_SOCK env variable).'
            );
        }
        parent::setUpBeforeClass();
    }

    public function testAgentLogin(): array
    {
        $ssh = new SSH2($this->getEnv('SSH_HOSTNAME'));
        $agent = new Agent();

        $this->assertTrue(
            $ssh->login($this->getEnv('SSH_USERNAME'), $agent),
            'SSH2 login using Agent failed.'
        );

        return ['ssh' => $ssh, 'ssh-agent' => $agent];
    }

    #[\PHPUnit\Framework\Attributes\Depends('testAgentLogin')]
    public function testAgentForward(array $args): array
    {
        $ssh = $args['ssh'];
        $agent = $args['ssh-agent'];

        $hostname = $this->getEnv('SSH_HOSTNAME');
        $username = $this->getEnv('SSH_USERNAME');

        $this->assertEquals($username, trim($ssh->exec('whoami')));

        $agent->startSSHForwarding($ssh);
        // this runs a second SSH login on the server, which can take longer than the default 10 s on CI runners
        $ssh->setTimeout(30);
        $output = $ssh->exec("ssh " . $username . "@" . $hostname . ' \'whoami\'');
        $this->assertFalse($ssh->isTimeout(), 'Timed out waiting for the SSH login through the forwarded agent');
        $this->assertEquals($username, trim($output));

        return $args;
    }
}
