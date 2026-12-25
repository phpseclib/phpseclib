<?php

/**
 * @author    Andreas Fischer <bantu@phpbb.com>
 * @copyright 2014-2026 Andreas Fischer
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Functional\Net;

use PHPUnit\Framework\Attributes\Depends;
use phpseclib4\Net\SSH2;
use phpseclib4\System\SSH\Agent;
use phpseclib4\Tests\PhpseclibFunctionalTestCase;

use function trim;

final class SSH2AgentTest extends PhpseclibFunctionalTestCase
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

    /**
     * @return array{ssh: SSH2, ssh-agent: Agent}
     */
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

    /**
     * @param array{ssh: SSH2, ssh-agent: Agent} $args
     * @return array{ssh: SSH2, ssh-agent: Agent}
     */
    #[Depends('testAgentLogin')]
    public function testAgentForward(array $args): array
    {
        $ssh = $args['ssh'];
        $agent = $args['ssh-agent'];

        $hostname = $this->getEnv('SSH_HOSTNAME');
        $username = $this->getEnv('SSH_USERNAME');

        $this->assertSame($username, trim($ssh->exec('whoami')));

        $agent->startSSHForwarding();
        // this runs a second SSH login on the server, which can take longer than the default 10 s on CI runners
        $ssh->setTimeout(30);
        $output = $ssh->exec("ssh " . $username . "@" . $hostname . " 'whoami'");
        $this->assertFalse($ssh->isTimeout(), 'Timed out waiting for the SSH login through the forwarded agent');
        $this->assertSame($username, trim($output));

        return $args;
    }
}
