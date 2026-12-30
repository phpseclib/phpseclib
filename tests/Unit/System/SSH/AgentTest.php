<?php

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\System\SSH;

use phpseclib4\Crypt\EC;
use phpseclib4\Exception\ResourceLimitException;
use phpseclib4\System\SSH\Agent;
use phpseclib4\System\SSH\Agent\Identity;
use phpseclib4\Tests\PhpseclibTestCase;

use function bin2hex;
use function fopen;
use function in_array;
use function pack;
use function stream_get_wrappers;
use function stream_wrapper_register;
use function strlen;
use function substr;

final class AgentTest extends PhpseclibTestCase
{
    public static function setUpBeforeClass(): void
    {
        if (!in_array('agenttest', stream_get_wrappers())) {
            stream_wrapper_register('agenttest', FakeAgentStream::class);
        }
        parent::setUpBeforeClass();
    }

    private static function createAgent(string $reply): Agent
    {
        self::requireInternals(Agent::class);

        $agent = (new \ReflectionClass(Agent::class))->newInstanceWithoutConstructor();
        self::setVar($agent, 'fsock', fopen('agenttest://' . bin2hex($reply), 'r+'));
        return $agent;
    }

    public function testForwardDataRejectsMessagesAfterAnAllowedOne(): void
    {
        $reply = pack('NCN', 5, Agent::SSH_AGENT_IDENTITIES_ANSWER, 0);
        $agent = self::createAgent($reply . $reply);

        $request = pack('NC', 1, Agent::SSH_AGENTC_REQUEST_IDENTITIES);
        // SSH_AGENTC_REMOVE_ALL_IDENTITIES
        $removeAll = pack('NC', 1, 19);

        $this->assertNull($agent->forwardData(substr($request, 0, 4)));
        $this->assertSame(
            bin2hex($reply . pack('NC', 1, Agent::SSH_AGENT_FAILURE)),
            bin2hex($agent->forwardData(substr($request, 4) . $removeAll))
        );
        $this->assertSame(bin2hex($request), bin2hex(FakeAgentStream::$written));
    }

    public function testForwardDataOneByteAtATime(): void
    {
        $reply = pack('NCN', 5, Agent::SSH_AGENT_IDENTITIES_ANSWER, 0);
        $agent = self::createAgent($reply);

        $request = pack('NC', 1, Agent::SSH_AGENTC_REQUEST_IDENTITIES);
        for ($i = 0; $i < strlen($request) - 1; $i++) {
            $this->assertNull($agent->forwardData($request[$i]));
        }
        $this->assertSame(bin2hex($reply), bin2hex($agent->forwardData($request[$i])));
    }

    public function testForwardDataRejectsLongMessages(): void
    {
        $agent = self::createAgent('');

        $this->assertSame(
            bin2hex(pack('NC', 1, Agent::SSH_AGENT_FAILURE)),
            bin2hex($agent->forwardData(pack('NC', 0x7FFFFFFF, Agent::SSH_AGENTC_REQUEST_IDENTITIES)))
        );
        $this->assertSame('', FakeAgentStream::$written);
    }

    /**
     * fread() allocates as many bytes as it's asked for up front so an agent's lengths are checked before they're used
     */
    public function testRequestIdentitiesRejectsLongReplies(): void
    {
        $agent = self::createAgent(pack('NC', 0x7FFFFFF0, Agent::SSH_AGENT_IDENTITIES_ANSWER));

        $this->expectException(ResourceLimitException::class);
        $agent->requestIdentities();
    }

    public function testForwardDataRejectsLongReplies(): void
    {
        $agent = self::createAgent(pack('NC', 0x7FFFFFF0, Agent::SSH_AGENT_IDENTITIES_ANSWER));

        $this->expectException(ResourceLimitException::class);
        $agent->forwardData(pack('NC', 1, Agent::SSH_AGENTC_REQUEST_IDENTITIES));
    }

    public function testSignRejectsLongReplies(): void
    {
        $fsock = fopen('agenttest://' . bin2hex(pack('NC', 0x7FFFFFF0, Agent::SSH_AGENT_SIGN_RESPONSE)), 'r+');
        $identity = (new Identity($fsock))
            ->withPublicKey(EC::createKey('Ed25519')->getPublicKey())
            ->withPublicKeyBlob('blob');

        $this->expectException(ResourceLimitException::class);
        $identity->sign('hello');
    }
}
