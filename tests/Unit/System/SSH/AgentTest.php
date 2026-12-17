<?php

namespace phpseclib3\Tests\Unit\System\SSH;

use phpseclib3\System\SSH\Agent;
use phpseclib3\Tests\PhpseclibTestCase;

class AgentTest extends PhpseclibTestCase
{
    public static function setUpBeforeClass()
    {
        if (!in_array('agenttest', stream_get_wrappers())) {
            stream_wrapper_register('agenttest', FakeAgentStream::class);
        }
        parent::setUpBeforeClass();
    }

    private static function createAgent($reply)
    {
        self::requireInternals(Agent::class);

        $agent = (new \ReflectionClass(Agent::class))->newInstanceWithoutConstructor();
        self::setVar($agent, 'fsock', fopen('agenttest://' . bin2hex($reply), 'r+'));
        return $agent;
    }

    public function testForwardDataRejectsMessagesAfterAnAllowedOne()
    {
        $reply = pack('NCN', 5, Agent::SSH_AGENT_IDENTITIES_ANSWER, 0);
        $agent = self::createAgent($reply . $reply);

        $request = pack('NC', 1, Agent::SSH_AGENTC_REQUEST_IDENTITIES);
        // SSH_AGENTC_REMOVE_ALL_IDENTITIES
        $removeAll = pack('NC', 1, 19);

        $this->assertFalse($agent->forwardData(substr($request, 0, 4)));
        $this->assertSame(
            bin2hex($reply . pack('NC', 1, Agent::SSH_AGENT_FAILURE)),
            bin2hex($agent->forwardData(substr($request, 4) . $removeAll))
        );
        $this->assertSame(bin2hex($request), bin2hex(FakeAgentStream::$written));
    }

    public function testForwardDataOneByteAtATime()
    {
        $reply = pack('NCN', 5, Agent::SSH_AGENT_IDENTITIES_ANSWER, 0);
        $agent = self::createAgent($reply);

        $request = pack('NC', 1, Agent::SSH_AGENTC_REQUEST_IDENTITIES);
        for ($i = 0; $i < strlen($request) - 1; $i++) {
            $this->assertFalse($agent->forwardData($request[$i]));
        }
        $this->assertSame(bin2hex($reply), bin2hex($agent->forwardData($request[$i])));
    }

    public function testForwardDataRejectsLongMessages()
    {
        $agent = self::createAgent('');

        $this->assertSame(
            bin2hex(pack('NC', 1, Agent::SSH_AGENT_FAILURE)),
            bin2hex($agent->forwardData(pack('NC', 0x7FFFFFFF, Agent::SSH_AGENTC_REQUEST_IDENTITIES)))
        );
        $this->assertSame('', FakeAgentStream::$written);
    }
}

/**
 * Accepts any request and answers with the reply that its URL holds in hex
 */
class FakeAgentStream
{
    public static $written = '';

    public $context;

    private $reply;

    public function stream_open($path, $mode, $options, &$opened_path)
    {
        $this->reply = pack('H*', substr($path, strlen('agenttest://')));
        self::$written = '';
        return true;
    }

    public function stream_write($data)
    {
        self::$written .= $data;
        return strlen($data);
    }

    public function stream_read($count)
    {
        $data = (string) substr($this->reply, 0, $count);
        $this->reply = (string) substr($this->reply, $count);
        return $data;
    }

    public function stream_eof()
    {
        return !strlen($this->reply);
    }
}
