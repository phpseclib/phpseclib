<?php

use phpseclib\System\SSH\Agent;

class Unit_System_SSH_AgentTest extends PhpseclibTestCase
{
    public static function setUpBeforeClass()
    {
        if (!in_array('agenttest', stream_get_wrappers())) {
            stream_wrapper_register('agenttest', 'AgentTest_FakeAgentStream');
        }
        parent::setUpBeforeClass();
    }

    public function testForwardDataKeepsTrailingNulBytes()
    {
        self::requireInternals('phpseclib\System\SSH\Agent');

        // about one RSA signature in 256 ends in a NUL byte
        $reply = pack('CNa*', Agent::SSH_AGENT_SIGN_RESPONSE, 3, "\1\2\0");
        $agent = new AgentTest_FakeAgent(pack('Na*', strlen($reply), $reply));

        $request = pack('CNa*N', Agent::SSH_AGENTC_SIGN_REQUEST, 4, 'data', 0);
        $this->assertSame(
            bin2hex(pack('Na*', strlen($reply), $reply)),
            bin2hex($agent->_forward_data(pack('Na*', strlen($request), $request)))
        );
    }

    public function testForwardDataRejectsMessagesAfterAnAllowedOne()
    {
        self::requireInternals('phpseclib\System\SSH\Agent');

        $reply = pack('NCN', 5, Agent::SSH_AGENT_IDENTITIES_ANSWER, 0);
        $agent = new AgentTest_FakeAgent($reply . $reply);

        $request = pack('NC', 1, Agent::SSH_AGENTC_REQUEST_IDENTITIES);
        // SSH_AGENTC_REMOVE_ALL_IDENTITIES
        $removeAll = pack('NC', 1, 19);

        $this->assertFalse($agent->_forward_data(substr($request, 0, 4)));
        $this->assertSame(
            bin2hex($reply . pack('NC', 1, Agent::SSH_AGENT_FAILURE)),
            bin2hex($agent->_forward_data(substr($request, 4) . $removeAll))
        );
        $this->assertSame(bin2hex($request), bin2hex(AgentTest_FakeAgentStream::$written));
    }

    public function testForwardDataOneByteAtATime()
    {
        self::requireInternals('phpseclib\System\SSH\Agent');

        $reply = pack('NCN', 5, Agent::SSH_AGENT_IDENTITIES_ANSWER, 0);
        $agent = new AgentTest_FakeAgent($reply);

        $request = pack('NC', 1, Agent::SSH_AGENTC_REQUEST_IDENTITIES);
        for ($i = 0; $i < strlen($request) - 1; $i++) {
            $this->assertFalse($agent->_forward_data($request[$i]));
        }
        $this->assertSame(bin2hex($reply), bin2hex($agent->_forward_data($request[$i])));
    }

    public function testForwardDataRejectsLongMessages()
    {
        self::requireInternals('phpseclib\System\SSH\Agent');

        $agent = new AgentTest_FakeAgent('');

        $this->assertSame(
            bin2hex(pack('NC', 1, Agent::SSH_AGENT_FAILURE)),
            bin2hex($agent->_forward_data(pack('NC', 0x7FFFFFFF, Agent::SSH_AGENTC_REQUEST_IDENTITIES)))
        );
        $this->assertSame('', AgentTest_FakeAgentStream::$written);
    }
}

class AgentTest_FakeAgent extends Agent
{
    function __construct($reply)
    {
        $this->fsock = fopen('agenttest://' . bin2hex($reply), 'r+');
    }
}

/**
 * Accepts any request and answers with the reply that its URL holds in hex
 */
class AgentTest_FakeAgentStream
{
    public static $written = '';

    var $context;

    var $reply;

    function stream_open($path, $mode, $options, &$opened_path)
    {
        $this->reply = pack('H*', substr($path, strlen('agenttest://')));
        self::$written = '';
        return true;
    }

    function stream_write($data)
    {
        self::$written.= $data;
        return strlen($data);
    }

    function stream_read($count)
    {
        $data = (string) substr($this->reply, 0, $count);
        $this->reply = (string) substr($this->reply, $count);
        return $data;
    }

    function stream_eof()
    {
        return !strlen($this->reply);
    }
}
