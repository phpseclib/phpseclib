<?php

require_once 'System/SSH/Agent.php';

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
        // about one RSA signature in 256 ends in a NUL byte
        $reply = pack('CNa*', SYSTEM_SSH_AGENT_SIGN_RESPONSE, 3, "\1\2\0");
        $agent = new AgentTest_FakeAgent(pack('Na*', strlen($reply), $reply));

        $request = pack('CNa*N', SYSTEM_SSH_AGENTC_SIGN_REQUEST, 4, 'data', 0);
        $this->assertSame(
            bin2hex(pack('Na*', strlen($reply), $reply)),
            bin2hex($agent->_forward_data(pack('Na*', strlen($request), $request)))
        );
    }
}

class AgentTest_FakeAgent extends System_SSH_Agent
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
    var $context;

    var $reply;

    function stream_open($path, $mode, $options, &$opened_path)
    {
        $this->reply = pack('H*', substr($path, strlen('agenttest://')));
        return true;
    }

    function stream_write($data)
    {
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
