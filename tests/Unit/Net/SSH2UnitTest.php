<?php

/**
 * @author    Marc Scholten <marc@pedigital.de>
 * @copyright 2013 Marc Scholten
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

namespace phpseclib3\Tests\Unit\Net;

use phpseclib3\Common\Functions\Strings;
use phpseclib3\Exception\ConnectionClosedException;
use phpseclib3\Exception\InsufficientSetupException;
use phpseclib3\Exception\NoSupportedAlgorithmsException;
use phpseclib3\Exception\TimeoutException;
use phpseclib3\Exception\UnableToConnectException;
use phpseclib3\Math\BigInteger;
use phpseclib3\Net\SSH2;
use phpseclib3\Tests\PhpseclibTestCase;

class SSH2UnitTest extends PhpseclibTestCase
{
    public static function setUpBeforeClass()
    {
        // the tests that mock SSH2 without its constructor need the NET_SSH2_* constants it defines
        new SSH2('localhost');
    }

    public static function formatLogDataProvider()
    {
        return [
            [
                ['hello world'],
                ['<--'],
                "<--\r\n00000000  68:65:6c:6c:6f:20:77:6f:72:6c:64                 hello world\r\n\r\n"
            ],
            [
                ['hello', 'world'],
                ['<--', '<--'],
                "<--\r\n00000000  68:65:6c:6c:6f                                   hello\r\n\r\n" .
                "<--\r\n00000000  77:6f:72:6c:64                                   world\r\n\r\n"
            ],
        ];
    }

    /**
     * Verify that MASK_* constants remain distinct
     */
    public function testBitmapMasks()
    {
        self::requireInternals(SSH2::class);

        $reflection = new \ReflectionClass(SSH2::class);
        $masks = array_filter($reflection->getConstants(), function ($k) {
            return strpos($k, 'MASK_') === 0;
        }, ARRAY_FILTER_USE_KEY);
        $bitmap = 0;
        foreach ($masks as $mask => $bit) {
            $this->assertEquals(0, $bitmap & $bit, "Got unexpected mask {$mask}");
            $bitmap |= $bit;
            $this->assertEquals($bit, $bitmap & $bit, "Absent expected mask {$mask}");
        }
    }

    /** @dataProvider formatLogDataProvider */
    public function testFormatLog(array $message_log, array $message_number_log, $expected)
    {
        self::requireInternals(SSH2::class);

        $ssh = new SSH2('localhost');

        $result = self::callFunc($ssh, 'format_log', [$message_log, $message_number_log]);
        $this->assertEquals($expected, $result);
    }

    public function testGenerateIdentifier()
    {
        self::requireInternals(SSH2::class);

        $identifier = self::callFunc(new SSH2('localhost'), 'generate_identifier');
        $this->assertStringStartsWith('SSH-2.0-phpseclib_3.0', $identifier);

        if (function_exists('sodium_crypto_sign_keypair')) {
            $this->assertStringContainsString('libsodium', $identifier);
        }

        if (extension_loaded('openssl')) {
            $this->assertStringContainsString('openssl', $identifier);
            $this->assertStringNotContainsString('mcrypt', $identifier);
        } elseif (extension_loaded('mcrypt')) {
            $this->assertStringNotContainsString('openssl', $identifier);
            $this->assertStringContainsString('mcrypt', $identifier);
        } else {
            $this->assertStringNotContainsString('openssl', $identifier);
            $this->assertStringNotContainsString('mcrypt', $identifier);
        }

        if (extension_loaded('gmp')) {
            $this->assertStringContainsString('gmp', $identifier);
            $this->assertStringNotContainsString('bcmath', $identifier);
        } elseif (extension_loaded('bcmath')) {
            $this->assertStringNotContainsString('gmp', $identifier);
            $this->assertStringContainsString('bcmath', $identifier);
        } else {
            $this->assertStringNotContainsString('gmp', $identifier);
            $this->assertStringNotContainsString('bcmath', $identifier);
        }
    }

    public function testGetExitStatusIfNotConnected()
    {
        $ssh = new SSH2('localhost');

        $this->assertFalse($ssh->getExitStatus());
    }

    public function testPTYIDefaultValue()
    {
        $ssh = new SSH2('localhost');
        $this->assertFalse($ssh->isPTYEnabled());
    }

    public function testEnablePTY()
    {
        $ssh = new SSH2('localhost');

        $ssh->enablePTY();
        $this->assertTrue($ssh->isPTYEnabled());

        $ssh->disablePTY();
        $this->assertFalse($ssh->isPTYEnabled());
    }

    public function testQuietModeDefaultValue()
    {
        $ssh = new SSH2('localhost');

        $this->assertFalse($ssh->isQuietModeEnabled());
    }

    public function testEnableQuietMode()
    {
        $ssh = new SSH2('localhost');

        $ssh->enableQuietMode();
        $this->assertTrue($ssh->isQuietModeEnabled());

        $ssh->disableQuietMode();
        $this->assertFalse($ssh->isQuietModeEnabled());
    }

    public function testGetConnectionByResourceId()
    {
        $ssh = new SSH2('localhost');
        $this->assertSame($ssh, SSH2::getConnectionByResourceId($ssh->getResourceId()));
    }

    /**
     * @param SSH2 $ssh
     * @param string[] $payloads the packets the server sends once the client has asked for the ssh-userauth service
     * @return resource the server's end of the connection
     */
    private function connectForLogin($ssh, array $payloads)
    {
        self::requireInternals(SSH2::class);

        self::setVar($ssh, 'bitmap', SSH2::MASK_CONSTRUCTOR | SSH2::MASK_CONNECTED);
        $domain = strtoupper(substr(PHP_OS, 0, 3)) == 'WIN' ? STREAM_PF_INET : STREAM_PF_UNIX;
        list($client, $server) = stream_socket_pair($domain, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
        // SSH_MSG_SERVICE_ACCEPT
        array_unshift($payloads, pack('CNa*', 6, strlen('ssh-userauth'), 'ssh-userauth'));
        self::writePackets($server, $payloads);
        self::setVar($ssh, 'fsock', $client);
        self::setVar($ssh, 'curTimeout', 5);

        return $server;
    }

    public function testKeyboardInteractiveRequestsDontGrowCallStack()
    {
        // the NET_SSH2_MSG_* constants are defined by the constructor
        new SSH2('localhost');

        $failure = pack('CNa*C', NET_SSH2_MSG_USERAUTH_FAILURE, strlen('keyboard-interactive'), 'keyboard-interactive', 0);
        // a request that has no prompts is answered without anything being needed from the caller
        $request = pack('CN4', NET_SSH2_MSG_USERAUTH_INFO_REQUEST, 0, 0, 0, 0);
        $success = pack('C', NET_SSH2_MSG_USERAUTH_SUCCESS);

        $ssh = $this->createPartialSSHMock(['__destruct', 'send_binary_packet']);
        $depths = [];
        $ssh->expects($this->atLeastOnce())
            ->method('send_binary_packet')
            ->willReturnCallback(function ($data) use (&$depths) {
                if (ord($data[0]) == NET_SSH2_MSG_USERAUTH_INFO_RESPONSE) {
                    $depths[] = count(debug_backtrace());
                }
            });
        $server = $this->connectForLogin($ssh, array_merge([$failure], array_fill(0, 20, $request), [$success]));

        $this->assertTrue($ssh->login('user', ['Password' => 'password']));
        $this->assertCount(20, $depths);
        // if every request that's answered added to the call stack each response would be sent from one call deeper
        $this->assertSame(min($depths), max($depths));
    }

    public function testTooManyKeyboardInteractiveRequests()
    {
        // the NET_SSH2_MSG_* constants are defined by the constructor
        new SSH2('localhost');

        // the server refuses the password and has the client use keyboard-interactive authentication instead
        $failure = pack('CNa*C', NET_SSH2_MSG_USERAUTH_FAILURE, strlen('keyboard-interactive'), 'keyboard-interactive', 0);
        $request = pack('CN4', NET_SSH2_MSG_USERAUTH_INFO_REQUEST, 0, 0, 0, 0);
        $success = pack('C', NET_SSH2_MSG_USERAUTH_SUCCESS);

        $ssh = new SSH2('localhost');
        $server = $this->connectForLogin($ssh, array_merge([$failure, $failure], array_fill(0, 32, $request), [$success]));
        $this->assertTrue($ssh->login('user', 'password'));

        $ssh = new SSH2('localhost');
        $server = $this->connectForLogin($ssh, array_merge([$failure, $failure], array_fill(0, 33, $request), [$success]));
        try {
            $ssh->login('user', 'password');
            $this->fail('UnexpectedValueException should have been thrown');
        } catch (\UnexpectedValueException $e) {
            $this->assertSame('Too many keyboard-interactive requests', $e->getMessage());
        }
        $this->assertFalse($ssh->isConnected());
    }

    public function testReadUnauthenticated()
    {
        $this->expectException(InsufficientSetupException::class);
        $this->expectExceptionMessage('Operation disallowed prior to login()');

        $ssh = new SSH2('localhost');

        $ssh->read();
    }

    public function testWriteUnauthenticated()
    {
        $this->expectException(InsufficientSetupException::class);
        $this->expectExceptionMessage('Operation disallowed prior to login()');

        $ssh = new SSH2('localhost');

        $ssh->write('');
    }

    public function testWriteOpensShell()
    {
        self::requireInternals(SSH2::class);

        $ssh = $this->createPartialSSHMock(['__destruct', 'isAuthenticated', 'openShell', 'send_channel_packet']);
        $ssh->expects($this->once())
            ->method('isAuthenticated')
            ->willReturn(true);
        $ssh->expects($this->once())
            ->method('openShell')
            ->willReturn(true);
        $ssh->expects($this->once())
            ->method('send_channel_packet')
            ->with(SSH2::CHANNEL_SHELL, 'hello');

        $ssh->write('hello');
    }

    public function testOpenShellWhenOpen()
    {
        $ssh = new SSH2('localhost');

        $this->expectException(InsufficientSetupException::class);
        $this->expectExceptionMessage('Operation disallowed prior to login()');

        $this->assertFalse($ssh->openShell());
    }

    public function testGetTimeout()
    {
        $ssh = new SSH2('localhost');
        $this->assertEquals(10, $ssh->getTimeout());
        $ssh->setTimeout(0);
        $this->assertEquals(0, $ssh->getTimeout());
        $ssh->setTimeout(20);
        $this->assertEquals(20, $ssh->getTimeout());
    }

    public function testTimeoutCountdownEndingOnZero()
    {
        self::requireInternals(SSH2::class);

        $ssh = new SSH2('localhost');
        $ssh->setTimeout(1);
        self::setVar($ssh, 'fsock', fopen('php://memory', 'r'));
        // the countdown can end on exactly 0, which has to count as having run out instead of as no timeout
        self::setVar($ssh, 'curTimeout', 0.0);

        $this->expectException(TimeoutException::class);
        self::callFunc($ssh, 'get_binary_packet');
    }

    public function testChannelDataForUnopenedChannel()
    {
        self::requireInternals(SSH2::class);

        $ssh = new SSH2('localhost');
        self::setVar($ssh, 'bitmap', SSH2::MASK_CONNECTED | SSH2::MASK_LOGIN);
        // SSH_MSG_CHANNEL_DATA for the agent forwarding channel, which was never opened
        $payload = pack('CNNa*', NET_SSH2_MSG_CHANNEL_DATA, SSH2::CHANNEL_AGENT_FORWARD, 1, "\x13");
        $padding = 8 - ((strlen($payload) + 5) % 8);
        $padding += $padding < 4 ? 8 : 0;
        $domain = strtoupper(substr(PHP_OS, 0, 3)) == 'WIN' ? STREAM_PF_INET : STREAM_PF_UNIX;
        list($client, $server) = stream_socket_pair($domain, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
        fwrite($server, pack('NCa*', strlen($payload) + $padding + 1, $padding, $payload) . str_repeat("\0", $padding));
        self::setVar($ssh, 'fsock', $client);
        self::setVar($ssh, 'curTimeout', 5);

        try {
            self::callFunc($ssh, 'get_channel_packet', [SSH2::CHANNEL_EXEC]);
            $this->fail('An exception should have been thrown');
        } catch (\UnexpectedValueException $e) {
        }
        $this->assertFalse($ssh->isConnected());
    }

    public function testChannelOpenTimeout()
    {
        self::requireInternals(SSH2::class);

        $ssh = new SSH2('localhost');
        self::setVar($ssh, 'bitmap', SSH2::MASK_CONNECTED | SSH2::MASK_LOGIN);
        // the server never responds to the channel open
        $domain = strtoupper(substr(PHP_OS, 0, 3)) == 'WIN' ? STREAM_PF_INET : STREAM_PF_UNIX;
        list($client, $server) = stream_socket_pair($domain, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
        self::setVar($ssh, 'fsock', $client);
        $ssh->setTimeout(1);

        $this->expectException(TimeoutException::class);
        $ssh->exec('id');
    }

    public function testChannelDataBeforeRequestReply()
    {
        $confirmation = pack('CN4', NET_SSH2_MSG_CHANNEL_OPEN_CONFIRMATION, SSH2::CHANNEL_EXEC, 0, 0x7FFFFFFF, 0x4000);
        $success = pack('CN', NET_SSH2_MSG_CHANNEL_SUCCESS, SSH2::CHANNEL_EXEC);
        $eof = pack('CN', NET_SSH2_MSG_CHANNEL_EOF, SSH2::CHANNEL_EXEC);
        $close = pack('CN', NET_SSH2_MSG_CHANNEL_CLOSE, SSH2::CHANNEL_EXEC);
        // for a channel that was never opened, which makes phpseclib throw an exception
        $unopened = pack('CN', NET_SSH2_MSG_CHANNEL_EOF, SSH2::CHANNEL_SHELL);
        $data = [];
        foreach (['a', 'b', 'c'] as $output) {
            $data[] = pack('CN2a*', NET_SSH2_MSG_CHANNEL_DATA, SSH2::CHANNEL_EXEC, strlen($output), $output);
        }

        // output that the server sends before it replies to the exec request is returned ahead of what it sends after.
        // packets in the buffer are processed the same way that packets read from the socket are
        list($ssh, $server) = $this->createLoggedInSSH();
        self::setVar($ssh, 'kex_buffer', [$confirmation, $data[0], $data[1], $success, $data[2], $eof, $close]);
        $this->assertSame('abc', $ssh->exec('id'));

        // the server can send as much as it likes before its reply. if every packet added to the call stack the trace
        // would be over 1000 calls deep
        self::setVar($ssh, 'kex_buffer', array_merge([$confirmation], array_fill(0, 1000, $data[0]), [$unopened]));
        try {
            $ssh->exec('id');
            $this->fail('An exception should have been thrown');
        } catch (\UnexpectedValueException $e) {
            $this->assertLessThan(1000, count($e->getTrace()));
        }
        $this->assertFalse($ssh->isConnected());
    }

    public function testPacketsForClosingChannelDontGrowCallStack()
    {
        $confirmation = pack('CN4', NET_SSH2_MSG_CHANNEL_OPEN_CONFIRMATION, SSH2::CHANNEL_EXEC, 0, 0x7FFFFFFF, 0x4000);
        $success = pack('CN', NET_SSH2_MSG_CHANNEL_SUCCESS, SSH2::CHANNEL_EXEC);
        $data = pack('CN2a*', NET_SSH2_MSG_CHANNEL_DATA, SSH2::CHANNEL_EXEC, 1, 'a');
        // for a channel that was never opened, which makes phpseclib throw an exception
        $unopened = pack('CN', NET_SSH2_MSG_CHANNEL_EOF, SSH2::CHANNEL_SHELL);

        // the callback stops exec() at the first packet, so phpseclib closes the channel and waits for the server to do
        // the same, discarding what the server sends for the channel until then. if every packet added to the call
        // stack the trace would be over 1000 calls deep
        list($ssh, $server) = $this->createLoggedInSSH();
        self::setVar($ssh, 'kex_buffer', array_merge([$confirmation, $success], array_fill(0, 1001, $data), [$unopened]));
        try {
            $ssh->exec('id', function () {
                return true;
            });
            $this->fail('An exception should have been thrown');
        } catch (\UnexpectedValueException $e) {
            $this->assertLessThan(1000, count($e->getTrace()));
        }
        $this->assertFalse($ssh->isConnected());
    }

    /**
     * @return array an SSH2 object as it is after login(), and the server's end of its connection
     */
    private function createLoggedInSSH()
    {
        self::requireInternals(SSH2::class);

        $ssh = new SSH2('localhost');
        self::setVar($ssh, 'bitmap', SSH2::MASK_CONNECTED | SSH2::MASK_LOGIN);
        $domain = strtoupper(substr(PHP_OS, 0, 3)) == 'WIN' ? STREAM_PF_INET : STREAM_PF_UNIX;
        list($client, $server) = stream_socket_pair($domain, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
        self::setVar($ssh, 'fsock', $client);

        return [$ssh, $server];
    }

    public function testPacketsAfterChannelCloseTimesOut()
    {
        list($ssh, $server) = $this->createSSHWithOpenChannels();

        // the server doesn't answer the exec channel's close before close_channel() stops waiting for it
        self::callFunc($ssh, 'close_channel', [SSH2::CHANNEL_EXEC]);

        // what it sent up to its own close of the exec channel arrives while the shell channel closes
        self::writePackets($server, [
            pack('CNNa*', NET_SSH2_MSG_CHANNEL_DATA, SSH2::CHANNEL_EXEC, 2, 'id'),
            pack('CN', NET_SSH2_MSG_CHANNEL_EOF, SSH2::CHANNEL_EXEC),
            pack('CN', NET_SSH2_MSG_CHANNEL_CLOSE, SSH2::CHANNEL_EXEC),
            pack('CN', NET_SSH2_MSG_CHANNEL_CLOSE, SSH2::CHANNEL_SHELL),
        ]);
        self::callFunc($ssh, 'close_channel', [SSH2::CHANNEL_SHELL]);

        $this->assertTrue($ssh->isConnected());
        $this->assertSame(0, $ssh->getOpenChannelCount());
    }

    public function testReopenChannelAfterCloseTimesOut()
    {
        list($ssh, $server) = $this->createSSHWithOpenChannels();

        self::callFunc($ssh, 'close_channel', [SSH2::CHANNEL_EXEC]);

        self::writePackets($server, [
            pack('CN4', NET_SSH2_MSG_CHANNEL_OPEN_CONFIRMATION, SSH2::CHANNEL_EXEC, 2, 0x7FFFFFFF, 0x4000),
        ]);
        self::setVar($ssh, 'curTimeout', 5);
        $this->assertTrue(self::callFunc($ssh, 'open_channel', [SSH2::CHANNEL_EXEC]));
    }

    /**
     * @return array an SSH2 object with open exec and shell channels, and the server's end of its connection
     */
    private function createSSHWithOpenChannels()
    {
        self::requireInternals(SSH2::class);

        $ssh = new ImpatientSSH2('localhost');
        self::setVar($ssh, 'bitmap', SSH2::MASK_CONNECTED | SSH2::MASK_LOGIN | SSH2::MASK_SHELL);
        $channels = [SSH2::CHANNEL_EXEC, SSH2::CHANNEL_SHELL];
        self::setVar($ssh, 'channel_status', array_fill_keys($channels, NET_SSH2_MSG_CHANNEL_DATA));
        self::setVar($ssh, 'server_channels', array_flip($channels));
        self::setVar($ssh, 'window_size_server_to_client', array_fill_keys($channels, 0x7FFFFFFF));
        self::setVar($ssh, 'channelCount', count($channels));
        $domain = strtoupper(substr(PHP_OS, 0, 3)) == 'WIN' ? STREAM_PF_INET : STREAM_PF_UNIX;
        list($client, $server) = stream_socket_pair($domain, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
        self::setVar($ssh, 'fsock', $client);

        return [$ssh, $server];
    }

    public function testGetStreamTimeout()
    {
        self::requireInternals(SSH2::class);

        $default = ini_get('default_socket_timeout');
        // no curTimeout, no keepAlive
        $ssh = new SSH2('localhost');
        $this->assertEquals([$default, 0], self::callFunc($ssh, 'get_stream_timeout'));

        // curTimeout, no keepAlive
        $ssh = new SSH2('localhost');
        $ssh->setTimeout(1);
        $this->assertEquals([1, 0], self::callFunc($ssh, 'get_stream_timeout'));

        // no curTimeout, keepAlive
        $ssh = new SSH2('localhost');
        $ssh->setKeepAlive(2);
        self::setVar($ssh, 'last_packet', microtime(true));
        list($sec, $usec) = self::callFunc($ssh, 'get_stream_timeout');
        $this->assertGreaterThanOrEqual(1, $sec);
        $this->assertLessThanOrEqual(2, $sec);

        // smaller curTimeout, keepAlive
        $ssh = new SSH2('localhost');
        $ssh->setTimeout(1);
        $ssh->setKeepAlive(2);
        self::setVar($ssh, 'last_packet', microtime(true));
        $this->assertEquals([1, 0], self::callFunc($ssh, 'get_stream_timeout'));

        // curTimeout, smaller keepAlive
        $ssh = new SSH2('localhost');
        $ssh->setTimeout(5);
        $ssh->setKeepAlive(2);
        self::setVar($ssh, 'last_packet', microtime(true));
        list($sec, $usec) = self::callFunc($ssh, 'get_stream_timeout');
        $this->assertGreaterThanOrEqual(1, $sec);
        $this->assertLessThanOrEqual(2, $sec);

        // no curTimeout, keepAlive, no last_packet
        $ssh = new SSH2('localhost');
        $ssh->setKeepAlive(2);
        $this->assertEquals([0, 0], self::callFunc($ssh, 'get_stream_timeout'));

        // no curTimeout, keepAlive, last_packet exceeds keepAlive
        $ssh = new SSH2('localhost');
        $ssh->setKeepAlive(2);
        self::setVar($ssh, 'last_packet', microtime(true) - 2);
        $this->assertEquals([0, 0], self::callFunc($ssh, 'get_stream_timeout'));
    }

    public function testSendChannelPacketNoBufferedData()
    {
        self::requireInternals(SSH2::class);

        $ssh = $this->createPartialSSHMock(['get_channel_packet', 'send_binary_packet']);
        $ssh->expects($this->once())
            ->method('get_channel_packet')
            ->with(-1)
            ->willReturnCallback(function () use ($ssh) {
                self::setVar($ssh, 'window_size_client_to_server', [1 => 0x7FFFFFFF]);
            });
        $ssh->expects($this->once())
            ->method('send_binary_packet')
            ->with(Strings::packSSH2('CNs', NET_SSH2_MSG_CHANNEL_DATA, 1, 'hello world'));
        self::setVar($ssh, 'server_channels', [1 => 1]);
        self::setVar($ssh, 'packet_size_client_to_server', [1 => 0x7FFFFFFF]);
        self::setVar($ssh, 'window_size_client_to_server', [1 => 0]);
        self::setVar($ssh, 'window_size_server_to_client', [1 => 0x7FFFFFFF]);

        self::callFunc($ssh, 'send_channel_packet', [1, 'hello world']);
        $this->assertEmpty(self::getVar($ssh, 'channel_buffers_write'));
    }

    public function testSendChannelPacketBufferedData()
    {
        self::requireInternals(SSH2::class);

        $ssh = $this->createPartialSSHMock(['get_channel_packet', 'send_binary_packet']);
        $ssh->expects($this->once())
            ->method('get_channel_packet')
            ->with(-1)
            ->willReturnCallback(function () use ($ssh) {
                self::setVar($ssh, 'window_size_client_to_server', [1 => 0x7FFFFFFF]);
            });
        $ssh->expects($this->once())
            ->method('send_binary_packet')
            ->with(Strings::packSSH2('CNs', NET_SSH2_MSG_CHANNEL_DATA, 1, ' world'));
        self::setVar($ssh, 'channel_buffers_write', [1 => 'hello']);
        self::setVar($ssh, 'server_channels', [1 => 1]);
        self::setVar($ssh, 'packet_size_client_to_server', [1 => 0x7FFFFFFF]);
        self::setVar($ssh, 'window_size_client_to_server', [1 => 0]);
        self::setVar($ssh, 'window_size_server_to_client', [1 => 0x7FFFFFFF]);

        self::callFunc($ssh, 'send_channel_packet', [1, 'hello world']);
        $this->assertEmpty(self::getVar($ssh, 'channel_buffers_write'));
    }

    public function testSendChannelPacketTimeout()
    {
        self::requireInternals(SSH2::class);

        $this->expectException(TimeoutException::class);
        $this->expectExceptionMessage('Timed out waiting for server');

        $ssh = $this->createPartialSSHMock(['get_channel_packet', 'send_binary_packet']);
        $ssh->expects($this->once())
            ->method('get_channel_packet')
            ->with(-1)
            ->willReturnCallback(function () use ($ssh) {
                self::setVar($ssh, 'is_timeout', true);
            });
        $ssh->expects($this->once())
            ->method('send_binary_packet')
            ->with(Strings::packSSH2('CNs', NET_SSH2_MSG_CHANNEL_DATA, 1, 'hello'));
        self::setVar($ssh, 'server_channels', [1 => 1]);
        self::setVar($ssh, 'packet_size_client_to_server', [1 => 0x7FFFFFFF]);
        self::setVar($ssh, 'window_size_client_to_server', [1 => 5]);
        self::setVar($ssh, 'window_size_server_to_client', [1 => 0x7FFFFFFF]);

        self::callFunc($ssh, 'send_channel_packet', [1, 'hello world']);
        $this->assertEquals([1 => 'hello'], self::getVar($ssh, 'channel_buffers_write'));
    }

    public function testSendChannelPacketNoWindowAdjustment()
    {
        self::requireInternals(SSH2::class);

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Data window was not adjusted');

        $ssh = $this->createPartialSSHMock(['get_channel_packet', 'send_binary_packet']);
        $ssh->expects($this->once())
            ->method('get_channel_packet')
            ->with(-1);
        $ssh->expects($this->never())
            ->method('send_binary_packet');
        self::setVar($ssh, 'server_channels', [1 => 1]);
        self::setVar($ssh, 'packet_size_client_to_server', [1 => 0x7FFFFFFF]);
        self::setVar($ssh, 'window_size_client_to_server', [1 => 0]);
        self::setVar($ssh, 'window_size_server_to_client', [1 => 0x7FFFFFFF]);

        self::callFunc($ssh, 'send_channel_packet', [1, 'hello world']);
    }

    public function testDisconnectHelper()
    {
        self::requireInternals(SSH2::class);

        $ssh = $this->createPartialSSHMock(['__destruct', 'isConnected', 'send_binary_packet']);
        $ssh->expects($this->once())
            ->method('isConnected')
            ->willReturn(true);
        $ssh->expects($this->once())
            ->method('send_binary_packet')
            ->with($this->callback('is_string'))
            ->willReturnCallback(function () use ($ssh) {
                self::callFunc($ssh, 'disconnect_helper', [1]);
                throw new \Exception('catch me');
            });

        $this->assertEquals(0, self::getVar($ssh, 'bitmap'));
        self::callFunc($ssh, 'disconnect_helper', [1]);
        $this->assertEquals(0, self::getVar($ssh, 'bitmap'));
    }

    public function testDecompressedPacketSize()
    {
        if (!function_exists('deflate_init')) {
            self::markTestSkipped('zlib is not available');
        }
        self::requireInternals(SSH2::class);

        // 32768 bytes is the largest uncompressed payload RFC4253 requires support for. the second payload compresses
        // to less than 100 bytes but, at one byte over the 0x9000 limit, decompresses to more than it should
        foreach ([32768 => true, 0x9001 => false] as $length => $expected) {
            $ssh = new SSH2('localhost');
            self::setVar($ssh, 'bitmap', SSH2::MASK_CONNECTED);
            self::setVar($ssh, 'decompress', SSH2::NET_SSH2_COMPRESSION_ZLIB);
            self::setVar($ssh, 'regenerate_decompression_context', true);

            $context = deflate_init(ZLIB_ENCODING_RAW, ['window' => 15]);
            $payload = "\x78\x9C" . deflate_add($context, chr(200) . str_repeat('A', $length - 1), ZLIB_PARTIAL_FLUSH);
            $padding = 8 - ((strlen($payload) + 5) % 8);
            $padding += $padding < 4 ? 8 : 0;
            $domain = strtoupper(substr(PHP_OS, 0, 3)) == 'WIN' ? STREAM_PF_INET : STREAM_PF_UNIX;
            list($client, $server) = stream_socket_pair($domain, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
            fwrite($server, pack('NCa*', strlen($payload) + $padding + 1, $padding, $payload) . str_repeat("\0", $padding));
            self::setVar($ssh, 'fsock', $client);
            self::setVar($ssh, 'curTimeout', 5);

            if ($expected) {
                $this->assertSame(chr(200) . str_repeat('A', $length - 1), self::callFunc($ssh, 'get_binary_packet'));
            } else {
                try {
                    self::callFunc($ssh, 'get_binary_packet');
                    $this->fail('ConnectionClosedException should have been thrown');
                } catch (ConnectionClosedException $e) {
                    $this->assertSame('Decompressed packet is too large', $e->getMessage());
                }
                $this->assertFalse($ssh->isConnected());
            }
        }
    }

    /**
     * @return SSH2
     */
    private function createPartialSSHMock(array $methods)
    {
        $builder = $this->getMockBuilder(SSH2::class)->disableOriginalConstructor();
        // PHPUnit 10 removed setMethods(), and onlyMethods() needs PHPUnit 8.3+
        $builder = method_exists($builder, 'onlyMethods') ? $builder->onlyMethods($methods) : $builder->setMethods($methods);
        return $builder->getMock();
    }

    public function testLotsOfLinesBeforeIdentificationString()
    {
        // servers can send other lines before the identification string. all the lines received so far used to be
        // re-checked after every line, which took quadratic time and, past about 1MB, hit PCRE's backtrack limit
        $fsock = fopen('php://temp', 'w+');
        // no more than 1024 lines, of up to 8192 bytes each, are allowed
        fwrite($fsock, str_repeat(str_repeat('x', 2046) . "\r\n", 1000) . "SSH-1.5-test\r\nmore data\r\n");
        rewind($fsock);

        $ssh = new SSH2($fsock);
        $ssh->setTimeout(0);
        // with the JIT, re-checking this much data is too fast for the time it takes to stand out
        $jit = ini_set('pcre.jit', '0');
        $start = microtime(true);
        try {
            $ssh->getServerIdentification();
            $this->fail('UnableToConnectException should have been thrown');
        } catch (UnableToConnectException $e) {
            // the identification string was found and its version was extracted
            $this->assertSame('Cannot connect to SSH 1.5 servers', $e->getMessage());
        } finally {
            if ($jit !== false) {
                ini_set('pcre.jit', $jit);
            }
        }
        $this->assertLessThan(3, microtime(true) - $start);
    }

    public function testTooMuchDataBeforeIdentificationString()
    {
        // too many lines and too long of a line
        $tests = [
            str_repeat("x\r\n", 2 * 1024) . "SSH-1.5-test\r\nmore data\r\n",
            str_repeat('x', 2 * 8192)
        ];
        foreach ($tests as $data) {
            $fsock = fopen('php://temp', 'w+');
            fwrite($fsock, $data);
            rewind($fsock);

            $ssh = new SSH2($fsock);
            $ssh->setTimeout(0);
            try {
                $ssh->getServerIdentification();
                $this->fail('UnexpectedValueException should have been thrown');
            } catch (\UnexpectedValueException $e) {
                $this->assertSame('Too much data received before the SSH identification string', $e->getMessage());
            }
        }
    }

    public function testLineEndingsBeforeIdentificationString()
    {
        self::requireInternals(SSH2::class);

        foreach (["\r\n", "\n"] as $eol) {
            $fsock = fopen('php://temp', 'w+');
            // the SSH2 object writes its own identification string over the first line
            fwrite($fsock, str_repeat('x', 1024) . "{$eol}Welcome{$eol}SSH-1.5-test{$eol}more data$eol");
            rewind($fsock);

            $ssh = new SSH2($fsock);
            $ssh->setTimeout(0);
            try {
                $ssh->getServerIdentification();
                $this->fail('UnableToConnectException should have been thrown');
            } catch (UnableToConnectException $e) {
            }
            // the other lines aren't a part of the identification string
            $this->assertSame('SSH-1.5-test', self::getVar($ssh, 'server_identifier'));
        }
    }

    public function testPacketsBeforeInitialKEXINIT()
    {
        self::requireInternals(SSH2::class);

        // the NET_SSH2_MSG_* constants are defined by the constructor
        new SSH2('localhost');

        $kexinit = pack('Ca*', NET_SSH2_MSG_KEXINIT, str_repeat("\0", 16));
        $strict_kexinit = $kexinit . pack('Na*', strlen('kex-strict-s-v00@openssh.com'), 'kex-strict-s-v00@openssh.com');
        $kexinit .= pack('Na*', strlen('unsupported'), 'unsupported');
        for ($i = 0; $i < 9; $i++) {
            $kexinit .= pack('N', 0);
            $strict_kexinit .= pack('N', 0);
        }
        $kexinit .= "\0\0\0\0\0";
        $strict_kexinit .= "\0\0\0\0\0";

        $ignore = pack('CN', NET_SSH2_MSG_IGNORE, 0);
        // SSH_MSG_SERVICE_ACCEPT
        $accept = pack('CNa*', 6, strlen('ssh-userauth'), 'ssh-userauth');

        $tests = [
            // anything but SSH_MSG_IGNORE, SSH_MSG_DEBUG or SSH_MSG_UNIMPLEMENTED should end the key exchange
            [[$accept, $kexinit], \UnexpectedValueException::class, 'Expected SSH_MSG_KEXINIT'],
            // SSH_MSG_IGNORE should be skipped (the key exchange then fails due to there being no common algorithms)
            [[$ignore, $kexinit], NoSupportedAlgorithmsException::class, 'No compatible server to client encryption algorithms found'],
            // when strict key exchange is in effect SSH_MSG_KEXINIT should be the first packet
            [[$ignore, $strict_kexinit], \UnexpectedValueException::class, 'Possible Terrapin Attack detected']
        ];

        foreach ($tests as $test) {
            list($packets, $class, $message) = $test;
            $ssh = new SSH2('localhost');
            self::setVar($ssh, 'bitmap', SSH2::MASK_CONNECTED);
            $domain = strtoupper(substr(PHP_OS, 0, 3)) == 'WIN' ? STREAM_PF_INET : STREAM_PF_UNIX;
            list($client, $server) = stream_socket_pair($domain, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
            foreach ($packets as $payload) {
                $padding = 8 - ((strlen($payload) + 5) % 8);
                $padding += $padding < 4 ? 8 : 0;
                fwrite($server, pack('NCa*', strlen($payload) + $padding + 1, $padding, $payload) . str_repeat("\0", $padding));
            }
            self::setVar($ssh, 'fsock', $client);
            self::setVar($ssh, 'curTimeout', 5);

            try {
                self::callFunc($ssh, 'key_exchange');
                $this->fail($class . ' should have been thrown');
            } catch (\Exception $e) {
                $this->assertInstanceOf($class, $e);
                $this->assertSame($message, $e->getMessage());
            }
            $this->assertSame([], self::getVar($ssh, 'kex_buffer'));
        }
    }

    public function testPacketsDuringKeyReexchange()
    {
        self::requireInternals(SSH2::class);

        $ssh = new SSH2('localhost');
        self::setVar($ssh, 'bitmap', SSH2::MASK_CONNECTED);
        self::setVar($ssh, 'session_id', 'session id');
        self::setVar($ssh, 'keyExchangeInProgress', true);
        $domain = strtoupper(substr(PHP_OS, 0, 3)) == 'WIN' ? STREAM_PF_INET : STREAM_PF_UNIX;
        list($client, $server) = stream_socket_pair($domain, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
        self::setVar($ssh, 'fsock', $client);
        self::setVar($ssh, 'curTimeout', 5);

        self::writePackets($server, [
            pack('CN', NET_SSH2_MSG_IGNORE, 0),
            pack('C2Na*N', NET_SSH2_MSG_DEBUG, 0, 5, 'debug', 0),
            pack('C', NET_SSH2_MSG_NEWKEYS),
            pack('CN2a*N', NET_SSH2_MSG_DISCONNECT, NET_SSH2_DISCONNECT_BY_APPLICATION, 3, 'bye', 0)
        ]);

        $this->assertSame(pack('C', NET_SSH2_MSG_NEWKEYS), self::callFunc($ssh, 'get_binary_packet'));
        try {
            self::callFunc($ssh, 'get_binary_packet');
            $this->fail('ConnectionClosedException should have been thrown');
        } catch (ConnectionClosedException $e) {
        }
        $this->assertSame(
            ['SSH_MSG_DEBUG: debug', "SSH_MSG_DISCONNECT: NET_SSH2_DISCONNECT_BY_APPLICATION\r\nbye"],
            $ssh->getErrors()
        );
    }

    public function testHostKeySignatureWithAnAlgorithmThatWasNotOffered()
    {
        self::requireInternals(SSH2::class);

        // the NET_SSH2_MSG_* constants are defined by the constructor
        new SSH2('localhost');

        $kexinit = pack('Ca*', NET_SSH2_MSG_KEXINIT, str_repeat("\0", 16));
        $lists = ['diffie-hellman-group14-sha256', 'rsa-sha2-256', 'aes128-ctr', 'aes128-ctr', 'hmac-sha2-256', 'hmac-sha2-256', 'none', 'none', '', ''];
        foreach ($lists as $list) {
            $kexinit .= pack('Na*', strlen($list), $list);
        }
        $kexinit .= "\0\0\0\0\0";

        $hostkey = pack('Na*', strlen('ssh-rsa'), 'ssh-rsa');
        $signature = pack('Na*Na*', strlen('ssh-rsa'), 'ssh-rsa', 0, '');
        $reply = pack('CNa*Na*Na*', NET_SSH2_MSG_KEXDH_REPLY, strlen($hostkey), $hostkey, 1, "\2", strlen($signature), $signature);

        $tests = [
            [['rsa-sha2-256'], false],
            // some servers sign with ssh-rsa even though rsa-sha2-256 was agreed on
            [['rsa-sha2-256', 'ssh-rsa'], true],
            [null, true]
        ];

        foreach ($tests as $test) {
            list($preferred, $valid) = $test;
            $ssh = new SSH2('localhost');
            if (isset($preferred)) {
                $ssh->setPreferredAlgorithms(['hostkey' => $preferred]);
            }
            self::setVar($ssh, 'bitmap', SSH2::MASK_CONNECTED);
            $domain = strtoupper(substr(PHP_OS, 0, 3)) == 'WIN' ? STREAM_PF_INET : STREAM_PF_UNIX;
            list($client, $server) = stream_socket_pair($domain, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
            foreach ([$kexinit, $reply] as $payload) {
                $padding = 8 - ((strlen($payload) + 5) % 8);
                $padding += $padding < 4 ? 8 : 0;
                fwrite($server, pack('NCa*', strlen($payload) + $padding + 1, $padding, $payload) . str_repeat("\0", $padding));
            }
            stream_socket_shutdown($server, STREAM_SHUT_WR);
            self::setVar($ssh, 'fsock', $client);
            self::setVar($ssh, 'curTimeout', 5);
            self::setVar($ssh, 'identifier', 'SSH-2.0-phpseclib');
            self::setVar($ssh, 'server_identifier', 'SSH-2.0-test');

            try {
                self::callFunc($ssh, 'key_exchange');
                $this->fail('An exception should have been thrown');
            } catch (\Exception $e) {
                $message = 'Server Host Key Algorithm Mismatch (ssh-rsa vs rsa-sha2-256)';
                if ($valid) {
                    $this->assertNotSame($message, $e->getMessage());
                } else {
                    $this->assertInstanceOf(\RuntimeException::class, $e);
                    $this->assertSame($message, $e->getMessage());
                }
            }
        }
    }

    public function testInvalidPublicDHValue()
    {
        self::requireInternals(SSH2::class);

        // the NET_SSH2_MSG_* constants are defined by the constructor
        new SSH2('localhost');

        $kexinit = pack('Ca*', NET_SSH2_MSG_KEXINIT, str_repeat("\0", 16));
        $lists = ['diffie-hellman-group14-sha1', 'ssh-rsa', 'aes128-ctr', 'aes128-ctr', 'hmac-sha1', 'hmac-sha1', 'none', 'none', '', ''];
        foreach ($lists as $list) {
            $kexinit .= pack('Na*', strlen($list), $list);
        }
        $kexinit .= "\0\0\0\0\0";

        // see https://www.rfc-editor.org/rfc/rfc3526#section-3
        $prime = new BigInteger(
            'FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74' .
            '020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437' .
            '4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED' .
            'EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05' .
            '98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB' .
            '9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B' .
            'E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718' .
            '3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF',
            16
        );
        $one = new BigInteger(1);

        $tests = [
            ['', false],
            ["\1", false],
            ["\xFF", false],
            [$prime->subtract($one)->toBytes(true), false],
            [$prime->toBytes(true), false],
            ["\2", true]
        ];

        foreach ($tests as $test) {
            list($f, $valid) = $test;
            $ssh = new SSH2('localhost');
            self::setVar($ssh, 'bitmap', SSH2::MASK_CONNECTED);
            $domain = strtoupper(substr(PHP_OS, 0, 3)) == 'WIN' ? STREAM_PF_INET : STREAM_PF_UNIX;
            list($client, $server) = stream_socket_pair($domain, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
            $hostkey = pack('Na*', strlen('ssh-rsa'), 'ssh-rsa');
            $signature = pack('Na*Na*', strlen('ssh-rsa'), 'ssh-rsa', 0, '');
            $reply = pack('CNa*Na*Na*', NET_SSH2_MSG_KEXDH_REPLY, strlen($hostkey), $hostkey, strlen($f), $f, strlen($signature), $signature);
            foreach ([$kexinit, $reply] as $payload) {
                $padding = 8 - ((strlen($payload) + 5) % 8);
                $padding += $padding < 4 ? 8 : 0;
                fwrite($server, pack('NCa*', strlen($payload) + $padding + 1, $padding, $payload) . str_repeat("\0", $padding));
            }
            self::setVar($ssh, 'fsock', $client);
            self::setVar($ssh, 'curTimeout', 5);

            try {
                self::callFunc($ssh, 'key_exchange');
                $this->fail('An exception should have been thrown');
            } catch (\Exception $e) {
                if ($valid) {
                    $this->assertNotSame('Invalid public DH value', $e->getMessage());
                } else {
                    $this->assertInstanceOf(\UnexpectedValueException::class, $e);
                    $this->assertSame('Invalid public DH value', $e->getMessage());
                }
            }
        }
    }
}

/**
 * Waits a tenth of a second at most for the server, for tests that wait for a timeout
 */
class ImpatientSSH2 extends SSH2
{
    protected function get_channel_packet($client_channel, $skip_extended = false)
    {
        $this->curTimeout = min($this->curTimeout, 0.1);
        return parent::get_channel_packet($client_channel, $skip_extended);
    }
}
