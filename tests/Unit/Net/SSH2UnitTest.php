<?php

/**
 * @author    Marc Scholten <marc@pedigital.de>
 * @copyright 2013-2026 Marc Scholten
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\Net;

use PHPUnit\Framework\Attributes\DataProvider;
use phpseclib4\Common\Functions\Strings;
use phpseclib4\Crypt\EC;
use phpseclib4\Crypt\TripleDES;
use phpseclib4\Exception\BadMethodCallException;
use phpseclib4\Exception\ConnectionClosedException;
use phpseclib4\Exception\InvalidArgumentException;
use phpseclib4\Exception\InvalidStateException;
use phpseclib4\Exception\NoSupportedAlgorithmsException;
use phpseclib4\Exception\ResourceLimitException;
use phpseclib4\Exception\TimeoutException;
use phpseclib4\Exception\UnexpectedSSHMessageException;
use phpseclib4\Exception\UnexpectedValueException;
use phpseclib4\Exception\UnsupportedValueException;
use phpseclib4\Math\BigInteger;
use phpseclib4\Net\SSH2;
use phpseclib4\Net\SSH2\DisconnectReason;
use phpseclib4\Net\SSH2\MessageType;
use phpseclib4\Tests\PhpseclibTestCase;

use function array_column;
use function array_fill;
use function array_fill_keys;
use function array_filter;
use function array_flip;
use function array_keys;
use function array_unique;
use function array_unshift;
use function array_values;
use function chr;
use function count;
use function debug_backtrace;
use function deflate_add;
use function deflate_init;
use function explode;
use function extension_loaded;
use function fclose;
use function fgets;
use function fopen;
use function function_exists;
use function fwrite;
use function hrtime;
use function ini_get;
use function ini_set;
use function max;
use function microtime;
use function min;
use function ord;
use function pack;
use function proc_close;
use function proc_open;
use function rewind;
use function str_repeat;
use function str_starts_with;
use function stream_context_get_options;
use function stream_socket_pair;
use function stream_socket_shutdown;
use function strlen;
use function strtoupper;
use function substr;
use function trim;

final class SSH2UnitTest extends PhpseclibTestCase
{
    /**
     * @return list<array{list<string>, list<string>, string}>
     */
    public static function formatLogDataProvider(): array
    {
        return [
            [
                ['hello world'],
                ['<--'],
                "<--\r\n00000000  68:65:6c:6c:6f:20:77:6f:72:6c:64                 hello world\r\n\r\n",
            ],
            [
                ['hello', 'world'],
                ['<--', '<--'],
                "<--\r\n00000000  68:65:6c:6c:6f                                   hello\r\n\r\n" .
                "<--\r\n00000000  77:6f:72:6c:64                                   world\r\n\r\n",
            ],
        ];
    }

    /**
     * Verify that MASK_* constants remain distinct
     */
    public function testBitmapMasks(): void
    {
        self::requireInternals(SSH2::class);

        $reflection = new \ReflectionClass(SSH2::class);
        $masks = array_filter($reflection->getConstants(), static fn (string $k): bool => str_starts_with($k, 'MASK_'), ARRAY_FILTER_USE_KEY);
        $bitmap = 0;
        foreach ($masks as $mask => $bit) {
            $this->assertSame(0, $bitmap & $bit, "Got unexpected mask {$mask}");
            $bitmap |= $bit;
            $this->assertEquals($bit, $bitmap & $bit, "Absent expected mask {$mask}");
        }
    }

    /**
     * @param list<string> $message_log
     * @param list<string> $message_number_log
     */
    #[DataProvider('formatLogDataProvider')]
    public function testFormatLog(array $message_log, array $message_number_log, string $expected): void
    {
        self::requireInternals(SSH2::class);

        $ssh = new SSH2('localhost');

        $result = self::callFunc($ssh, 'format_log', [$message_log, $message_number_log]);
        $this->assertEquals($expected, $result);
    }

    public function testTripleDESCTRUsesCTRMode(): void
    {
        $cipher = self::callFunc(new SSH2('localhost'), 'encryption_algorithm_to_crypt_instance', ['3des-ctr']);

        $this->assertInstanceOf(TripleDES::class, $cipher);
        $this->assertSame('ctr', $cipher->getMode());
    }

    public function testGenerateIdentifier(): void
    {
        self::requireInternals(SSH2::class);

        $identifier = self::callFunc(new SSH2('localhost'), 'generate_identifier');
        $this->assertStringStartsWith('SSH-2.0-phpseclib_4.0', $identifier);

        if (function_exists('sodium_crypto_sign_keypair')) {
            $this->assertStringContainsString('libsodium', $identifier);
        }

        if (extension_loaded('openssl')) {
            $this->assertStringContainsString('openssl', $identifier);
        } else {
            $this->assertStringNotContainsString('openssl', $identifier);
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

    public function testGetExitStatusIfNotConnected(): void
    {
        $ssh = new SSH2('localhost');

        $this->assertNull($ssh->getExitStatus());
    }

    public function testPTYIDefaultValue(): void
    {
        $ssh = new SSH2('localhost');
        $this->assertFalse($ssh->isPTYEnabled());
    }

    public function testEnablePTY(): void
    {
        $ssh = new SSH2('localhost');

        $ssh->enablePTY();
        $this->assertTrue($ssh->isPTYEnabled());

        $ssh->disablePTY();
        $this->assertFalse($ssh->isPTYEnabled());
    }

    public function testQuietModeDefaultValue(): void
    {
        $ssh = new SSH2('localhost');

        $this->assertFalse($ssh->isQuietModeEnabled());
    }

    public function testEnableQuietMode(): void
    {
        $ssh = new SSH2('localhost');

        $ssh->enableQuietMode();
        $this->assertTrue($ssh->isQuietModeEnabled());

        $ssh->disableQuietMode();
        $this->assertFalse($ssh->isQuietModeEnabled());
    }

    public function testGetConnectionByResourceId(): void
    {
        $ssh = new SSH2('localhost');
        $this->assertSame($ssh, SSH2::getConnectionByResourceId($ssh->getResourceId()));
    }

    public function testKeyboardInteractiveLoginRetainsIncompleteCachedRequest(): void
    {
        $ssh = new SSH2('unused');
        self::setVar($ssh, 'bitmap', SSH2::MASK_CONSTRUCTOR | SSH2::MASK_LOGIN_REQ);
        self::setVar($ssh, 'server_identifier', 'SSH-2.0-test');

        $request = Strings::packSSH2('Cs3N', MessageType::USERAUTH_INFO_REQUEST, '', '', '', 2)
            . Strings::packSSH2('sC', 'First prompt: ', 0)
            . Strings::packSSH2('sC', 'Second prompt: ', 0);
        self::setVar($ssh, 'last_interactive_response', $request);

        $this->assertFalse($ssh->login('user', []));
        $this->assertSame($request, self::getVar($ssh, 'last_interactive_response'));

        $this->assertFalse($ssh->login('user', ['First prompt: ' => 'first answer']));
        $this->assertSame($request, self::getVar($ssh, 'last_interactive_response'));
    }

    public function testKeyboardInteractiveLoginConsumesCachedRequestForAllPrompts(): void
    {
        $ssh = $this->getMockBuilder(SSH2::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['__destruct', 'send_binary_packet'])
            ->getMock();
        self::setVar($ssh, 'bitmap', SSH2::MASK_CONSTRUCTOR | SSH2::MASK_LOGIN_REQ);
        self::setVar($ssh, 'server_identifier', 'SSH-2.0-test');

        $request = Strings::packSSH2('Cs3N', MessageType::USERAUTH_INFO_REQUEST, '', '', '', 2)
            . Strings::packSSH2('sC', 'First prompt: ', 0)
            . Strings::packSSH2('sC', 'Second prompt: ', 0);
        self::setVar($ssh, 'last_interactive_response', $request);

        $sent = [];
        $ssh->expects($this->once())
            ->method('send_binary_packet')
            ->willReturnCallback(static function (string $data) use (&$sent): void {
                $sent[] = $data;
            });

        $receivedNextPacket = false;
        try {
            $ssh->login('user', [
                'First prompt: ' => 'first answer',
                'Second prompt: ' => 'second answer',
            ]);
        } catch (InvalidArgumentException $e) {
            $receivedNextPacket = true;
            $this->assertSame('fsock is not a resource.', $e->getMessage());
        }

        $this->assertTrue($receivedNextPacket, 'Processing a complete response should wait for the server reply');
        $this->assertSame([
            pack('CN', MessageType::USERAUTH_INFO_RESPONSE, 2)
                . Strings::packSSH2('s', 'first answer')
                . Strings::packSSH2('s', 'second answer'),
        ], $sent);
        $this->assertSame('', self::getVar($ssh, 'last_interactive_response'));
    }

    /**
     * @param string[] $payloads the packets the server sends once the client has asked for the ssh-userauth service
     * @return resource the server's end of the connection
     */
    private function connectForLogin(SSH2 $ssh, array $payloads)
    {
        self::requireInternals(SSH2::class);

        self::setVar($ssh, 'bitmap', SSH2::MASK_CONSTRUCTOR | SSH2::MASK_CONNECTED);
        $domain = strtoupper(substr(PHP_OS, 0, 3)) === 'WIN' ? STREAM_PF_INET : STREAM_PF_UNIX;
        [$client, $server] = stream_socket_pair($domain, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
        array_unshift($payloads, Strings::packSSH2('Cs', MessageType::SERVICE_ACCEPT, 'ssh-userauth'));
        self::writePackets($server, $payloads);
        self::setVar($ssh, 'fsock', $client);
        self::setVar($ssh, 'curTimeout', 5);

        return $server;
    }

    public function testKeyboardInteractiveRequestsDontGrowCallStack(): void
    {
        $failure = Strings::packSSH2('CLb', MessageType::USERAUTH_FAILURE, ['keyboard-interactive'], false);
        // a request that has no prompts is answered without anything being needed from the caller
        $request = Strings::packSSH2('Cs3N', MessageType::USERAUTH_INFO_REQUEST, '', '', '', 0);
        $success = pack('C', MessageType::USERAUTH_SUCCESS);

        $ssh = $this->getMockBuilder(SSH2::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['__destruct', 'send_binary_packet'])
            ->getMock();
        $depths = [];
        $ssh->expects($this->atLeastOnce())
            ->method('send_binary_packet')
            ->willReturnCallback(static function (string $data) use (&$depths): void {
                if (ord($data[0]) === MessageType::USERAUTH_INFO_RESPONSE) {
                    $depths[] = count(debug_backtrace());
                }
            });
        $server = $this->connectForLogin($ssh, [$failure, ...array_fill(0, 20, $request), $success]);

        $this->assertTrue($ssh->login('user', ['Password' => 'password']));
        $this->assertCount(20, $depths);
        // if every request that's answered added to the call stack each response would be sent from one call deeper
        $this->assertSame(min($depths), max($depths));
        fclose($server);
    }

    public function testTooManyKeyboardInteractiveRequests(): void
    {
        // the server refuses the password and has the client use keyboard-interactive authentication instead
        $failure = Strings::packSSH2('CLb', MessageType::USERAUTH_FAILURE, ['keyboard-interactive'], false);
        $request = Strings::packSSH2('Cs3N', MessageType::USERAUTH_INFO_REQUEST, '', '', '', 0);
        $success = pack('C', MessageType::USERAUTH_SUCCESS);

        $ssh = new SSH2('localhost');
        $server = $this->connectForLogin($ssh, [$failure, $failure, ...array_fill(0, 32, $request), $success]);
        $this->assertTrue($ssh->login('user', 'password'));
        fclose($server);

        $ssh = new SSH2('localhost');
        $server = $this->connectForLogin($ssh, [$failure, $failure, ...array_fill(0, 33, $request), $success]);
        try {
            $ssh->login('user', 'password');
            $this->fail('ResourceLimitException should have been thrown');
        } catch (ResourceLimitException $e) {
            $this->assertSame('Too many keyboard-interactive requests', $e->getMessage());
        }
        $this->assertFalse($ssh->isConnected());
        fclose($server);
    }

    public function testReadUnauthenticated(): void
    {
        $this->expectException(InvalidStateException::class);
        $this->expectExceptionMessage('Operation disallowed prior to login()');

        $ssh = new SSH2('localhost');

        $ssh->read();
    }

    public function testWriteUnauthenticated(): void
    {
        $this->expectException(InvalidStateException::class);
        $this->expectExceptionMessage('Operation disallowed prior to login()');

        $ssh = new SSH2('localhost');

        $ssh->write('');
    }

    public function testWriteOpensShell(): void
    {
        self::requireInternals(SSH2::class);

        $ssh = $this->getMockBuilder(SSH2::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['__destruct', 'isAuthenticated', 'openShell', 'send_channel_packet'])
            ->getMock();
        $ssh->expects($this->once())
            ->method('isAuthenticated')
            ->willReturn(true);
        $ssh->expects($this->once())
            ->method('openShell');
        $ssh->expects($this->once())
            ->method('send_channel_packet')
            ->with(SSH2::CHANNEL_SHELL, 'hello');

        $ssh->write('hello');
    }

    public function testOpenShellWhenOpen(): void
    {
        $ssh = new SSH2('localhost');

        $this->expectException(InvalidStateException::class);
        $this->expectExceptionMessage('Operation disallowed prior to login()');

        $ssh->openShell();
    }

    public function testGetTimeout(): void
    {
        $ssh = new SSH2('localhost');
        $this->assertSame(10, $ssh->getTimeout());
        $ssh->setTimeout(0);
        $this->assertSame(0, $ssh->getTimeout());
        $ssh->setTimeout(20);
        $this->assertSame(20, $ssh->getTimeout());
    }

    public function testTimeoutCountdownEndingOnZero(): void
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

    public function testChannelDataForUnopenedChannel(): void
    {
        self::requireInternals(SSH2::class);

        $ssh = new SSH2('localhost');
        self::setVar($ssh, 'bitmap', SSH2::MASK_CONNECTED | SSH2::MASK_LOGIN);
        // SSH_MSG_CHANNEL_DATA for the agent forwarding channel, which was never opened
        $payload = pack('CNNa*', MessageType::CHANNEL_DATA, SSH2::CHANNEL_AGENT_FORWARD, 1, "\x13");
        $padding = 8 - ((strlen($payload) + 5) % 8);
        $padding += $padding < 4 ? 8 : 0;
        $domain = strtoupper(substr(PHP_OS, 0, 3)) === 'WIN' ? STREAM_PF_INET : STREAM_PF_UNIX;
        [$client, $server] = stream_socket_pair($domain, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
        fwrite($server, pack('NCa*', strlen($payload) + $padding + 1, $padding, $payload) . str_repeat("\0", $padding));
        self::setVar($ssh, 'fsock', $client);
        self::setVar($ssh, 'curTimeout', 5);

        try {
            self::callFunc($ssh, 'get_channel_packet', [SSH2::CHANNEL_EXEC]);
            $this->fail('An exception should have been thrown');
        } catch (UnexpectedSSHMessageException) {
        }
        $this->assertFalse($ssh->isConnected());
    }

    public function testChannelOpenTimeout(): void
    {
        self::requireInternals(SSH2::class);

        $ssh = new SSH2('localhost');
        self::setVar($ssh, 'bitmap', SSH2::MASK_CONNECTED | SSH2::MASK_LOGIN);
        // the server never responds to the channel open
        $domain = strtoupper(substr(PHP_OS, 0, 3)) === 'WIN' ? STREAM_PF_INET : STREAM_PF_UNIX;
        [$client, $server] = stream_socket_pair($domain, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
        self::setVar($ssh, 'fsock', $client);
        $ssh->setTimeout(1);

        $this->expectException(TimeoutException::class);
        $ssh->exec('id');
    }

    public function testChannelDataBeforeRequestReply(): void
    {
        $confirmation = pack('CN4', MessageType::CHANNEL_OPEN_CONFIRMATION, SSH2::CHANNEL_EXEC, 0, 0x7FFFFFFF, 0x4000);
        $success = pack('CN', MessageType::CHANNEL_SUCCESS, SSH2::CHANNEL_EXEC);
        $eof = pack('CN', MessageType::CHANNEL_EOF, SSH2::CHANNEL_EXEC);
        $close = pack('CN', MessageType::CHANNEL_CLOSE, SSH2::CHANNEL_EXEC);
        // for a channel that was never opened, which makes phpseclib throw an exception
        $unopened = pack('CN', MessageType::CHANNEL_EOF, SSH2::CHANNEL_SHELL);
        $data = [];
        foreach (['a', 'b', 'c'] as $output) {
            $data[] = Strings::packSSH2('CNs', MessageType::CHANNEL_DATA, SSH2::CHANNEL_EXEC, $output);
        }

        // output that the server sends before it replies to the exec request is returned ahead of what it sends after.
        // packets in the buffer are processed the same way that packets read from the socket are
        [$ssh, $server] = $this->createLoggedInSSH();
        self::setVar($ssh, 'kex_buffer', [$confirmation, $data[0], $data[1], $success, $data[2], $eof, $close]);
        $this->assertSame('abc', $ssh->exec('id'));

        // the server can send as much as it likes before its reply. if every packet added to the call stack the trace
        // would be over 1000 calls deep
        self::setVar($ssh, 'kex_buffer', [$confirmation, ...array_fill(0, 1000, $data[0]), $unopened]);
        try {
            $ssh->exec('id');
            $this->fail('UnexpectedSSHMessageException should have been thrown');
        } catch (UnexpectedSSHMessageException $e) {
            $this->assertLessThan(1000, count($e->getTrace()));
        }
        $this->assertFalse($ssh->isConnected());
    }

    public function testPacketsForClosingChannelDontGrowCallStack(): void
    {
        $confirmation = pack('CN4', MessageType::CHANNEL_OPEN_CONFIRMATION, SSH2::CHANNEL_EXEC, 0, 0x7FFFFFFF, 0x4000);
        $success = pack('CN', MessageType::CHANNEL_SUCCESS, SSH2::CHANNEL_EXEC);
        $data = Strings::packSSH2('CNs', MessageType::CHANNEL_DATA, SSH2::CHANNEL_EXEC, 'a');
        // for a channel that was never opened, which makes phpseclib throw an exception
        $unopened = pack('CN', MessageType::CHANNEL_EOF, SSH2::CHANNEL_SHELL);

        // the callback stops exec() at the first packet, so phpseclib closes the channel and waits for the server to do
        // the same, discarding what the server sends for the channel until then. if every packet added to the call
        // stack the trace would be over 1000 calls deep
        [$ssh, $server] = $this->createLoggedInSSH();
        self::setVar($ssh, 'kex_buffer', [$confirmation, $success, ...array_fill(0, 1001, $data), $unopened]);
        try {
            $ssh->exec('id', static fn (): bool => true);
            $this->fail('UnexpectedSSHMessageException should have been thrown');
        } catch (UnexpectedSSHMessageException $e) {
            $this->assertLessThan(1000, count($e->getTrace()));
        }
        $this->assertFalse($ssh->isConnected());
    }

    /**
     * @return array{SSH2, resource} an SSH2 object as it is after login(), and the server's end of its connection
     */
    private function createLoggedInSSH(): array
    {
        self::requireInternals(SSH2::class);

        $ssh = new SSH2('localhost');
        self::setVar($ssh, 'bitmap', SSH2::MASK_CONNECTED | SSH2::MASK_LOGIN);
        $domain = strtoupper(substr(PHP_OS, 0, 3)) === 'WIN' ? STREAM_PF_INET : STREAM_PF_UNIX;
        [$client, $server] = stream_socket_pair($domain, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
        self::setVar($ssh, 'fsock', $client);

        return [$ssh, $server];
    }

    public function testPacketsAfterChannelCloseTimesOut(): void
    {
        [$ssh, $server] = $this->createSSHWithOpenChannels();

        // the server doesn't answer the exec channel's close before close_channel() stops waiting for it
        self::callFunc($ssh, 'close_channel', [SSH2::CHANNEL_EXEC]);

        // what it sent up to its own close of the exec channel arrives while the shell channel closes
        self::writePackets($server, [
            pack('CNNa*', MessageType::CHANNEL_DATA, SSH2::CHANNEL_EXEC, 2, 'id'),
            pack('CN', MessageType::CHANNEL_EOF, SSH2::CHANNEL_EXEC),
            pack('CN', MessageType::CHANNEL_CLOSE, SSH2::CHANNEL_EXEC),
            pack('CN', MessageType::CHANNEL_CLOSE, SSH2::CHANNEL_SHELL),
        ]);
        self::callFunc($ssh, 'close_channel', [SSH2::CHANNEL_SHELL]);

        $this->assertTrue($ssh->isConnected());
        $this->assertSame(0, $ssh->getOpenChannelCount());
    }

    public function testReopenChannelAfterCloseTimesOut(): void
    {
        [$ssh, $server] = $this->createSSHWithOpenChannels();

        self::callFunc($ssh, 'close_channel', [SSH2::CHANNEL_EXEC]);

        self::writePackets($server, [
            pack('CN4', MessageType::CHANNEL_OPEN_CONFIRMATION, SSH2::CHANNEL_EXEC, 2, 0x7FFFFFFF, 0x4000),
        ]);
        self::setVar($ssh, 'curTimeout', 5);
        $this->assertTrue(self::callFunc($ssh, 'open_channel', [SSH2::CHANNEL_EXEC]));
    }

    /**
     * @return array{SSH2, resource} an SSH2 object with open exec and shell channels, and the server's end of its connection
     */
    private function createSSHWithOpenChannels(): array
    {
        self::requireInternals(SSH2::class);

        $ssh = new class ('localhost') extends SSH2 {
            protected function get_channel_packet(int $client_channel, bool $skip_extended = false): string|bool
            {
                // the tests wait for this to time out, so don't let them wait long
                $this->curTimeout = min($this->curTimeout, 0.1);
                return parent::get_channel_packet($client_channel, $skip_extended);
            }
        };
        self::setVar($ssh, 'bitmap', SSH2::MASK_CONNECTED | SSH2::MASK_LOGIN | SSH2::MASK_SHELL);
        $channels = [SSH2::CHANNEL_EXEC, SSH2::CHANNEL_SHELL];
        self::setVar($ssh, 'channel_status', array_fill_keys($channels, MessageType::CHANNEL_DATA));
        self::setVar($ssh, 'server_channels', array_flip($channels));
        self::setVar($ssh, 'window_size_server_to_client', array_fill_keys($channels, 0x7FFFFFFF));
        self::setVar($ssh, 'channelCount', count($channels));
        self::setVar($ssh, 'errorOnMultipleChannels', false);
        $domain = strtoupper(substr(PHP_OS, 0, 3)) === 'WIN' ? STREAM_PF_INET : STREAM_PF_UNIX;
        [$client, $server] = stream_socket_pair($domain, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
        self::setVar($ssh, 'fsock', $client);

        return [$ssh, $server];
    }

    public function testGetStreamTimeout(): void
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
        self::setVar($ssh, 'last_packet', hrtime(true));
        [$sec, ] = self::callFunc($ssh, 'get_stream_timeout');
        $this->assertGreaterThanOrEqual(1, $sec);
        $this->assertLessThanOrEqual(2, $sec);

        // smaller curTimeout, keepAlive
        $ssh = new SSH2('localhost');
        $ssh->setTimeout(1);
        $ssh->setKeepAlive(2);
        self::setVar($ssh, 'last_packet', hrtime(true));
        $this->assertEquals([1, 0], self::callFunc($ssh, 'get_stream_timeout'));

        // curTimeout, smaller keepAlive
        $ssh = new SSH2('localhost');
        $ssh->setTimeout(5);
        $ssh->setKeepAlive(2);
        self::setVar($ssh, 'last_packet', hrtime(true));
        [$sec, ] = self::callFunc($ssh, 'get_stream_timeout');
        $this->assertGreaterThanOrEqual(1, $sec);
        $this->assertLessThanOrEqual(2, $sec);

        // no curTimeout, keepAlive, no last_packet
        $ssh = new SSH2('localhost');
        $ssh->setKeepAlive(2);
        $this->assertEquals([0, 0], self::callFunc($ssh, 'get_stream_timeout'));

        // no curTimeout, keepAlive, last_packet exceeds keepAlive
        $ssh = new SSH2('localhost');
        $ssh->setKeepAlive(2);
        self::setVar($ssh, 'last_packet', hrtime(true) - 2 * 1e9);
        $this->assertEquals([0, 0], self::callFunc($ssh, 'get_stream_timeout'));
    }

    public function testSendChannelPacketNoBufferedData(): void
    {
        self::requireInternals(SSH2::class);

        $ssh = $this->getMockBuilder(SSH2::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['get_channel_packet', 'send_binary_packet'])
            ->getMock();
        $ssh->expects($this->once())
            ->method('get_channel_packet')
            ->with(-1)
            ->willReturnCallback(static function () use ($ssh): bool {
                self::setVar($ssh, 'window_size_client_to_server', [1 => 0x7FFFFFFF]);
                return true;
            });
        $ssh->expects($this->once())
            ->method('send_binary_packet')
            ->with(Strings::packSSH2('CNs', SSH2\MessageType::CHANNEL_DATA, 1, 'hello world'));
        self::setVar($ssh, 'server_channels', [1 => 1]);
        self::setVar($ssh, 'packet_size_client_to_server', [1 => 0x7FFFFFFF]);
        self::setVar($ssh, 'window_size_client_to_server', [1 => 0]);
        self::setVar($ssh, 'window_size_server_to_client', [1 => 0x7FFFFFFF]);

        self::callFunc($ssh, 'send_channel_packet', [1, 'hello world']);
        $this->assertEmpty(self::getVar($ssh, 'channel_buffers_write'));
    }

    public function testSendChannelPacketBufferedData(): void
    {
        self::requireInternals(SSH2::class);

        $ssh = $this->getMockBuilder(SSH2::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['get_channel_packet', 'send_binary_packet'])
            ->getMock();
        $ssh->expects($this->once())
            ->method('get_channel_packet')
            ->with(-1)
            ->willReturnCallback(static function () use ($ssh): bool {
                self::setVar($ssh, 'window_size_client_to_server', [1 => 0x7FFFFFFF]);
                return true;
            });
        $ssh->expects($this->once())
            ->method('send_binary_packet')
            ->with(Strings::packSSH2('CNs', SSH2\MessageType::CHANNEL_DATA, 1, ' world'));
        self::setVar($ssh, 'channel_buffers_write', [1 => 'hello']);
        self::setVar($ssh, 'server_channels', [1 => 1]);
        self::setVar($ssh, 'packet_size_client_to_server', [1 => 0x7FFFFFFF]);
        self::setVar($ssh, 'window_size_client_to_server', [1 => 0]);
        self::setVar($ssh, 'window_size_server_to_client', [1 => 0x7FFFFFFF]);

        self::callFunc($ssh, 'send_channel_packet', [1, 'hello world']);
        $this->assertEmpty(self::getVar($ssh, 'channel_buffers_write'));
    }

    public function testSendChannelPacketTimeout(): void
    {
        self::requireInternals(SSH2::class);

        $this->expectException(TimeoutException::class);
        $this->expectExceptionMessage('Timed out waiting for server');

        $ssh = $this->getMockBuilder(SSH2::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['get_channel_packet', 'send_binary_packet'])
            ->getMock();
        $ssh->expects($this->once())
            ->method('get_channel_packet')
            ->with(-1)
            ->willReturnCallback(static function () use ($ssh): bool {
                self::setVar($ssh, 'is_timeout', true);
                return true;
            });
        $ssh->expects($this->once())
            ->method('send_binary_packet')
            ->with(Strings::packSSH2('CNs', SSH2\MessageType::CHANNEL_DATA, 1, 'hello'));
        self::setVar($ssh, 'server_channels', [1 => 1]);
        self::setVar($ssh, 'packet_size_client_to_server', [1 => 0x7FFFFFFF]);
        self::setVar($ssh, 'window_size_client_to_server', [1 => 5]);
        self::setVar($ssh, 'window_size_server_to_client', [1 => 0x7FFFFFFF]);

        self::callFunc($ssh, 'send_channel_packet', [1, 'hello world']);
        $this->assertEquals([1 => 'hello'], self::getVar($ssh, 'channel_buffers_write'));
    }

    public function testSendChannelPacketNoWindowAdjustment(): void
    {
        self::requireInternals(SSH2::class);

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Data window was not adjusted');

        $ssh = $this->getMockBuilder(SSH2::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['get_channel_packet', 'send_binary_packet'])
            ->getMock();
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

    public function testDisconnectHelper(): void
    {
        self::requireInternals(SSH2::class);

        $ssh = $this->getMockBuilder(SSH2::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['__destruct', 'isConnected', 'send_binary_packet'])
            ->getMock();
        $ssh->expects($this->once())
            ->method('isConnected')
            ->willReturn(true);
        $ssh->expects($this->once())
            ->method('send_binary_packet')
            ->willReturnCallback(static function () use ($ssh): never {
                self::callFunc($ssh, 'disconnect_helper', [1]);
                throw new \Exception('catch me');
            });

        $this->assertEquals(0, self::getVar($ssh, 'bitmap'));
        self::callFunc($ssh, 'disconnect_helper', [1]);
        $this->assertEquals(0, self::getVar($ssh, 'bitmap'));
    }

    public function testDecompressedPacketSize(): void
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
            $domain = strtoupper(substr(PHP_OS, 0, 3)) === 'WIN' ? STREAM_PF_INET : STREAM_PF_UNIX;
            [$client, $server] = stream_socket_pair($domain, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
            fwrite($server, pack('NCa*', strlen($payload) + $padding + 1, $padding, $payload) . str_repeat("\0", $padding));
            self::setVar($ssh, 'fsock', $client);
            self::setVar($ssh, 'curTimeout', 5);

            if ($expected) {
                $this->assertSame(chr(200) . str_repeat('A', $length - 1), self::callFunc($ssh, 'get_binary_packet'));
            } else {
                try {
                    self::callFunc($ssh, 'get_binary_packet');
                    $this->fail('ResourceLimitException should have been thrown');
                } catch (ResourceLimitException $e) {
                    $this->assertSame('Decompressed packet is too large', $e->getMessage());
                }
                $this->assertFalse($ssh->isConnected());
            }
        }
    }

    public function testCorruptCompressedPacket(): void
    {
        if (!function_exists('inflate_init')) {
            self::markTestSkipped('zlib is not available');
        }
        self::requireInternals(SSH2::class);

        $ssh = new SSH2('localhost');
        self::setVar($ssh, 'bitmap', SSH2::MASK_CONNECTED);
        self::setVar($ssh, 'decompress', SSH2::NET_SSH2_COMPRESSION_ZLIB);
        self::setVar($ssh, 'regenerate_decompression_context', true);

        // a valid zlib header followed by a DEFLATE block with an invalid block type
        $payload = "\x78\x9C\xFF\xFF\xFF\xFF";
        // at least 4 bytes of padding are needed and, with this payload, that's 5 bytes
        $padding = 8 - ((strlen($payload) + 5) % 8);
        $domain = strtoupper(substr(PHP_OS, 0, 3)) === 'WIN' ? STREAM_PF_INET : STREAM_PF_UNIX;
        [$client, $server] = stream_socket_pair($domain, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
        fwrite($server, pack('NCa*', strlen($payload) + $padding + 1, $padding, $payload) . str_repeat("\0", $padding));
        self::setVar($ssh, 'fsock', $client);
        self::setVar($ssh, 'curTimeout', 5);

        try {
            self::callFunc($ssh, 'get_binary_packet');
            $this->fail('UnexpectedValueException should have been thrown');
        } catch (UnexpectedValueException $e) {
            $this->assertSame('Unable to decompress packet', $e->getMessage());
        }
        $this->assertFalse($ssh->isConnected());
    }

    public function testChannelCloseForActiveChannel(): void
    {
        $ssh = $this->getMockBuilder(SSH2::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['__destruct', 'send_binary_packet'])
            ->getMock();
        $ssh->expects($this->once())->method('send_binary_packet');
        self::setVar($ssh, 'fsock', fopen('php://temp', 'r+'));
        self::setVar($ssh, 'keyExchangeInProgress', false);
        self::setVar($ssh, 'kex_buffer', [pack('CN', MessageType::CHANNEL_CLOSE, 1)]);
        self::setVar($ssh, 'channel_status', [1 => MessageType::CHANNEL_DATA]);
        self::setVar($ssh, 'window_size_server_to_client', [1 => 1024]);
        self::setVar($ssh, 'server_channels', [1 => 77]);
        self::setVar($ssh, 'channelCount', 1);

        $this->assertTrue(self::callFunc($ssh, 'get_channel_packet', [1]));
        $this->assertSame([], self::getVar($ssh, 'channel_status'));
        $this->assertSame(0, self::getVar($ssh, 'channelCount'));
    }

    public function testChannelCloseForAlreadyClosingChannel(): void
    {
        $ssh = $this->getMockBuilder(SSH2::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['__destruct', 'send_binary_packet'])
            ->getMock();
        $ssh->expects($this->never())->method('send_binary_packet');
        self::setVar($ssh, 'fsock', fopen('php://temp', 'r+'));
        self::setVar($ssh, 'keyExchangeInProgress', false);
        self::setVar($ssh, 'kex_buffer', [pack('CN', MessageType::CHANNEL_CLOSE, 1)]);
        self::setVar($ssh, 'channel_status', [1 => MessageType::CHANNEL_CLOSE]);
        self::setVar($ssh, 'window_size_server_to_client', [1 => 1024]);
        self::setVar($ssh, 'server_channels', [1 => 77]);
        self::setVar($ssh, 'channelCount', 1);

        $this->assertTrue(self::callFunc($ssh, 'get_channel_packet', [1]));
        $this->assertSame([], self::getVar($ssh, 'channel_status'));
        $this->assertSame(1, self::getVar($ssh, 'channelCount'));
    }

    public function testResourceIdIdentifiesTheConnection(): void
    {
        $first = new SSH2('localhost');
        $second = new SSH2('localhost');

        $this->assertMatchesRegularExpression('/^\{[0-9a-f]{32}\}$/', $first->getResourceId());
        $this->assertNotSame($first->getResourceId(), $second->getResourceId());
    }

    public function testConnectionSendsSmallPacketsRightAway(): void
    {
        self::requireInternals(SSH2::class);

        $server = proc_open([PHP_BINARY, '-r', <<<'PHP'
            $server = stream_socket_server('tcp://127.0.0.1:0');
            echo stream_socket_get_name($server, false), "\n";
            $client = stream_socket_accept($server);
            fwrite($client, "SSH-1.5-test\r\n");
            fgets(STDIN);
            PHP], [['pipe', 'r'], ['pipe', 'w']], $pipes);
        [$host, $port] = explode(':', trim(fgets($pipes[1])));

        $ssh = new SSH2($host, (int) $port);
        try {
            $ssh->login('username');
            $this->fail('Expected SSH 1.5 to be refused');
        } catch (UnsupportedValueException) {
        } finally {
            fclose($pipes[0]);
            proc_close($server);
        }

        $this->assertTrue(stream_context_get_options(self::getVar($ssh, 'fsock'))['socket']['tcp_nodelay'] ?? false);
    }

    public function testLotsOfLinesBeforeIdentificationString(): void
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
            $this->fail('UnsupportedValueException should have been thrown');
        } catch (UnsupportedValueException $e) {
            // the identification string was found and its version was extracted
            $this->assertSame('Cannot connect to SSH 1.5 servers', $e->getMessage());
        } finally {
            if ($jit !== false) {
                ini_set('pcre.jit', $jit);
            }
        }
        $this->assertLessThan(3, microtime(true) - $start);
    }

    public function testTooMuchDataBeforeIdentificationString(): void
    {
        // too many lines and too long of a line
        $tests = [
            str_repeat("x\r\n", 2 * 1024) . "SSH-1.5-test\r\nmore data\r\n",
            str_repeat('x', 2 * 8192),
        ];
        foreach ($tests as $data) {
            $fsock = fopen('php://temp', 'w+');
            fwrite($fsock, $data);
            rewind($fsock);

            $ssh = new SSH2($fsock);
            $ssh->setTimeout(0);
            try {
                $ssh->getServerIdentification();
                $this->fail('ResourceLimitException should have been thrown');
            } catch (ResourceLimitException $e) {
                $this->assertSame('Too much data received before the SSH identification string', $e->getMessage());
            }
        }
    }

    public function testLineEndingsBeforeIdentificationString(): void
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
                $this->fail('UnsupportedValueException should have been thrown');
            } catch (UnsupportedValueException) {
            }
            // the other lines aren't a part of the identification string
            $this->assertSame('SSH-1.5-test', self::getVar($ssh, 'server_identifier'));
        }
    }

    public function testPacketsBeforeInitialKEXINIT(): void
    {
        self::requireInternals(SSH2::class);

        $kexinit = pack('Ca*', MessageType::KEXINIT, str_repeat("\0", 16));
        $strict_kexinit = $kexinit . pack('Na*', strlen('kex-strict-s-v00@openssh.com'), 'kex-strict-s-v00@openssh.com');
        $kexinit .= pack('Na*', strlen('unsupported'), 'unsupported');
        for ($i = 0; $i < 9; $i++) {
            $kexinit .= pack('N', 0);
            $strict_kexinit .= pack('N', 0);
        }
        $kexinit .= "\0\0\0\0\0";
        $strict_kexinit .= "\0\0\0\0\0";

        $ignore = pack('CN', MessageType::IGNORE, 0);
        $accept = pack('CNa*', MessageType::SERVICE_ACCEPT, strlen('ssh-userauth'), 'ssh-userauth');

        $tests = [
            // anything but SSH_MSG_IGNORE, SSH_MSG_DEBUG or SSH_MSG_UNIMPLEMENTED should end the key exchange
            [[$accept, $kexinit], UnexpectedSSHMessageException::class, 'Expected SSH_MSG_KEXINIT'],
            // SSH_MSG_IGNORE should be skipped (the key exchange then fails due to there being no common algorithms)
            [[$ignore, $kexinit], NoSupportedAlgorithmsException::class, 'No compatible server to client encryption algorithms found'],
            // when strict key exchange is in effect SSH_MSG_KEXINIT should be the first packet
            [[$ignore, $strict_kexinit], UnexpectedValueException::class, 'Possible Terrapin Attack detected'],
        ];

        foreach ($tests as [$packets, $class, $message]) {
            $ssh = new SSH2('localhost');
            self::setVar($ssh, 'bitmap', SSH2::MASK_CONNECTED);
            $domain = strtoupper(substr(PHP_OS, 0, 3)) === 'WIN' ? STREAM_PF_INET : STREAM_PF_UNIX;
            [$client, $server] = stream_socket_pair($domain, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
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

    public function testPacketsDuringKeyReexchange(): void
    {
        self::requireInternals(SSH2::class);

        $ssh = new SSH2('localhost');
        self::setVar($ssh, 'bitmap', SSH2::MASK_CONNECTED);
        self::setVar($ssh, 'session_id', 'session id');
        self::setVar($ssh, 'keyExchangeInProgress', true);
        $domain = strtoupper(substr(PHP_OS, 0, 3)) === 'WIN' ? STREAM_PF_INET : STREAM_PF_UNIX;
        [$client, $server] = stream_socket_pair($domain, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
        self::setVar($ssh, 'fsock', $client);
        self::setVar($ssh, 'curTimeout', 5);

        self::writePackets($server, [
            pack('CN', MessageType::IGNORE, 0),
            pack('C2Na*N', MessageType::DEBUG, 0, 5, 'debug', 0),
            pack('C', MessageType::NEWKEYS),
            pack('CN2a*N', MessageType::DISCONNECT, DisconnectReason::BY_APPLICATION, 3, 'bye', 0),
        ]);

        $this->assertSame(pack('C', MessageType::NEWKEYS), self::callFunc($ssh, 'get_binary_packet'));
        try {
            self::callFunc($ssh, 'get_binary_packet');
            $this->fail('ConnectionClosedException should have been thrown');
        } catch (ConnectionClosedException) {
        }
        $this->assertSame(['DEBUG: debug', "DISCONNECT: BY_APPLICATION\r\nbye"], $ssh->getDebugMessages());
    }

    public function testHostKeySignatureWithAnAlgorithmThatWasNotOffered(): void
    {
        self::requireInternals(SSH2::class);

        $kexinit = pack('Ca*', MessageType::KEXINIT, str_repeat("\0", 16));
        $lists = ['diffie-hellman-group14-sha256', 'rsa-sha2-256', 'aes128-ctr', 'aes128-ctr', 'hmac-sha2-256', 'hmac-sha2-256', 'none', 'none', '', ''];
        foreach ($lists as $list) {
            $kexinit .= pack('Na*', strlen($list), $list);
        }
        $kexinit .= "\0\0\0\0\0";

        $hostkey = pack('Na*', strlen('ssh-rsa'), 'ssh-rsa');
        $signature = pack('Na*Na*', strlen('ssh-rsa'), 'ssh-rsa', 0, '');
        $reply = pack('CNa*Na*Na*', MessageType::KEXDH_REPLY, strlen($hostkey), $hostkey, 1, "\2", strlen($signature), $signature);

        $tests = [
            [['rsa-sha2-256'], false],
            // some servers sign with ssh-rsa even though rsa-sha2-256 was agreed on
            [['rsa-sha2-256', 'ssh-rsa'], true],
            [null, true],
        ];

        foreach ($tests as [$preferred, $valid]) {
            $ssh = new SSH2('localhost');
            if (isset($preferred)) {
                $ssh->setPreferredAlgorithms(['hostkey' => $preferred]);
            }
            self::setVar($ssh, 'bitmap', SSH2::MASK_CONNECTED);
            $domain = strtoupper(substr(PHP_OS, 0, 3)) === 'WIN' ? STREAM_PF_INET : STREAM_PF_UNIX;
            [$client, $server] = stream_socket_pair($domain, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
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
                    $this->assertInstanceOf(UnexpectedValueException::class, $e);
                    $this->assertSame($message, $e->getMessage());
                }
            }
        }
    }

    public function testInvalidPublicDHValue(): void
    {
        self::requireInternals(SSH2::class);

        $kexinit = pack('Ca*', MessageType::KEXINIT, str_repeat("\0", 16));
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
            ["\2", true],
        ];

        foreach ($tests as [$f, $valid]) {
            $ssh = new SSH2('localhost');
            self::setVar($ssh, 'bitmap', SSH2::MASK_CONNECTED);
            $domain = strtoupper(substr(PHP_OS, 0, 3)) === 'WIN' ? STREAM_PF_INET : STREAM_PF_UNIX;
            [$client, $server] = stream_socket_pair($domain, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
            $hostkey = pack('Na*', strlen('ssh-rsa'), 'ssh-rsa');
            $signature = pack('Na*Na*', strlen('ssh-rsa'), 'ssh-rsa', 0, '');
            $reply = pack('CNa*Na*Na*', MessageType::KEXDH_REPLY, strlen($hostkey), $hostkey, strlen($f), $f, strlen($signature), $signature);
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
                if ($valid) {
                    $this->assertNotSame('Invalid public DH value', $e->getMessage());
                } else {
                    $this->assertInstanceOf(UnexpectedValueException::class, $e);
                    $this->assertSame('Invalid public DH value', $e->getMessage());
                }
            }
        }
    }

    public function testExpectServerPublicHostKeyAlgorithms(): void
    {
        $rsa = 'AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7';
        $ed25519 = EC::createKey('Ed25519')->getPublicKey()->toString('OpenSSH');
        $ecdsa = EC::createKey('nistp256')->getPublicKey()->toString('OpenSSH', ['comment' => 'a comment']);

        $ssh = new SSH2('localhost');
        $ssh->setPreferredAlgorithms(['hostkey' => ['ssh-ed25519']]);
        // OpenSSH's public key format with an RSA key gets the RSA signature algorithms, SHA-1 last
        $ssh->expectServerPublicHostKey("ssh-rsa $rsa", $ecdsa);
        $this->assertSame(
            ['rsa-sha2-512', 'rsa-sha2-256', 'ssh-rsa', 'ecdsa-sha2-nistp256'],
            self::getVar($ssh, 'expected_host_key_algorithms')
        );

        // what getServerPublicHostKey() returns has the signature algorithm, which is tried first
        $ssh->expectServerPublicHostKey("rsa-sha2-256 $rsa", $ed25519);
        $this->assertSame(
            ['rsa-sha2-256', 'rsa-sha2-512', 'ssh-rsa', 'ssh-ed25519'],
            self::getVar($ssh, 'expected_host_key_algorithms')
        );
    }

    /**
     * @return array<string, array{string}>
     */
    public static function invalidHostKeys(): array
    {
        return [
            'fingerprint' => ['SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8'],
            'no key' => ['ssh-ed25519'],
            'not base64' => ['ssh-ed25519 !!!!'],
            'truncated' => ['ssh-rsa AAAA'],
            'mismatched type' => ['ssh-ed25519 AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7'],
        ];
    }

    #[DataProvider('invalidHostKeys')]
    public function testExpectServerPublicHostKeyRejectsInvalidKeys(string $key): void
    {
        $this->expectException(InvalidArgumentException::class);
        (new SSH2('localhost'))->expectServerPublicHostKey($key);
    }

    public function testExpectServerPublicHostKeyAfterConnecting(): void
    {
        $ssh = new SSH2('localhost');
        self::setVar($ssh, 'bitmap', SSH2::MASK_CONSTRUCTOR);

        $this->expectException(BadMethodCallException::class);
        $ssh->expectServerPublicHostKey('ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7');
    }

    public function testLogger(): void
    {
        $domain = strtoupper(substr(PHP_OS, 0, 3)) === 'WIN' ? STREAM_PF_INET : STREAM_PF_UNIX;
        [$client, $server] = stream_socket_pair($domain, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
        fwrite($server, "Welcome\r\nSSH-2.0-test\r\n");
        $kexinit = pack('Ca*', MessageType::KEXINIT, str_repeat("\0", 16)) . Strings::packSSH2('s', 'unsupported') . str_repeat("\0", 41);
        self::writePackets($server, [pack('CN', MessageType::IGNORE, 0), $kexinit]);

        $logger = new RecordingLogger();
        $ssh = new SSH2($client);
        $ssh->setLogger($logger);
        try {
            $ssh->getServerIdentification();
            $this->fail('NoSupportedAlgorithmsException should have been thrown');
        } catch (NoSupportedAlgorithmsException) {
        }
        fclose($server);

        $this->assertSame([
            '-> identification string',
            '<- identification string',
            '-> SSH_MSG_KEXINIT',
            '<- SSH_MSG_IGNORE',
            '<- SSH_MSG_KEXINIT',
        ], $logger->getMessages());
        $this->assertSame(['debug'], array_values(array_unique(array_column($logger->records, 'level'))));
        $this->assertSame('SSH-2.0-test', $logger->records[1]['context']['identifier']);
        $this->assertSame(['size', 'since_last', 'elapsed'], array_keys($logger->records[4]['context']));
        $this->assertSame(strlen($kexinit), $logger->records[4]['context']['size']);
    }

    public function testLoggerDoesNotGetThePasswordLength(): void
    {
        $sizes = [];
        foreach (['a', 'a much longer password'] as $password) {
            $logger = new RecordingLogger();
            $ssh = new SSH2('localhost');
            $ssh->setLogger($logger);
            $failure = Strings::packSSH2('CLb', MessageType::USERAUTH_FAILURE, ['password'], false);
            $server = $this->connectForLogin($ssh, [$failure, pack('C', MessageType::USERAUTH_SUCCESS)]);
            $this->assertTrue($ssh->login('user', $password));
            fclose($server);

            $sizes[] = array_column(array_column($logger->records, 'context'), 'size');
        }

        $this->assertNotEmpty($sizes[0]);
        $this->assertSame($sizes[0], $sizes[1]);
    }
}
