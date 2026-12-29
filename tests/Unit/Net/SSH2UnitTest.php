<?php

/**
 * @author    Marc Scholten <marc@pedigital.de>
 * @copyright 2013 Marc Scholten
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 */

use phpseclib\Math\BigInteger;
use phpseclib\Net\SSH2;

class Unit_Net_SSH2UnitTest extends PhpseclibTestCase
{
    public function formatLogDataProvider()
    {
        return array(
            array(
                array('hello world'),
                array('<--'),
                "<--\r\n00000000  68:65:6c:6c:6f:20:77:6f:72:6c:64                 hello world\r\n\r\n"
            ),
            array(
                array('hello', 'world'),
                array('<--', '<--'),
                "<--\r\n00000000  68:65:6c:6c:6f                                   hello\r\n\r\n" .
                "<--\r\n00000000  77:6f:72:6c:64                                   world\r\n\r\n"
            ),
        );
    }

    /**
     * @dataProvider formatLogDataProvider
     */
    public function testFormatLog(array $message_log, array $message_number_log, $expected)
    {
        self::requireInternals('phpseclib\Net\SSH2');

        $ssh = $this->createSSHMock();

        $result = $ssh->_format_log($message_log, $message_number_log);
        $this->assertEquals($expected, $result);
    }

    public function testGenerateIdentifier()
    {
        self::requireInternals('phpseclib\Net\SSH2');

        $identifier = $this->createSSHMock()->_generate_identifier();
        $this->assertStringStartsWith('SSH-2.0-phpseclib_2.0', $identifier);

        if (function_exists('\\Sodium\\library_version_major')) {
            $this->assertContains('libsodium', $identifier);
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

    /**
     * @param \phpseclib\Net\SSH2 $ssh
     * @param array $payloads the packets the server sends once the client has asked for the ssh-userauth service
     * @return resource the server's end of the connection
     */
    private function connectForLogin($ssh, array $payloads)
    {
        $ssh->bitmap = SSH2::MASK_CONSTRUCTOR | SSH2::MASK_CONNECTED;
        $domain = strtoupper(substr(PHP_OS, 0, 3)) == 'WIN' ? STREAM_PF_INET : STREAM_PF_UNIX;
        list($ssh->fsock, $server) = stream_socket_pair($domain, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
        // SSH_MSG_SERVICE_ACCEPT
        array_unshift($payloads, pack('CNa*', 6, strlen('ssh-userauth'), 'ssh-userauth'));
        foreach ($payloads as $payload) {
            $padding = 8 - ((strlen($payload) + 5) % 8);
            $padding+= $padding < 4 ? 8 : 0;
            fwrite($server, pack('NCa*', strlen($payload) + $padding + 1, $padding, $payload) . str_repeat("\0", $padding));
        }
        $ssh->curTimeout = 5;

        return $server;
    }

    public function testKeyboardInteractiveRequestsDontGrowCallStack()
    {
        self::requireInternals('phpseclib\Net\SSH2');

        // the NET_SSH2_MSG_* constants are defined by the constructor
        new SSH2('localhost');

        $failure = pack('CNa*C', NET_SSH2_MSG_USERAUTH_FAILURE, strlen('keyboard-interactive'), 'keyboard-interactive', 0);
        // a request that has no prompts is answered without anything being needed from the caller
        $request = pack('CN4', NET_SSH2_MSG_USERAUTH_INFO_REQUEST, 0, 0, 0, 0);
        $success = pack('C', NET_SSH2_MSG_USERAUTH_SUCCESS);

        $ssh = $this->getMockBuilder('phpseclib\Net\SSH2')
            ->disableOriginalConstructor()
            ->setMethods(array('__destruct', '_send_binary_packet'))
            ->getMock();
        $depths = array();
        $ssh->expects($this->atLeastOnce())
            ->method('_send_binary_packet')
            ->will($this->returnCallback(function ($data) use (&$depths) {
                if (ord($data[0]) == NET_SSH2_MSG_USERAUTH_INFO_RESPONSE) {
                    $depths[] = count(debug_backtrace());
                }
                return true;
            }));
        $server = $this->connectForLogin($ssh, array_merge(array($failure), array_fill(0, 20, $request), array($success)));

        $this->assertTrue($ssh->login('user', array('Password' => 'password')));
        $this->assertCount(20, $depths);
        // if every request that's answered added to the call stack each response would be sent from one call deeper
        $this->assertSame(min($depths), max($depths));
    }

    public function testTooManyKeyboardInteractiveRequests()
    {
        self::requireInternals('phpseclib\Net\SSH2');

        // the NET_SSH2_MSG_* constants are defined by the constructor
        new SSH2('localhost');

        // the server refuses the password and has the client use keyboard-interactive authentication instead
        $failure = pack('CNa*C', NET_SSH2_MSG_USERAUTH_FAILURE, strlen('keyboard-interactive'), 'keyboard-interactive', 0);
        $request = pack('CN4', NET_SSH2_MSG_USERAUTH_INFO_REQUEST, 0, 0, 0, 0);
        $success = pack('C', NET_SSH2_MSG_USERAUTH_SUCCESS);

        foreach (array(32 => true, 33 => false) as $requests => $expected) {
            $ssh = new SSH2('localhost');
            $server = $this->connectForLogin($ssh, array_merge(array($failure, $failure), array_fill(0, $requests, $request), array($success)));

            $this->userErrors = array();
            set_error_handler(array($this, 'recordUserError'));
            $result = $ssh->login('user', 'password');
            restore_error_handler();

            if ($expected) {
                $this->assertTrue($result);
                $this->assertSame(array(), $this->userErrors);
            } else {
                $this->assertFalse($result);
                $this->assertSame(array('Too many keyboard-interactive requests'), $this->userErrors);
                $this->assertFalse($ssh->isConnected());
            }
        }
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
        self::requireInternals('phpseclib\Net\SSH2');

        $ssh = new SSH2('localhost');
        $ssh->setTimeout(1);
        $ssh->fsock = fopen('php://memory', 'r');
        // the countdown can end on exactly 0, which has to count as having run out instead of as no timeout
        $ssh->curTimeout = 0.0;

        $this->assertTrue($ssh->_get_binary_packet(true));
        $this->assertTrue($ssh->isTimeout());
    }

    public function testChannelDataForUnopenedChannel()
    {
        self::requireInternals('phpseclib\Net\SSH2');

        $ssh = new SSH2('localhost');
        $ssh->bitmap = SSH2::MASK_CONNECTED | SSH2::MASK_LOGIN;
        // SSH_MSG_CHANNEL_DATA for the agent forwarding channel, which was never opened
        $payload = pack('CNNa*', NET_SSH2_MSG_CHANNEL_DATA, SSH2::CHANNEL_AGENT_FORWARD, 1, "\x13");
        $padding = 8 - ((strlen($payload) + 5) % 8);
        $padding+= $padding < 4 ? 8 : 0;
        $domain = strtoupper(substr(PHP_OS, 0, 3)) == 'WIN' ? STREAM_PF_INET : STREAM_PF_UNIX;
        list($ssh->fsock, $server) = stream_socket_pair($domain, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
        fwrite($server, pack('NCa*', strlen($payload) + $padding + 1, $padding, $payload) . str_repeat("\0", $padding));
        $ssh->curTimeout = 5;

        $this->assertFalse(@$ssh->_get_channel_packet(SSH2::CHANNEL_EXEC));
        $this->assertFalse($ssh->isConnected());
    }

    public function testChannelOpenTimeout()
    {
        self::requireInternals('phpseclib\Net\SSH2');

        $ssh = new SSH2('localhost');
        $ssh->bitmap = SSH2::MASK_CONNECTED | SSH2::MASK_LOGIN;
        // the server never responds to the channel open
        $domain = strtoupper(substr(PHP_OS, 0, 3)) == 'WIN' ? STREAM_PF_INET : STREAM_PF_UNIX;
        list($ssh->fsock, $server) = stream_socket_pair($domain, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
        $ssh->setTimeout(1);

        $this->assertFalse(@$ssh->exec('id'));
        $this->assertTrue($ssh->isTimeout());
    }

    public function testChannelDataBeforeRequestReply()
    {
        self::requireInternals('phpseclib\Net\SSH2');

        // the NET_SSH2_MSG_* constants are defined by the constructor
        new SSH2('localhost');

        $confirmation = pack('CN4', NET_SSH2_MSG_CHANNEL_OPEN_CONFIRMATION, SSH2::CHANNEL_EXEC, 0, 0x7FFFFFFF, 0x4000);
        $success = pack('CN', NET_SSH2_MSG_CHANNEL_SUCCESS, SSH2::CHANNEL_EXEC);
        $eof = pack('CN', NET_SSH2_MSG_CHANNEL_EOF, SSH2::CHANNEL_EXEC);
        $close = pack('CN', NET_SSH2_MSG_CHANNEL_CLOSE, SSH2::CHANNEL_EXEC);
        // for a channel that was never opened, which makes phpseclib raise a user error
        $unopened = pack('CN', NET_SSH2_MSG_CHANNEL_EOF, SSH2::CHANNEL_SHELL);
        $data = array();
        foreach (array('a', 'b', 'c') as $output) {
            $data[] = pack('CN2a*', NET_SSH2_MSG_CHANNEL_DATA, SSH2::CHANNEL_EXEC, strlen($output), $output);
        }

        // output that the server sends before it replies to the exec request is returned ahead of what it sends after.
        // packets in the buffer are processed the same way that packets read from the socket are
        list($ssh, $server) = $this->createLoggedInSSH();
        $ssh->kex_buffer = array($confirmation, $data[0], $data[1], $success, $data[2], $eof, $close);
        $this->assertSame('abc', $ssh->exec('id'));

        // the server can send as much as it likes before its reply. if every packet added to the call stack it'd be
        // over 1000 calls deep by the time that the user error is raised
        $ssh->kex_buffer = array_merge(array($confirmation), array_fill(0, 1000, $data[0]), array($unopened));
        $depth = 0;
        set_error_handler(function () use (&$depth) {
            $depth = max($depth, count(debug_backtrace()));
            return true;
        });
        $result = $ssh->exec('id');
        restore_error_handler();

        $this->assertFalse($result);
        $this->assertFalse($ssh->isConnected());
        $this->assertLessThan(1000, $depth);
    }

    public function testPacketsForClosingChannelDontGrowCallStack()
    {
        self::requireInternals('phpseclib\Net\SSH2');

        // the NET_SSH2_MSG_* constants are defined by the constructor
        new SSH2('localhost');

        $confirmation = pack('CN4', NET_SSH2_MSG_CHANNEL_OPEN_CONFIRMATION, SSH2::CHANNEL_EXEC, 0, 0x7FFFFFFF, 0x4000);
        $success = pack('CN', NET_SSH2_MSG_CHANNEL_SUCCESS, SSH2::CHANNEL_EXEC);
        $data = pack('CN2a*', NET_SSH2_MSG_CHANNEL_DATA, SSH2::CHANNEL_EXEC, 1, 'a');
        // for a channel that was never opened, which makes phpseclib raise a user error
        $unopened = pack('CN', NET_SSH2_MSG_CHANNEL_EOF, SSH2::CHANNEL_SHELL);

        // the callback stops exec() at the first packet, so phpseclib closes the channel and waits for the server to do
        // the same, discarding what the server sends for the channel until then. if every packet added to the call
        // stack it'd be over 1000 calls deep by the time that the user error is raised
        list($ssh, $server) = $this->createLoggedInSSH();
        $ssh->kex_buffer = array_merge(array($confirmation, $success), array_fill(0, 1001, $data), array($unopened));
        $depth = 0;
        set_error_handler(function () use (&$depth) {
            $depth = max($depth, count(debug_backtrace()));
            return true;
        });
        $result = $ssh->exec('id', function () {
            return true;
        });
        restore_error_handler();

        $this->assertTrue($result);
        $this->assertFalse($ssh->isConnected());
        $this->assertLessThan(1000, $depth);
    }

    /**
     * @return array an SSH2 object as it is after login(), and the server's end of its connection
     */
    private function createLoggedInSSH()
    {
        $ssh = new SSH2('localhost');
        $ssh->bitmap = SSH2::MASK_CONNECTED | SSH2::MASK_LOGIN;
        $domain = strtoupper(substr(PHP_OS, 0, 3)) == 'WIN' ? STREAM_PF_INET : STREAM_PF_UNIX;
        list($ssh->fsock, $server) = stream_socket_pair($domain, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);

        return array($ssh, $server);
    }

    public function testDecompressedPacketSize()
    {
        if (!function_exists('deflate_init')) {
            self::markTestSkipped('zlib is not available');
        }
        self::requireInternals('phpseclib\Net\SSH2');

        // 32768 bytes is the largest uncompressed payload RFC4253 requires support for. the second payload compresses
        // to less than 100 bytes but, at one byte over the 0x9000 limit, decompresses to more than it should
        foreach (array(32768 => true, 0x9001 => false) as $length => $expected) {
            $ssh = new SSH2('localhost');
            $ssh->bitmap = SSH2::MASK_CONNECTED;
            $ssh->decompress = SSH2::NET_SSH2_COMPRESSION_ZLIB;
            $ssh->regenerate_decompression_context = true;

            $context = deflate_init(ZLIB_ENCODING_RAW, array('window' => 15));
            $payload = "\x78\x9C" . deflate_add($context, chr(200) . str_repeat('A', $length - 1), ZLIB_PARTIAL_FLUSH);
            $padding = 8 - ((strlen($payload) + 5) % 8);
            $padding+= $padding < 4 ? 8 : 0;
            $domain = strtoupper(substr(PHP_OS, 0, 3)) == 'WIN' ? STREAM_PF_INET : STREAM_PF_UNIX;
            list($ssh->fsock, $server) = stream_socket_pair($domain, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
            fwrite($server, pack('NCa*', strlen($payload) + $padding + 1, $padding, $payload) . str_repeat("\0", $padding));
            $ssh->curTimeout = 5;

            $result = @$ssh->_get_binary_packet();
            if ($expected) {
                $this->assertSame(chr(200) . str_repeat('A', $length - 1), $result);
            } else {
                $this->assertFalse($result);
                $this->assertFalse($ssh->isConnected());
            }
        }
    }

    /**
     * @return \phpseclib\Net\SSH2
     */
    protected function createSSHMock()
    {
        return $this->getMockBuilder('phpseclib\Net\SSH2')
            ->disableOriginalConstructor()
            ->setMethods(array('__destruct'))
            ->getMock();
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
        $errors = array();
        set_error_handler(function ($errno, $errstr) use (&$errors) {
            $errors[] = $errstr;
            return true;
        });
        // with the JIT, re-checking this much data is too fast for the time it takes to stand out
        $jit = ini_set('pcre.jit', '0');
        $start = microtime(true);
        $result = $ssh->getServerIdentification();
        $elapsed = microtime(true) - $start;
        if ($jit !== false) {
            ini_set('pcre.jit', $jit);
        }
        restore_error_handler();

        // the identification string was found and its version was extracted
        $this->assertSame('SSH-1.5-test', $result);
        $this->assertSame(array('Cannot connect to SSH 1.5 servers'), $errors);
        $this->assertLessThan(3, $elapsed);
    }

    public function testTooMuchDataBeforeIdentificationString()
    {
        // too many lines and too long of a line
        $tests = array(
            str_repeat("x\r\n", 2 * 1024) . "SSH-1.5-test\r\nmore data\r\n",
            str_repeat('x', 2 * 8192)
        );
        foreach ($tests as $data) {
            $fsock = fopen('php://temp', 'w+');
            fwrite($fsock, $data);
            rewind($fsock);

            $ssh = new SSH2($fsock);
            $ssh->setTimeout(0);
            $errors = array();
            set_error_handler(function ($errno, $errstr) use (&$errors) {
                $errors[] = $errstr;
                return true;
            });
            $result = $ssh->getServerIdentification();
            restore_error_handler();

            $this->assertFalse($result);
            $this->assertSame(array('Too much data received before the SSH identification string'), $errors);
        }
    }

    /**
     * @var array
     */
    private $userErrors;

    public function recordUserError($errno, $errstr)
    {
        if ($errno & (E_USER_ERROR | E_USER_WARNING | E_USER_NOTICE)) {
            $this->userErrors[] = $errstr;
        }
        return true;
    }

    /**
     * @return array the user errors the key exchange raised
     */
    private function failedKeyExchangeErrors(SSH2 $ssh)
    {
        $this->userErrors = array();
        set_error_handler(array($this, 'recordUserError'));
        $result = $ssh->_key_exchange();
        restore_error_handler();
        $this->assertFalse($result);
        return $this->userErrors;
    }

    public function testPacketsBeforeInitialKEXINIT()
    {
        self::requireInternals('phpseclib\Net\SSH2');

        // the NET_SSH2_MSG_* constants are defined by the constructor
        new SSH2('localhost');

        $kexinit = pack('Ca*', NET_SSH2_MSG_KEXINIT, str_repeat("\0", 16));
        $strict_kexinit = $kexinit . pack('Na*', strlen('kex-strict-s-v00@openssh.com'), 'kex-strict-s-v00@openssh.com');
        $kexinit.= pack('Na*', strlen('unsupported'), 'unsupported');
        for ($i = 0; $i < 9; $i++) {
            $kexinit.= pack('N', 0);
            $strict_kexinit.= pack('N', 0);
        }
        $kexinit.= "\0\0\0\0\0";
        $strict_kexinit.= "\0\0\0\0\0";

        $ignore = pack('CN', NET_SSH2_MSG_IGNORE, 0);
        // SSH_MSG_SERVICE_ACCEPT
        $accept = pack('CNa*', 6, strlen('ssh-userauth'), 'ssh-userauth');

        $tests = array(
            // anything but SSH_MSG_IGNORE, SSH_MSG_DEBUG or SSH_MSG_UNIMPLEMENTED should end the key exchange
            array(array($accept, $kexinit), 'Expected SSH_MSG_KEXINIT'),
            // SSH_MSG_IGNORE should be skipped (the key exchange then fails due to there being no common algorithms)
            array(array($ignore, $kexinit), 'No compatible server to client encryption algorithms found'),
            // when strict key exchange is in effect SSH_MSG_KEXINIT should be the first packet
            array(array($ignore, $strict_kexinit), 'Possible Terrapin Attack detected')
        );

        foreach ($tests as $test) {
            list($packets, $error) = $test;
            $ssh = new SSH2('localhost');
            $ssh->bitmap = SSH2::MASK_CONNECTED;
            $domain = strtoupper(substr(PHP_OS, 0, 3)) == 'WIN' ? STREAM_PF_INET : STREAM_PF_UNIX;
            list($ssh->fsock, $server) = stream_socket_pair($domain, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
            foreach ($packets as $payload) {
                $padding = 8 - ((strlen($payload) + 5) % 8);
                $padding+= $padding < 4 ? 8 : 0;
                fwrite($server, pack('NCa*', strlen($payload) + $padding + 1, $padding, $payload) . str_repeat("\0", $padding));
            }
            $ssh->curTimeout = 5;

            $this->assertSame(array($error), $this->failedKeyExchangeErrors($ssh));
            $this->assertSame(array(), $ssh->kex_buffer);
        }
    }

    public function testHostKeySignatureWithAnAlgorithmThatWasNotOffered()
    {
        self::requireInternals('phpseclib\Net\SSH2');

        // the NET_SSH2_MSG_* constants are defined by the constructor
        new SSH2('localhost');

        $kexinit = pack('Ca*', NET_SSH2_MSG_KEXINIT, str_repeat("\0", 16));
        $lists = array('diffie-hellman-group14-sha1', 'rsa-sha2-256', 'aes128-ctr', 'aes128-ctr', 'hmac-sha2-256', 'hmac-sha2-256', 'none', 'none', '', '');
        foreach ($lists as $list) {
            $kexinit.= pack('Na*', strlen($list), $list);
        }
        $kexinit.= "\0\0\0\0\0";

        $hostkey = pack('Na*', strlen('ssh-rsa'), 'ssh-rsa');
        $signature = pack('Na*Na*', strlen('ssh-rsa'), 'ssh-rsa', 0, '');
        $reply = pack('CNa*Na*Na*', NET_SSH2_MSG_KEXDH_REPLY, strlen($hostkey), $hostkey, 1, "\2", strlen($signature), $signature);

        $tests = array(
            array(array('rsa-sha2-256'), false),
            // some servers sign with ssh-rsa even though rsa-sha2-256 was agreed on
            array(array('rsa-sha2-256', 'ssh-rsa'), true),
            array(null, true)
        );

        foreach ($tests as $test) {
            list($preferred, $valid) = $test;
            $ssh = new SSH2('localhost');
            if (isset($preferred)) {
                $ssh->setPreferredAlgorithms(array('hostkey' => $preferred));
            }
            $ssh->bitmap = SSH2::MASK_CONNECTED;
            $domain = strtoupper(substr(PHP_OS, 0, 3)) == 'WIN' ? STREAM_PF_INET : STREAM_PF_UNIX;
            list($ssh->fsock, $server) = stream_socket_pair($domain, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
            // the second KEXINIT arrives instead of NEWKEYS, so a valid reply doesn't leave the client waiting for a timeout
            foreach (array($kexinit, $reply, $kexinit) as $payload) {
                $padding = 8 - ((strlen($payload) + 5) % 8);
                $padding+= $padding < 4 ? 8 : 0;
                fwrite($server, pack('NCa*', strlen($payload) + $padding + 1, $padding, $payload) . str_repeat("\0", $padding));
            }
            $ssh->curTimeout = 1;

            $errors = $this->failedKeyExchangeErrors($ssh);
            $this->assertSame(array($valid ? 'Expected SSH_MSG_NEWKEYS' : 'Server Host Key Algorithm Mismatch'), $errors);
        }
    }

    public function testInvalidPublicDHValue()
    {
        self::requireInternals('phpseclib\Net\SSH2');

        // the NET_SSH2_MSG_* constants are defined by the constructor
        new SSH2('localhost');

        $kexinit = pack('Ca*', NET_SSH2_MSG_KEXINIT, str_repeat("\0", 16));
        $lists = array('diffie-hellman-group14-sha1', 'ssh-rsa', 'aes128-ctr', 'aes128-ctr', 'hmac-sha1', 'hmac-sha1', 'none', 'none', '', '');
        foreach ($lists as $list) {
            $kexinit.= pack('Na*', strlen($list), $list);
        }
        $kexinit.= "\0\0\0\0\0";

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

        $tests = array(
            array('', false),
            array("\1", false),
            array("\xFF", false),
            array($prime->subtract($one)->toBytes(true), false),
            array($prime->toBytes(true), false),
            array("\2", true)
        );

        foreach ($tests as $test) {
            list($f, $valid) = $test;
            $ssh = new SSH2('localhost');
            $ssh->bitmap = SSH2::MASK_CONNECTED;
            $domain = strtoupper(substr(PHP_OS, 0, 3)) == 'WIN' ? STREAM_PF_INET : STREAM_PF_UNIX;
            list($ssh->fsock, $server) = stream_socket_pair($domain, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
            $signature = pack('Na*Na*', strlen('ssh-rsa'), 'ssh-rsa', 0, '');
            $reply = pack('CNa*Na*Na*', NET_SSH2_MSG_KEXDH_REPLY, strlen('ssh-rsa'), 'ssh-rsa', strlen($f), $f, strlen($signature), $signature);
            foreach (array($kexinit, $reply) as $payload) {
                $padding = 8 - ((strlen($payload) + 5) % 8);
                $padding+= $padding < 4 ? 8 : 0;
                fwrite($server, pack('NCa*', strlen($payload) + $padding + 1, $padding, $payload) . str_repeat("\0", $padding));
            }
            $ssh->curTimeout = 5;

            $errors = $this->failedKeyExchangeErrors($ssh);
            if ($valid) {
                $this->assertNotContains('Invalid public DH value', $errors);
            } else {
                $this->assertSame(array('Invalid public DH value'), $errors);
            }
        }
    }
}
