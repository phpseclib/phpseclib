<?php

namespace phpseclib3\Tests\Unit\Net;

use phpseclib3\Common\Functions\Strings;
use phpseclib3\Exception\ConnectionClosedException;
use phpseclib3\Exception\TimeoutException;
use phpseclib3\Net\SFTP;
use phpseclib3\Net\SSH2;
use phpseclib3\Tests\PhpseclibTestCase;

class SFTPUnitTest extends PhpseclibTestCase
{
    public function testRawlistWithAttributes()
    {
        self::requireInternals(SFTP::class);

        // two files with a name, a longname and SFTPv3 attributes. the first has a size, a uid and a gid, permissions
        // and an access and a modification time. the second has permissions and one extended attribute
        $names = pack('N', 2) .
            Strings::packSSH2('ssN', 'file.txt', '-rw-r--r-- 1', 0xF) .
            Strings::packSSH2('QN5', 1234, 1000, 1000, 0100644, 1700000000, 1700000001) .
            Strings::packSSH2('ss', 'dir', 'drwxr-xr-x 2') . "\x80\0\0\4" .
            Strings::packSSH2('N2ss', 040755, 1, 'key', 'value');
        $sftp = new ListingSFTP([$names], 3);

        $list = $sftp->rawlist('.');
        $this->assertSame(['file.txt', 'dir'], array_keys($list));
        $this->assertSame(1234, $list['file.txt']['size']);
        $this->assertSame(1000, $list['file.txt']['gid']);
        $this->assertSame(1700000001, $list['file.txt']['mtime']);
        $this->assertSame(NET_SFTP_TYPE_DIRECTORY, $list['dir']['type']);
        $this->assertSame('value', $list['dir']['key']);

        // SFTPv6 has no longname. this file has a type, which is regular file, a size, an owner and a group
        $names = pack('N', 1) . Strings::packSSH2('sNCQss', 'file.txt', 0x81, 1, 1234, 'user', 'group');
        $sftp = new ListingSFTP([$names], 6);

        $list = $sftp->rawlist('.');
        $this->assertSame(1234, $list['file.txt']['size']);
        $this->assertSame('user', $list['file.txt']['owner']);
    }

    public function testRawlistWithManyFilesInOnePacket()
    {
        self::requireInternals(SFTP::class);

        // 150000 files with a one byte name, an empty longname and no attributes, in packets of 1000 files and then
        // in one packet
        $names = pack('N', 1000) . str_repeat(Strings::packSSH2('ssN', 'a', '', 0), 1000);
        $sftp = new ListingSFTP(array_fill(0, 150000 / 1000, $names), 3);
        $start = microtime(true);
        $this->assertSame(['a'], $sftp->nlist('.'));
        $manyPackets = microtime(true) - $start;

        $names = pack('N', 150000) . str_repeat(Strings::packSSH2('ssN', 'a', '', 0), 150000);
        $sftp = new ListingSFTP([$names], 3);
        $start = microtime(true);
        $this->assertSame(['a'], $sftp->nlist('.'));
        $onePacket = microtime(true) - $start;

        $this->assertLessThan(
            5 * $manyPackets,
            $onePacket,
            'Failed asserting that the time it takes to list a file does not grow with the size of the packet'
        );
    }

    public function testRecursiveRawlist()
    {
        $sftp = new FakeSFTP();

        $list = $sftp->rawlist('.', true);

        $this->assertSame(['.', '..', 'subdir', 'file.txt'], array_keys($list));
        $this->assertSame(['.', 'leaf.txt'], array_keys($list['subdir']));
    }

    public function testRawlistAfterInterruptedRecursiveRawlist()
    {
        $sftp = new FakeSFTP();
        $sftp->interruptListingOf = '/home/test/subdir';
        try {
            $sftp->rawlist('.', true);
        } catch (ConnectionClosedException $e) {
        }
        $this->assertTrue(isset($e), 'Failed asserting that the recursive listing was interrupted');

        $sftp = new FakeSFTP();
        $this->assertArrayHasKey(
            '..',
            $sftp->rawlist('.', true),
            'Failed asserting that an interrupted recursive rawlist() does not affect later ones'
        );
    }

    public function testGetStopsAtReadThatTimesOut()
    {
        self::requireInternals(SFTP::class);

        $sftp = new ChannelSFTP();

        try {
            $sftp->get('file.txt');
        } catch (TimeoutException $e) {
        }
        $this->assertTrue(isset($e), 'Failed asserting that get() timed out');
        $this->assertSame(NET_SFTP_QUEUE_SIZE, $sftp->reads, 'Failed asserting that get() does not send more requests');
        $this->assertSame(1, $sftp->timeouts);
    }

    public function testGetStopsAtRemainingReplyThatTimesOut()
    {
        self::requireInternals(SFTP::class);

        $sftp = new ChannelSFTP();
        // the first request is replied to with SSH_FX_EOF and an empty error message and language tag
        $sftp->replies = [pack('NCN4', 17, NET_SFTP_STATUS, 0, NET_SFTP_STATUS_EOF, 0, 0)];

        try {
            $sftp->get('file.txt');
        } catch (TimeoutException $e) {
        }
        $this->assertTrue(isset($e), 'Failed asserting that get() timed out');
        $this->assertSame(1, $sftp->timeouts);
    }

    public function testGetStopsAtRepliesToRequestsThatWereNotSent()
    {
        self::requireInternals(SFTP::class);

        $sftp = new ChannelSFTP();
        // none of these replies has a request id that get() uses
        for ($i = 0; $i < 100; $i++) {
            $sftp->replies[] = pack('NCN4', 17, NET_SFTP_STATUS, 1000 + $i, NET_SFTP_STATUS_OK, 0, 0);
        }

        try {
            $sftp->get('file.txt');
        } catch (\UnexpectedValueException $e) {
        }
        $this->assertTrue(isset($e), 'Failed asserting that get() rejected the replies');
        $this->assertCount(
            100 - NET_SFTP_QUEUE_SIZE,
            $sftp->responses,
            'Failed asserting that get() reads no more replies than it sent requests'
        );
    }

    public function testGetStopsAtPacketThatIsTooLong()
    {
        self::requireInternals(SFTP::class);

        $sftp = new ChannelSFTP();
        // the reply to the first request says it has 1 GiB of data. what follows is the start of that data
        $sftp->replies = [pack('NCN2', 0x40000009, NET_SFTP_DATA, 0, 0x40000000), 'a', 'a'];

        try {
            $sftp->get('file.txt');
        } catch (\RuntimeException $e) {
        }
        $this->assertTrue(isset($e), 'Failed asserting that get() rejected the packet');
        $this->assertSame('Invalid Size', $e->getMessage());
        $this->assertCount(2, $sftp->responses, 'Failed asserting that get() does not read the rest of the packet');

        $this->assertFalse($sftp->stat('file.txt'));
        $this->assertCount(2, $sftp->responses, 'Failed asserting that the rest of the packet is not read as a reply');
    }

    public function testRawlistWithLongPacket()
    {
        self::requireInternals(SFTP::class);

        $sftp = new ChannelSFTP();
        $sftp->disableStatCache();
        // one file, whose longname makes the packet longer than any other packet may be, then SSH_FX_EOF with an
        // empty error message and language tag, then the same with SSH_FX_OK as the reply to CLOSE
        $longname = str_repeat('a', 512 * 1024);
        $sftp->replies = [
            pack('NCN2', strlen($longname) + 29, NET_SFTP_NAME, 1, 1) .
                Strings::packSSH2('ssN', 'file.txt', $longname, 0),
            pack('NCN4', 17, NET_SFTP_STATUS, 1, NET_SFTP_STATUS_EOF, 0, 0),
            pack('NCN4', 17, NET_SFTP_STATUS, 1, NET_SFTP_STATUS_OK, 0, 0),
        ];

        $this->assertSame(['file.txt'], array_keys($sftp->rawlist('.')));
    }

    public function testLongPacketThatIsNotDirectoryListing()
    {
        self::requireInternals(SFTP::class);

        $sftp = new ChannelSFTP();
        // a reply to READDIR that is too long and isn't SSH_FXP_NAME. the length arrives before the type does
        $sftp->replies = [pack('N', 256 * 1024 + 1), pack('CN', NET_SFTP_STATUS, 1)];

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Invalid Size');
        $sftp->rawlist('.');
    }

    public function testRawlistWithPacketThatIsTooLong()
    {
        self::requireInternals(SFTP::class);

        $sftp = new ChannelSFTP();
        // a directory listing of 16 MiB is read, which here ends with there being no more of it
        $sftp->replies = [pack('N', 0x1000000), pack('CN', NET_SFTP_NAME, 1)];

        try {
            $sftp->rawlist('.');
        } catch (\UnexpectedValueException $e) {
        }
        $this->assertSame(1, $sftp->timeouts, 'Failed asserting that rawlist() went on reading the packet');

        $sftp = new ChannelSFTP();
        $sftp->replies = [pack('NCN', 0x1000001, NET_SFTP_NAME, 1)];

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Invalid Size');
        $sftp->rawlist('.');
    }

    public function testArbitraryLengthPackets()
    {
        self::requireInternals(SFTP::class);

        $sftp = new ChannelSFTP();
        $sftp->enableArbitraryLengthPackets();
        $message = str_repeat('a', 512 * 1024);
        $sftp->replies = [
            pack('NCN2', strlen($message) + 17, NET_SFTP_STATUS, 1, NET_SFTP_STATUS_FAILURE) .
                Strings::packSSH2('ss', $message, ''),
        ];

        $this->assertFalse($sftp->readlink('link'));
        $this->assertSame('NET_SFTP_STATUS_FAILURE: ' . $message, $sftp->getLastSFTPError());

        $sftp = new ChannelSFTP();
        $sftp->enableArbitraryLengthPackets();
        // a directory listing that says it's 1 GiB long is read, which here ends with there being no more of it
        $sftp->replies = [pack('NCN', 0x40000000, NET_SFTP_NAME, 1)];

        try {
            $sftp->rawlist('.');
        } catch (\UnexpectedValueException $e) {
        }
        $this->assertSame(1, $sftp->timeouts, 'Failed asserting that rawlist() went on reading the packet');
    }

    public function testGetWithShortReads()
    {
        self::requireInternals(SFTP::class);

        $contents = implode(',', range(1, 20000));

        $sftp = new FileSFTP($contents);
        $this->assertSame($contents, $sftp->get('file.txt'));

        $sftp = new FileSFTP($contents);
        $sftp->maxRead = 1000;
        $this->assertSame(
            $contents,
            $sftp->get('file.txt'),
            'Failed asserting that get() reads the whole file from a server that sends less than was asked for'
        );
        $this->assertSame(substr($contents, 500, 50000), $sftp->get('file.txt', false, 500, 50000));
    }

    public function testGetWithFailedRead()
    {
        self::requireInternals(SFTP::class);

        $contents = implode(',', range(1, 20000));

        $sftp = new FileSFTP($contents);
        $sftp->failAt = 65536;
        $this->assertFalse(
            $sftp->get('file.txt'),
            'Failed asserting that get() fails if the server could not read all of the file'
        );
        $this->assertSame('NET_SFTP_STATUS_FAILURE: ', $sftp->getLastSFTPError());
        $this->assertSame(substr($contents, 0, 65536), $sftp->get('file.txt', false, 0, 65536));

        $sftp = new FileSFTP($contents);
        $sftp->failAt = 0;
        $this->assertFalse($sftp->get('file.txt'));
    }

    public function testGetWithFailedLocalWrite()
    {
        self::requireInternals(SFTP::class);

        $contents = implode(',', range(1, 20000));
        $sftp = new FileSFTP($contents);

        $fp = fopen('php://memory', 'w+');
        $this->assertTrue($sftp->get('file.txt', $fp));
        rewind($fp);
        $this->assertSame($contents, stream_get_contents($fp));

        $fp = fopen('php://memory', 'r');
        $this->assertFalse(
            $sftp->get('file.txt', $fp),
            'Failed asserting that get() fails if what it downloaded could not be written'
        );
    }

    public function testGetWithEndOfFileFlag()
    {
        self::requireInternals(SFTP::class);

        $sftp = new ReplySFTP(6);
        // the reply to OPEN, then the reply to READ, which has the data and, as SFTPv6 allows, an end-of-file flag,
        // then SSH_FX_OK with an empty error message and language tag as the reply to CLOSE
        $sftp->responses = [
            pack('NCN', 15, NET_SFTP_HANDLE, 1) . Strings::packSSH2('s', 'handle'),
            pack('NCN', 15, NET_SFTP_DATA, 0) . Strings::packSSH2('sC', 'hello', 1),
            pack('NCN4', 17, NET_SFTP_STATUS, 1, NET_SFTP_STATUS_OK, 0, 0),
        ];

        $this->assertSame('hello', $sftp->get('file.txt', false, 0, 5));
    }

    public function testPutWithFailedLocalRead()
    {
        self::requireInternals(SFTP::class);

        if (!in_array('failingstream', stream_get_wrappers())) {
            stream_wrapper_register('failingstream', FailingStream::class);
        }
        $contents = str_repeat('a', FailingStream::READABLE);

        $sftp = new FakeSFTP();
        $fp = fopen('php://memory', 'w+');
        fwrite($fp, $contents);
        rewind($fp);
        $this->assertTrue($sftp->put('file.txt', $fp));
        $this->assertSame($contents, $sftp->uploaded);

        $sftp = new FakeSFTP();
        $this->assertTrue($sftp->put('file.txt', fopen('php://memory', 'r')));
        $this->assertSame('', $sftp->uploaded);

        $sftp = new FakeSFTP();
        $this->assertFalse(
            $sftp->put('file.txt', fopen('failingstream://', 'r')),
            'Failed asserting that put() fails if what it was uploading could not be read'
        );
        $this->assertSame($contents, $sftp->uploaded);
    }

    public function testPathsAfterRefusedRealpath()
    {
        self::requireInternals(SFTP::class);

        $sftp = new NoRealpathSFTP();

        $this->assertSame('', $sftp->pwd());

        $this->assertSame('contents', $sftp->get('/dir/file.txt', false, 0, 8));
        $this->assertSame('/dir/file.txt', $sftp->opened);

        $sftp->opened = null;
        try {
            $sftp->get('dir/file.txt', false, 0, 8);
            $this->fail('Expected a relative path to be refused');
        } catch (\RuntimeException $e) {
        }
        $this->assertNull($sftp->opened);

        $this->assertTrue($sftp->chdir('/dir'));
        $this->assertSame('contents', $sftp->get('file.txt', false, 0, 8));
        $this->assertSame('/dir/file.txt', $sftp->opened);
        $this->assertSame(['.'], $sftp->probes);
    }

    public function testServerThatClosesTheChannelOnRealpath()
    {
        self::requireInternals(SFTP::class);

        $sftp = new SFTPWithoutConnection('localhost');
        $start = [
            pack('CN4', NET_SSH2_MSG_CHANNEL_OPEN_CONFIRMATION, SFTP::CHANNEL, 0, 0x7FFFFFFF, 0x4000),
            pack('CN', NET_SSH2_MSG_CHANNEL_SUCCESS, SFTP::CHANNEL),
            pack('CN3CN', NET_SSH2_MSG_CHANNEL_DATA, SFTP::CHANNEL, 9, 5, NET_SFTP_VERSION, 3),
        ];
        self::setVar($sftp, 'bitmap', SSH2::MASK_LOGIN);
        self::setVar($sftp, 'errorOnMultipleChannels', false);
        self::setVar($sftp, 'fsock', fopen('php://memory', 'r'));
        self::setVar($sftp, 'kex_buffer', array_merge(
            $start,
            [
                pack('CN', NET_SSH2_MSG_CHANNEL_EOF, SFTP::CHANNEL),
                pack('CN', NET_SSH2_MSG_CHANNEL_CLOSE, SFTP::CHANNEL),
            ],
            $start,
            [pack('CN3CN5', NET_SSH2_MSG_CHANNEL_DATA, SFTP::CHANNEL, 25, 21, NET_SFTP_ATTRS, 1, NET_SFTP_ATTR_SIZE | NET_SFTP_ATTR_PERMISSIONS, 0, 5, 0100644)]
        ));
        $sftp->disableStatCache();

        $this->assertSame(5, $sftp->stat('dir/file.txt')['size']);
        $this->assertStringEndsWith(Strings::packSSH2('s', './dir/file.txt'), end($sftp->sent));
    }

    public function testGetAfterServerClosesChannel()
    {
        self::requireInternals(SFTP::class);

        $sftp = new SFTPWithoutConnection('localhost');
        // a channel is opened, SFTP is started on it and get() opens the file
        $start = [
            pack('CN4', NET_SSH2_MSG_CHANNEL_OPEN_CONFIRMATION, SFTP::CHANNEL, 0, 0x7FFFFFFF, 0x4000),
            pack('CN', NET_SSH2_MSG_CHANNEL_SUCCESS, SFTP::CHANNEL),
            pack('CN3CN', NET_SSH2_MSG_CHANNEL_DATA, SFTP::CHANNEL, 9, 5, NET_SFTP_VERSION, 3),
            pack('CN3CN3a*N2', NET_SSH2_MSG_CHANNEL_DATA, SFTP::CHANNEL, 35, 31, NET_SFTP_NAME, 1, 1, 10, '/home/test', 0, 0),
            pack('CN3CN2a*', NET_SSH2_MSG_CHANNEL_DATA, SFTP::CHANNEL, 19, 15, NET_SFTP_HANDLE, 1, 6, 'handle'),
        ];
        self::setVar($sftp, 'bitmap', SSH2::MASK_LOGIN);
        self::setVar($sftp, 'errorOnMultipleChannels', false);
        self::setVar($sftp, 'fsock', fopen('php://memory', 'r'));
        self::setVar($sftp, 'kex_buffer', array_merge(
            $start,
            [
                pack('CN', NET_SSH2_MSG_CHANNEL_EOF, SFTP::CHANNEL),
                pack('CN', NET_SSH2_MSG_CHANNEL_CLOSE, SFTP::CHANNEL),
            ],
            $start,
            [
                pack('CN3CN2a*', NET_SSH2_MSG_CHANNEL_DATA, SFTP::CHANNEL, 21, 17, NET_SFTP_DATA, 0, 8, 'contents'),
                pack('CN3CN4', NET_SSH2_MSG_CHANNEL_DATA, SFTP::CHANNEL, 21, 17, NET_SFTP_STATUS, 1, NET_SFTP_STATUS_OK, 0, 0),
            ]
        ));

        $this->assertFalse($sftp->get('file.txt', false, 0, 8));
        $this->assertSame('contents', $sftp->get('file.txt', false, 0, 8));

        // SSH_FXP_INIT is the one request without a request id
        $init = pack('CN3CN', NET_SSH2_MSG_CHANNEL_DATA, 0, 9, 5, NET_SFTP_INIT, 3);
        $this->assertCount(2, array_keys($sftp->sent, $init, true));
    }

    /**
     * @return array
     */
    public static function startupSteps()
    {
        return [
            'channel open' => [0],
            'subsystem request' => [1],
            'SFTP version' => [2],
        ];
    }

    /**
     * @dataProvider startupSteps
     * @param int $answered how many steps the server answers before it stops responding
     */
    public function testTimeoutWhileStarting($answered)
    {
        list($sftp, $server) = $this->createLoggedInSFTP();
        self::writePackets($server, array_slice(self::getStartupPackets(), 0, $answered));

        for ($i = 0; $i < 2; $i++) {
            try {
                $sftp->getSupportedVersions();
                $this->fail('An exception should have been thrown');
            } catch (TimeoutException $e) {
            }
        }

        // the server's late answers arrive while something else is using the connection
        self::writePackets($server, array_slice(self::getStartupPackets(), $answered, $answered ? null : 1));
        self::writePackets($server, [
            pack('CN4', NET_SSH2_MSG_CHANNEL_OPEN_CONFIRMATION, SSH2::CHANNEL_EXEC, 1, 0x7FFFFFFF, 0x4000),
            pack('CN', NET_SSH2_MSG_CHANNEL_SUCCESS, SSH2::CHANNEL_EXEC),
            pack('CN2a*', NET_SSH2_MSG_CHANNEL_DATA, SSH2::CHANNEL_EXEC, 2, 'id'),
            pack('CN', NET_SSH2_MSG_CHANNEL_CLOSE, SSH2::CHANNEL_EXEC),
        ]);
        $this->assertSame('id', $sftp->exec('id'));

        self::writePackets($server, $answered ?
            array_merge([pack('CN', NET_SSH2_MSG_CHANNEL_CLOSE, SFTP::CHANNEL)], self::getStartupPackets()) :
            array_slice(self::getStartupPackets(), 1));
        $this->assertSame(['version' => 3], $sftp->getSupportedVersions());
        $this->assertSame(1, $sftp->getOpenChannelCount());

        $name = Strings::packSSH2('CN2ssN', NET_SFTP_NAME, 1, 1, '/home', '/home', 0);
        self::writePackets($server, [
            pack('CN3a*', NET_SSH2_MSG_CHANNEL_DATA, SFTP::CHANNEL, strlen($name) + 4, strlen($name), $name),
        ]);
        $this->assertSame('/home', $sftp->pwd());
    }

    public function testStartingAfterTimeout()
    {
        list($sftp, $server) = $this->createLoggedInSFTP();
        self::writePackets($server, [
            pack('CN4', NET_SSH2_MSG_CHANNEL_OPEN_CONFIRMATION, SSH2::CHANNEL_EXEC, 0, 0x7FFFFFFF, 0x4000),
            pack('CN', NET_SSH2_MSG_CHANNEL_SUCCESS, SSH2::CHANNEL_EXEC),
        ]);
        $sftp->exec('sleep 2');
        $this->assertTrue($sftp->isTimeout());

        self::writePackets($server, self::getStartupPackets());
        $this->assertSame(['version' => 3], $sftp->getSupportedVersions());
    }

    /**
     * @return array an SFTP object that times out after a tenth of a second, and the server's end of its connection
     */
    private function createLoggedInSFTP()
    {
        self::requireInternals(SFTP::class);

        $sftp = new ImpatientSFTP('localhost');
        self::setVar($sftp, 'bitmap', SSH2::MASK_CONNECTED | SSH2::MASK_LOGIN);
        $domain = strtoupper(substr(PHP_OS, 0, 3)) == 'WIN' ? STREAM_PF_INET : STREAM_PF_UNIX;
        list($client, $server) = stream_socket_pair($domain, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
        self::setVar($sftp, 'fsock', $client);
        $sftp->setTimeout(1);

        return [$sftp, $server];
    }

    /**
     * @return string[] the server's answers to opening the channel, requesting the subsystem and asking for its version
     */
    private static function getStartupPackets()
    {
        return [
            pack('CN4', NET_SSH2_MSG_CHANNEL_OPEN_CONFIRMATION, SFTP::CHANNEL, 0, 0x7FFFFFFF, 0x4000),
            pack('CN', NET_SSH2_MSG_CHANNEL_SUCCESS, SFTP::CHANNEL),
            pack('CN3CN', NET_SSH2_MSG_CHANNEL_DATA, SFTP::CHANNEL, 9, 5, NET_SFTP_VERSION, 3),
        ];
    }
}

/**
 * Reads the SFTP packets in $responses from memory instead of from a server
 */
class ReplySFTP extends SFTP
{
    /**
     * SFTP packets waiting to be read
     *
     * @var string[]
     */
    public $responses = [];

    /**
     * @param int $version SFTP version
     */
    public function __construct($version)
    {
        parent::__construct('localhost');

        // what logging in and starting the SFTP subsystem would have set up
        $this->bitmap = SSH2::MASK_LOGIN;
        $init = \Closure::bind(function () use ($version) {
            $this->pwd = '/home/test';
            $this->version = $version;
            $this->use_request_id = true;
        }, $this, SFTP::class);
        $init();
    }

    protected function send_channel_packet($client_channel, $data)
    {
    }

    protected function get_channel_packet($client_channel, $skip_extended = false)
    {
        if (!count($this->responses)) {
            throw new \UnexpectedValueException('No SFTP packet to read');
        }
        return array_shift($this->responses);
    }
}

class SFTPWithoutConnection extends SFTP
{
    /**
     * SSH packets that have been sent
     *
     * @var string[]
     */
    public $sent = [];

    protected function send_binary_packet($data, $logged = null)
    {
        $this->sent[] = $data;
    }
}

/**
 * Serves one directory from memory instead of a server, by answering SFTP requests on the SSH channel
 */
class ListingSFTP extends SFTP
{
    /**
     * Payloads of the SSH_FXP_NAME packets that SSH_FXP_READDIR is still to be answered with
     *
     * @var string[]
     */
    private $names;

    /**
     * SFTP packets waiting to be read
     *
     * @var string[]
     */
    private $responses = [];

    /**
     * @param string[] $names
     * @param int $version SFTP version
     */
    public function __construct($names, $version)
    {
        parent::__construct('localhost');
        $this->disableStatCache();

        // what logging in and starting the SFTP subsystem would have set up
        $this->bitmap = SSH2::MASK_LOGIN;
        $init = \Closure::bind(function () use ($version) {
            $this->pwd = '/home/test';
            $this->version = $version;
            $this->use_request_id = true;
        }, $this, SFTP::class);
        $init();

        $this->names = $names;
    }

    protected function send_channel_packet($client_channel, $data)
    {
        // with request ids, an SFTP packet is its length, its type, its request id and its payload
        switch (ord($data[4])) {
            case NET_SFTP_OPENDIR:
                $this->responses[] = pack('NCN', 15, NET_SFTP_HANDLE, 1) . Strings::packSSH2('s', 'handle');
                break;
            case NET_SFTP_READDIR:
                if (count($this->names)) {
                    $names = array_shift($this->names);
                    $this->responses[] = pack('NCN', strlen($names) + 5, NET_SFTP_NAME, 1) . $names;
                    break;
                }
                // SSH_FX_EOF with an empty error message and language tag
                $this->responses[] = pack('NCN4', 17, NET_SFTP_STATUS, 1, NET_SFTP_STATUS_EOF, 0, 0);
                break;
            case NET_SFTP_CLOSE:
                $this->responses[] = pack('NCN4', 17, NET_SFTP_STATUS, 1, NET_SFTP_STATUS_OK, 0, 0);
        }
    }

    protected function get_channel_packet($client_channel, $skip_extended = false)
    {
        if (!count($this->responses)) {
            throw new \UnexpectedValueException('No SFTP packet to read');
        }
        return array_shift($this->responses);
    }
}

/**
 * Serves a small directory tree from memory instead of a server, by answering SFTP requests on the SSH channel:
 *
 * /home/test/file.txt
 * /home/test/subdir/leaf.txt
 */
class FakeSFTP extends SFTP
{
    /**
     * Directory whose listing fails because the connection is lost
     *
     * @var string
     */
    public $interruptListingOf;

    /**
     * What has been uploaded
     *
     * @var string
     */
    public $uploaded = '';

    /**
     * SFTP packets waiting to be read
     *
     * @var string[]
     */
    private $responses = [];

    /**
     * Handles whose directory entries have been sent
     *
     * @var true[]
     */
    private $listed = [];

    public function __construct()
    {
        parent::__construct('localhost');

        // what logging in and starting the SFTP subsystem would have set up
        $this->bitmap = SSH2::MASK_LOGIN;
        $init = \Closure::bind(function () {
            $this->pwd = '/home/test';
            $this->version = 3;
        }, $this, SFTP::class);
        $init();
    }

    protected function send_channel_packet($client_channel, $data)
    {
        // without request ids, an SFTP packet is its length, its type and its payload. each request sent here
        // starts with a string: the path, or its handle, which is the path too
        $type = ord($data[4]);
        $payload = substr($data, 5);
        list($dir) = Strings::unpackSSH2('s', $payload);
        switch ($type) {
            case NET_SFTP_OPEN:
                $this->respond(NET_SFTP_HANDLE, Strings::packSSH2('s', $dir));
                break;
            case NET_SFTP_WRITE:
                // the offset is next, then the data
                list(, $chunk) = Strings::unpackSSH2('Qs', $payload);
                $this->uploaded .= $chunk;
                $this->respond(NET_SFTP_STATUS, pack('N', NET_SFTP_STATUS_OK));
                break;
            case NET_SFTP_OPENDIR:
                if ($dir === $this->interruptListingOf) {
                    throw new ConnectionClosedException("Connection lost while listing $dir");
                }
                $this->respond(NET_SFTP_HANDLE, Strings::packSSH2('s', $dir));
                break;
            case NET_SFTP_READDIR:
                if (isset($this->listed[$dir])) {
                    $this->respond(NET_SFTP_STATUS, pack('N', NET_SFTP_STATUS_EOF));
                    break;
                }
                $this->listed[$dir] = true;
                $entries = $dir == '/home/test' ? ['.', '..', 'subdir', 'file.txt'] : ['.', '..', 'leaf.txt'];
                $names = pack('N', count($entries));
                foreach ($entries as $entry) {
                    // filename, longname and attributes with just the permissions, which give the file type
                    $mode = substr($entry, -4) == '.txt' ? 0100644 : 040755;
                    $names .= Strings::packSSH2('ssNN', $entry, $entry, NET_SFTP_ATTR_PERMISSIONS, $mode);
                }
                $this->respond(NET_SFTP_NAME, $names);
                break;
            case NET_SFTP_CLOSE:
                $this->respond(NET_SFTP_STATUS, pack('N', NET_SFTP_STATUS_OK));
                break;
            default:
                throw new \UnexpectedValueException("Unexpected SFTP packet type $type");
        }
    }

    protected function get_channel_packet($client_channel, $skip_extended = false)
    {
        if (!count($this->responses)) {
            throw new \UnexpectedValueException('No SFTP packet to read');
        }
        return array_shift($this->responses);
    }

    /**
     * @param int $type
     * @param string $data
     */
    private function respond($type, $data)
    {
        $this->responses[] = pack('NCa*', strlen($data) + 1, $type, $data);
    }
}

/**
 * Answers SFTP requests on the SSH channel from memory instead of a server. OPEN and OPENDIR get a handle, and the
 * first READ or READDIR gets everything in $replies. Once nothing is left to read, reading times out.
 */
class ChannelSFTP extends SFTP
{
    /**
     * SFTP packets that are sent in reply to the first READ or READDIR
     *
     * @var string[]
     */
    public $replies = [];

    /**
     * Number of READ requests that were sent
     *
     * @var int
     */
    public $reads = 0;

    /**
     * Number of times that reading timed out
     *
     * @var int
     */
    public $timeouts = 0;

    /**
     * SFTP packets waiting to be read
     *
     * @var string[]
     */
    public $responses = [];

    public function __construct()
    {
        parent::__construct('localhost');

        // what logging in and starting the SFTP subsystem would have set up
        $this->bitmap = SSH2::MASK_LOGIN;
        $this->channel_status[self::CHANNEL] = NET_SSH2_MSG_CHANNEL_DATA;
        $init = \Closure::bind(function () {
            $this->pwd = '/home/test';
            $this->version = 3;
            $this->use_request_id = true;
        }, $this, SFTP::class);
        $init();
    }

    protected function send_channel_packet($client_channel, $data)
    {
        // with request ids, an SFTP packet is its length, its type, its request id and its payload
        $type = ord($data[4]);
        if ($type == NET_SFTP_OPEN || $type == NET_SFTP_OPENDIR) {
            $this->responses[] = pack('NCN2a*', 15, NET_SFTP_HANDLE, 1, 6, 'handle');
            return;
        }
        if ($type == NET_SFTP_READ && ++$this->reads > 2 * NET_SFTP_QUEUE_SIZE) {
            throw new \UnexpectedValueException('Too many SSH_FXP_READ requests were sent');
        }
        $this->responses = array_merge($this->responses, $this->replies);
        $this->replies = [];
    }

    protected function get_channel_packet($client_channel, $skip_extended = false)
    {
        if (!count($this->responses)) {
            $this->timeouts++;
            $this->is_timeout = true;
            return true;
        }
        return array_shift($this->responses);
    }
}

/**
 * Serves one file from memory instead of a server, by answering SFTP requests on the SSH channel
 */
class FileSFTP extends SFTP
{
    /**
     * Most bytes sent in reply to one SSH_FXP_READ
     *
     * @var int
     */
    public $maxRead = 32768;

    /**
     * Offset at which reading the file fails
     *
     * @var int
     */
    public $failAt = -1;

    /**
     * @var string
     */
    private $contents;

    /**
     * SFTP packets waiting to be read
     *
     * @var string[]
     */
    private $responses = [];

    /**
     * @param string $contents
     */
    public function __construct($contents)
    {
        parent::__construct('localhost');
        $this->contents = $contents;

        // what logging in and starting the SFTP subsystem would have set up
        $this->bitmap = SSH2::MASK_LOGIN;
        $init = \Closure::bind(function () {
            $this->pwd = '/home/test';
            $this->version = 3;
            $this->use_request_id = true;
        }, $this, SFTP::class);
        $init();
    }

    protected function send_channel_packet($client_channel, $data)
    {
        // an SFTP packet is its length, its type, its request id and its payload
        list(, $type, $id) = Strings::unpackSSH2('NCN', $data);
        switch ($type) {
            case NET_SFTP_OPEN:
                $this->respond(NET_SFTP_HANDLE, $id, Strings::packSSH2('s', 'handle'));
                break;
            case NET_SFTP_READ:
                list(, $offset, $length) = Strings::unpackSSH2('sQN', $data);
                if ($offset == $this->failAt) {
                    $this->respond(NET_SFTP_STATUS, $id, Strings::packSSH2('Nss', NET_SFTP_STATUS_FAILURE, '', ''));
                    break;
                }
                $chunk = (string) substr($this->contents, $offset, min($length, $this->maxRead));
                if ($chunk === '') {
                    $this->respond(NET_SFTP_STATUS, $id, Strings::packSSH2('Nss', NET_SFTP_STATUS_EOF, '', ''));
                    break;
                }
                $this->respond(NET_SFTP_DATA, $id, Strings::packSSH2('s', $chunk));
                break;
            case NET_SFTP_CLOSE:
                $this->respond(NET_SFTP_STATUS, $id, Strings::packSSH2('Nss', NET_SFTP_STATUS_OK, '', ''));
                break;
            default:
                throw new \UnexpectedValueException("Unexpected SFTP packet type $type");
        }
    }

    protected function get_channel_packet($client_channel, $skip_extended = false)
    {
        if (!count($this->responses)) {
            throw new \UnexpectedValueException('No SFTP packet to read');
        }
        return array_shift($this->responses);
    }

    /**
     * @param int $type
     * @param int $id
     * @param string $data
     */
    private function respond($type, $id, $data)
    {
        $this->responses[] = pack('NCNa*', strlen($data) + 5, $type, $id, $data);
    }
}

/**
 * A server that refuses SSH_FXP_REALPATH and has one file, by answering SFTP requests on the SSH channel
 */
class NoRealpathSFTP extends SFTP
{
    /**
     * Path of the last SSH_FXP_OPEN
     *
     * @var string
     */
    public $opened;

    /**
     * Paths of the SSH_FXP_REALPATH requests
     *
     * @var string[]
     */
    public $probes = [];

    /**
     * SFTP packets waiting to be read
     *
     * @var string[]
     */
    private $responses = [];

    public function __construct()
    {
        parent::__construct('localhost');

        // what logging in and getting the server's SFTP version would have set up
        $this->bitmap = SSH2::MASK_LOGIN;
        $init = \Closure::bind(function () {
            $this->partial_init = true;
            $this->defaultVersion = 3;
            $this->use_request_id = true;
        }, $this, SFTP::class);
        $init();
    }

    protected function send_channel_packet($client_channel, $data)
    {
        // an SFTP packet is its length, its type, its request id and its payload
        list(, $type, $id) = Strings::unpackSSH2('NCN', $data);
        switch ($type) {
            case NET_SFTP_REALPATH:
                $this->probes[] = Strings::unpackSSH2('s', $data)[0];
                $this->respond(NET_SFTP_STATUS, $id, Strings::packSSH2('Nss', NET_SFTP_STATUS_PERMISSION_DENIED, '', ''));
                break;
            case NET_SFTP_OPENDIR:
                $this->respond(NET_SFTP_HANDLE, $id, Strings::packSSH2('s', 'handle'));
                break;
            case NET_SFTP_OPEN:
                list($this->opened) = Strings::unpackSSH2('s', $data);
                $this->respond(NET_SFTP_HANDLE, $id, Strings::packSSH2('s', 'handle'));
                break;
            case NET_SFTP_READ:
                $this->respond(NET_SFTP_DATA, $id, Strings::packSSH2('s', 'contents'));
                break;
            case NET_SFTP_CLOSE:
                $this->respond(NET_SFTP_STATUS, $id, Strings::packSSH2('Nss', NET_SFTP_STATUS_OK, '', ''));
                break;
            default:
                throw new \UnexpectedValueException("Unexpected SFTP packet type $type");
        }
    }

    protected function get_channel_packet($client_channel, $skip_extended = false)
    {
        if (!count($this->responses)) {
            throw new \UnexpectedValueException('No SFTP packet to read');
        }
        return array_shift($this->responses);
    }

    /**
     * @param int $type
     * @param int $id
     * @param string $data
     */
    private function respond($type, $id, $data)
    {
        $this->responses[] = pack('NCNa*', strlen($data) + 5, $type, $id, $data);
    }
}

/**
 * A stream that can't be read past its first self::READABLE bytes
 */
class FailingStream
{
    const READABLE = 100000;

    /**
     * @var resource|null
     */
    public $context;

    /**
     * @var int
     */
    private $position = 0;

    public function stream_open($path, $mode, $options, &$opened_path)
    {
        return true;
    }

    public function stream_read($count)
    {
        $count = min($count, self::READABLE - $this->position);
        if (!$count) {
            return false;
        }
        $this->position += $count;
        return str_repeat('a', $count);
    }

    public function stream_eof()
    {
        return false;
    }

    public function stream_stat()
    {
        return ['size' => 2 * self::READABLE];
    }
}

/**
 * Waits a tenth of a second at most for the server, for tests that wait for a timeout
 */
class ImpatientSFTP extends SFTP
{
    protected function get_channel_packet($client_channel, $skip_extended = false)
    {
        $this->curTimeout = min($this->curTimeout, 0.1);
        return parent::get_channel_packet($client_channel, $skip_extended);
    }
}
