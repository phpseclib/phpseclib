<?php

use phpseclib\Net\SFTP;
use phpseclib\Net\SSH2;

class Unit_Net_SFTPUnitTest extends PhpseclibTestCase
{
    public function testRawlistWithAttributes()
    {
        self::requireInternals('phpseclib\Net\SFTP');

        // two files with a name, a longname and SFTPv3 attributes. the first has a size, a uid and a gid, permissions
        // and an access and a modification time. the second has permissions and one extended attribute
        $names = pack('N', 2) .
            pack('Na*Na*N', 8, 'file.txt', 12, '-rw-r--r-- 1', 0xF) .
            pack('N7', 0, 1234, 1000, 1000, 0100644, 1700000000, 1700000001) .
            pack('Na*Na*a*', 3, 'dir', 12, 'drwxr-xr-x 2', "\x80\0\0\4") .
            pack('N2', 040755, 1) . pack('Na*Na*', 3, 'key', 5, 'value');
        $sftp = new SFTPUnitTest_ListingSFTP(array($names), 3);

        $list = $sftp->rawlist('.');
        $this->assertSame(array('file.txt', 'dir'), array_keys($list));
        $this->assertSame(1234, $list['file.txt']['size']);
        $this->assertSame(1000, $list['file.txt']['gid']);
        $this->assertSame(1700000001, $list['file.txt']['mtime']);
        $this->assertSame(NET_SFTP_TYPE_DIRECTORY, $list['dir']['type']);
        $this->assertSame('value', $list['dir']['key']);

        // SFTPv6 has no longname. this file has a type, which is regular file, a size, an owner and a group
        $names = pack('N', 1) . pack('Na*NC', 8, 'file.txt', 0x81, 1) .
            pack('N2', 0, 1234) . pack('Na*Na*', 4, 'user', 5, 'group');
        $sftp = new SFTPUnitTest_ListingSFTP(array($names), 6);

        $list = $sftp->rawlist('.');
        $this->assertSame(1234, $list['file.txt']['size']);
        $this->assertSame('user', $list['file.txt']['owner']);
    }

    public function testRawlistWithManyFilesInOnePacket()
    {
        self::requireInternals('phpseclib\Net\SFTP');

        // 150000 files with a one byte name, an empty longname and no attributes, in packets of 1000 files and then
        // in one packet
        $names = pack('N', 1000) . str_repeat(pack('Na*N2', 1, 'a', 0, 0), 1000);
        $sftp = new SFTPUnitTest_ListingSFTP(array_fill(0, 150000 / 1000, $names), 3);
        $start = microtime(true);
        $this->assertSame(array('a'), $sftp->nlist('.'));
        $manyPackets = microtime(true) - $start;

        $names = pack('N', 150000) . str_repeat(pack('Na*N2', 1, 'a', 0, 0), 150000);
        $sftp = new SFTPUnitTest_ListingSFTP(array($names), 3);
        $start = microtime(true);
        $this->assertSame(array('a'), $sftp->nlist('.'));
        $onePacket = microtime(true) - $start;

        $this->assertLessThan(
            5 * $manyPackets,
            $onePacket,
            'Failed asserting that the time it takes to list a file does not grow with the size of the packet'
        );
    }

    public function testRecursiveRawlist()
    {
        self::requireInternals('phpseclib\Net\SFTP');

        $sftp = new SFTPUnitTest_FakeSFTP();

        $list = $sftp->rawlist('.', true);

        $this->assertSame(array('.', '..', 'subdir', 'file.txt'), array_keys($list));
        $this->assertSame(array('.', 'leaf.txt'), array_keys($list['subdir']));
    }

    public function testRawlistAfterInterruptedRecursiveRawlist()
    {
        self::requireInternals('phpseclib\Net\SFTP');

        $sftp = new SFTPUnitTest_FakeSFTP();
        $sftp->interruptListingOf = './subdir';
        try {
            $sftp->rawlist('.', true);
        } catch (SFTPUnitTest_ListingInterrupted $e) {
        }
        $this->assertTrue(isset($e), 'Failed asserting that the recursive listing was interrupted');

        $sftp = new SFTPUnitTest_FakeSFTP();
        $this->assertArrayHasKey(
            '..',
            $sftp->rawlist('.', true),
            'Failed asserting that an interrupted recursive rawlist() does not affect later ones'
        );
    }

    public function testGetWithShortReads()
    {
        self::requireInternals('phpseclib\Net\SFTP');

        $contents = implode(',', range(1, 20000));

        $sftp = new SFTPUnitTest_FileSFTP($contents);
        $this->assertSame($contents, $sftp->get('file.txt'));

        $sftp = new SFTPUnitTest_FileSFTP($contents);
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
        self::requireInternals('phpseclib\Net\SFTP');

        $contents = implode(',', range(1, 20000));

        $sftp = new SFTPUnitTest_FileSFTP($contents);
        $sftp->failAt = 65536;
        $this->assertFalse(
            $sftp->get('file.txt'),
            'Failed asserting that get() fails if the server could not read all of the file'
        );
        $this->assertSame('NET_SFTP_STATUS_FAILURE: ', $sftp->getLastSFTPError());
        $this->assertSame(substr($contents, 0, 65536), $sftp->get('file.txt', false, 0, 65536));

        $sftp = new SFTPUnitTest_FileSFTP($contents);
        $sftp->failAt = 0;
        $this->assertFalse($sftp->get('file.txt'));
    }

    public function testGetWithFailedLocalWrite()
    {
        self::requireInternals('phpseclib\Net\SFTP');

        $contents = implode(',', range(1, 20000));
        $sftp = new SFTPUnitTest_FileSFTP($contents);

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
        self::requireInternals('phpseclib\Net\SFTP');

        $sftp = new SFTPUnitTest_ReplySFTP(6);
        // the reply to OPEN, then the reply to READ, which has the data and, as SFTPv6 allows, an end-of-file flag,
        // then SSH_FX_OK with an empty error message and language tag as the reply to CLOSE
        $sftp->responses = array(
            pack('NCN2a*', 15, NET_SFTP_HANDLE, 1, 6, 'handle'),
            pack('NCN2a*C', 15, NET_SFTP_DATA, 0, 5, 'hello', 1),
            pack('NCN4', 17, NET_SFTP_STATUS, 1, NET_SFTP_STATUS_OK, 0, 0)
        );

        $this->assertSame('hello', $sftp->get('file.txt', false, 0, 5));
    }

    public function testPutWithFailedLocalRead()
    {
        self::requireInternals('phpseclib\Net\SFTP');

        if (!in_array('failingstream', stream_get_wrappers())) {
            stream_wrapper_register('failingstream', 'SFTPUnitTest_FailingStream');
        }
        $contents = str_repeat('a', 100000);

        $sftp = new SFTPUnitTest_UploadSFTP();
        $fp = fopen('php://memory', 'w+');
        fwrite($fp, $contents);
        rewind($fp);
        $this->assertTrue($sftp->put('file.txt', $fp));
        $this->assertSame($contents, $sftp->uploaded);

        $sftp = new SFTPUnitTest_UploadSFTP();
        $this->assertTrue($sftp->put('file.txt', fopen('php://memory', 'r')));
        $this->assertSame('', $sftp->uploaded);

        $sftp = new SFTPUnitTest_UploadSFTP();
        $this->assertFalse(
            $sftp->put('file.txt', fopen('failingstream://', 'r')),
            'Failed asserting that put() fails if what it was uploading could not be read'
        );
        $this->assertSame($contents, $sftp->uploaded);
    }

    public function testGetAfterServerClosesChannel()
    {
        self::requireInternals('phpseclib\Net\SFTP');

        $sftp = new SFTPUnitTest_SFTPWithoutConnection('localhost');
        // a channel is opened, SFTP is started on it and get() opens the file
        $start = array(
            pack('CN4', NET_SSH2_MSG_CHANNEL_OPEN_CONFIRMATION, SFTP::CHANNEL, 0, 0x7FFFFFFF, 0x4000),
            pack('CN', NET_SSH2_MSG_CHANNEL_SUCCESS, SFTP::CHANNEL),
            pack('CN3CN', NET_SSH2_MSG_CHANNEL_DATA, SFTP::CHANNEL, 9, 5, NET_SFTP_VERSION, 3),
            pack('CN3CN3a*N2', NET_SSH2_MSG_CHANNEL_DATA, SFTP::CHANNEL, 35, 31, NET_SFTP_NAME, 1, 1, 10, '/home/test', 0, 0),
            pack('CN3CN2a*', NET_SSH2_MSG_CHANNEL_DATA, SFTP::CHANNEL, 19, 15, NET_SFTP_HANDLE, 1, 6, 'handle')
        );
        $sftp->bitmap = SSH2::MASK_LOGIN;
        $sftp->fsock = fopen('php://memory', 'r');
        $sftp->kex_buffer = array_merge(
            $start,
            array(
                pack('CN', NET_SSH2_MSG_CHANNEL_EOF, SFTP::CHANNEL),
                pack('CN', NET_SSH2_MSG_CHANNEL_CLOSE, SFTP::CHANNEL)
            ),
            $start,
            array(
                pack('CN3CN2a*', NET_SSH2_MSG_CHANNEL_DATA, SFTP::CHANNEL, 21, 17, NET_SFTP_DATA, 0, 8, 'contents'),
                pack('CN3CN4', NET_SSH2_MSG_CHANNEL_DATA, SFTP::CHANNEL, 21, 17, NET_SFTP_STATUS, 1, NET_SFTP_STATUS_OK, 0, 0)
            )
        );

        $this->assertFalse($sftp->get('file.txt', false, 0, 8));
        $this->assertSame('contents', $sftp->get('file.txt', false, 0, 8));

        // SSH_FXP_INIT is the one request without a request id
        $init = pack('CN3CN', NET_SSH2_MSG_CHANNEL_DATA, 0, 9, 5, NET_SFTP_INIT, 3);
        $this->assertCount(2, array_keys($sftp->sent, $init, true));
    }

    public function testGetStopsAtReadThatTimesOut()
    {
        self::requireInternals('phpseclib\Net\SFTP');

        $sftp = new SFTPUnitTest_ChannelSFTP();

        // the @ hides the notice that the reply wasn't the expected one
        $this->assertFalse(@$sftp->get('file.txt'));
        $this->assertSame(NET_SFTP_QUEUE_SIZE, $sftp->reads, 'Failed asserting that get() does not send more requests');
        $this->assertSame(1, $sftp->timeouts);
    }

    public function testGetStopsAtRemainingReplyThatTimesOut()
    {
        self::requireInternals('phpseclib\Net\SFTP');

        $sftp = new SFTPUnitTest_ChannelSFTP();
        // the first request is replied to with SSH_FX_EOF and an empty error message and language tag
        $sftp->replies = array(pack('NCN4', 17, NET_SFTP_STATUS, 0, NET_SFTP_STATUS_EOF, 0, 0));

        $this->assertFalse(@$sftp->get('file.txt'));
        $this->assertSame(1, $sftp->timeouts);
    }

    public function testGetStopsAtRepliesToRequestsThatWereNotSent()
    {
        self::requireInternals('phpseclib\\Net\\SFTP');

        $sftp = new SFTPUnitTest_ChannelSFTP();
        // none of these replies has a request id that get() uses
        for ($i = 0; $i < 100; $i++) {
            $sftp->replies[] = pack('NCN4', 17, NET_SFTP_STATUS, 1000 + $i, NET_SFTP_STATUS_OK, 0, 0);
        }

        $this->assertFalse(@$sftp->get('file.txt'));
        $this->assertCount(
            100 - NET_SFTP_QUEUE_SIZE,
            $sftp->responses,
            'Failed asserting that get() reads no more replies than it sent requests'
        );
    }

    public function testGetStopsAtPacketThatIsTooLong()
    {
        self::requireInternals('phpseclib\Net\SFTP');

        $sftp = new SFTPUnitTest_ChannelSFTP();
        // the reply to the first request says it has 1 GiB of data. what follows is the start of that data
        $sftp->replies = array(pack('NCN2', 0x40000009, NET_SFTP_DATA, 0, 0x40000000), 'a', 'a');

        $this->assertFalse(@$sftp->get('file.txt'));
        $this->assertCount(2, $sftp->responses, 'Failed asserting that get() does not read the rest of the packet');

        $this->assertFalse($sftp->stat('file.txt'));
        $this->assertCount(2, $sftp->responses, 'Failed asserting that the rest of the packet is not read as a reply');
    }

    public function testRawlistWithLongPacket()
    {
        self::requireInternals('phpseclib\Net\SFTP');

        $sftp = new SFTPUnitTest_ChannelSFTP();
        $sftp->disableStatCache();
        // one file, whose longname makes the packet longer than any other packet may be, then SSH_FX_EOF with an
        // empty error message and language tag, then the same with SSH_FX_OK as the reply to CLOSE
        $longname = str_repeat('a', 512 * 1024);
        $sftp->replies = array(
            pack('NCN3a*', strlen($longname) + 29, NET_SFTP_NAME, 1, 1, 8, 'file.txt') .
                pack('Na*N', strlen($longname), $longname, 0),
            pack('NCN4', 17, NET_SFTP_STATUS, 1, NET_SFTP_STATUS_EOF, 0, 0),
            pack('NCN4', 17, NET_SFTP_STATUS, 1, NET_SFTP_STATUS_OK, 0, 0)
        );

        $this->assertSame(array('file.txt'), array_keys($sftp->rawlist('.')));
    }

    public function testLongPacketThatIsNotDirectoryListing()
    {
        self::requireInternals('phpseclib\Net\SFTP');

        $sftp = new SFTPUnitTest_ChannelSFTP();
        // a reply to READDIR that is too long and isn't SSH_FXP_NAME. the length arrives before the type does
        $sftp->replies = array(pack('N', 256 * 1024 + 1), pack('CN', NET_SFTP_STATUS, 1));

        $this->assertFalse(@$sftp->rawlist('.'));
        $this->assertFalse($sftp->isAuthenticated(), 'Failed asserting that the packet was rejected');
        $this->assertSame(0, $sftp->timeouts, 'Failed asserting that rawlist() does not read the rest of the packet');
    }

    public function testRawlistWithPacketThatIsTooLong()
    {
        self::requireInternals('phpseclib\Net\SFTP');

        $sftp = new SFTPUnitTest_ChannelSFTP();
        // a directory listing of 16 MiB is read, which here ends with there being no more of it
        $sftp->replies = array(pack('N', 0x1000000), pack('CN', NET_SFTP_NAME, 1));

        $this->assertFalse(@$sftp->rawlist('.'));
        $this->assertTrue($sftp->isAuthenticated(), 'Failed asserting that the packet was not rejected');
        $this->assertSame(1, $sftp->timeouts);

        $sftp = new SFTPUnitTest_ChannelSFTP();
        $sftp->replies = array(pack('NCN', 0x1000001, NET_SFTP_NAME, 1));

        $this->assertFalse(@$sftp->rawlist('.'));
        $this->assertFalse($sftp->isAuthenticated(), 'Failed asserting that the packet was rejected');
        $this->assertSame(0, $sftp->timeouts, 'Failed asserting that rawlist() does not read the rest of the packet');
    }

    public function testArbitraryLengthPackets()
    {
        self::requireInternals('phpseclib\Net\SFTP');

        $sftp = new SFTPUnitTest_ChannelSFTP();
        $sftp->enableArbitraryLengthPackets();
        $message = str_repeat('a', 512 * 1024);
        $sftp->replies = array(
            pack('NCN2', strlen($message) + 17, NET_SFTP_STATUS, 1, NET_SFTP_STATUS_FAILURE) .
                pack('Na*N', strlen($message), $message, 0)
        );

        $this->assertFalse($sftp->readlink('link'));
        $this->assertSame('NET_SFTP_STATUS_FAILURE: ' . $message, $sftp->getLastSFTPError());

        $sftp = new SFTPUnitTest_ChannelSFTP();
        $sftp->enableArbitraryLengthPackets();
        // a directory listing that says it's 1 GiB long is read, which here ends with there being no more of it
        $sftp->replies = array(pack('NCN', 0x40000000, NET_SFTP_NAME, 1));

        $this->assertFalse(@$sftp->rawlist('.'));
        $this->assertTrue($sftp->isAuthenticated(), 'Failed asserting that the packet was not rejected');
        $this->assertSame(1, $sftp->timeouts);
    }
}

class SFTPUnitTest_ListingInterrupted extends Exception
{
}

/**
 * Reads the SFTP packets in $responses from memory instead of from a server
 */
class SFTPUnitTest_ReplySFTP extends SFTP
{
    /**
     * SFTP packets waiting to be read
     */
    var $responses = array();

    /**
     * @param int $version SFTP version
     */
    function __construct($version)
    {
        parent::__construct('localhost');

        // what logging in and starting the SFTP subsystem would have set up
        $this->bitmap = self::MASK_LOGIN;
        $this->pwd = '/home/test';
        $this->version = $version;
        $this->use_request_id = true;
    }

    function _send_channel_packet($client_channel, $data)
    {
        return true;
    }

    function _get_channel_packet($client_channel, $skip_extended = false)
    {
        if (!count($this->responses)) {
            throw new Exception('No SFTP packet to read');
        }
        return array_shift($this->responses);
    }
}

/**
 * Serves one directory from memory instead of a server, by answering SFTP requests on the SSH channel
 */
class SFTPUnitTest_ListingSFTP extends SFTP
{
    /**
     * Payloads of the SSH_FXP_NAME packets that SSH_FXP_READDIR is still to be answered with
     */
    var $names;

    /**
     * SFTP packets waiting to be read
     */
    var $responses = array();

    /**
     * @param string[] $names
     * @param int $version SFTP version
     */
    function __construct($names, $version)
    {
        parent::__construct('localhost');
        $this->disableStatCache();

        // what logging in and starting the SFTP subsystem would have set up
        $this->bitmap = self::MASK_LOGIN;
        $this->pwd = '/home/test';
        $this->version = $version;
        $this->use_request_id = true;

        $this->names = $names;
    }

    function _send_channel_packet($client_channel, $data)
    {
        // with request ids, an SFTP packet is its length, its type, its request id and its payload
        switch (ord($data[4])) {
            case NET_SFTP_OPENDIR:
                $this->responses[] = pack('NCN2a*', 15, NET_SFTP_HANDLE, 1, 6, 'handle');
                break;
            case NET_SFTP_READDIR:
                if (count($this->names)) {
                    $names = array_shift($this->names);
                    $this->responses[] = pack('NCNa*', strlen($names) + 5, NET_SFTP_NAME, 1, $names);
                    break;
                }
                // SSH_FX_EOF with an empty error message and language tag
                $this->responses[] = pack('NCN4', 17, NET_SFTP_STATUS, 1, NET_SFTP_STATUS_EOF, 0, 0);
                break;
            case NET_SFTP_CLOSE:
                $this->responses[] = pack('NCN4', 17, NET_SFTP_STATUS, 1, NET_SFTP_STATUS_OK, 0, 0);
        }
        return true;
    }

    function _get_channel_packet($client_channel, $skip_extended = false)
    {
        if (!count($this->responses)) {
            throw new Exception('No SFTP packet to read');
        }
        return array_shift($this->responses);
    }
}

/**
 * Serves a small directory tree from memory instead of a server:
 *
 * ./file.txt
 * ./subdir/leaf.txt
 */
class SFTPUnitTest_FakeSFTP extends SFTP
{
    /**
     * Directory whose listing fails, eg. because the connection is lost while it's being read
     */
    var $interruptListingOf;

    function __construct()
    {
        parent::__construct('localhost');
        $this->disableStatCache();
    }

    function _list($dir, $raw = true)
    {
        if ($dir === $this->interruptListingOf) {
            throw new SFTPUnitTest_ListingInterrupted("Connection lost while listing $dir");
        }

        $entries = $dir == '.' ?
            array('.', '..', 'subdir', 'file.txt') :
            array('.', '..', 'leaf.txt');
        $files = array();
        foreach ($entries as $entry) {
            $files[$entry] = array('filename' => $entry);
        }
        return $files;
    }

    function lstat($filename)
    {
        return array('type' => basename($filename) == 'subdir' ? NET_SFTP_TYPE_DIRECTORY : NET_SFTP_TYPE_REGULAR);
    }
}

class SFTPUnitTest_SFTPWithoutConnection extends SFTP
{
    /**
     * SSH packets that have been sent
     */
    var $sent = array();

    function _send_binary_packet($data, $logged = null)
    {
        $this->sent[] = $data;
        return true;
    }
}

/**
 * Answers SFTP requests on the SSH channel from memory instead of a server. OPEN and OPENDIR get a handle, and the
 * first READ or READDIR gets everything in $replies. Once nothing is left to read, reading times out.
 */
class SFTPUnitTest_ChannelSFTP extends SFTP
{
    /**
     * SFTP packets that are sent in reply to the first READ or READDIR
     */
    var $replies = array();

    /**
     * Number of READ requests that were sent
     */
    var $reads = 0;

    /**
     * Number of times that reading timed out
     */
    var $timeouts = 0;

    /**
     * SFTP packets waiting to be read
     */
    var $responses = array();

    function __construct()
    {
        parent::__construct('localhost');

        // what logging in and starting the SFTP subsystem would have set up
        $this->bitmap = SSH2::MASK_LOGIN;
        $this->channel_status[self::CHANNEL] = NET_SSH2_MSG_CHANNEL_DATA;
        $this->pwd = '/home/test';
        $this->version = 3;
        $this->use_request_id = true;
    }

    function _send_channel_packet($client_channel, $data)
    {
        // with request ids, an SFTP packet is its length, its type, its request id and its payload
        $type = ord($data[4]);
        if ($type == NET_SFTP_OPEN || $type == NET_SFTP_OPENDIR) {
            $this->responses[] = pack('NCN2a*', 15, NET_SFTP_HANDLE, 1, 6, 'handle');
            return true;
        }
        if ($type == NET_SFTP_READ && ++$this->reads > 2 * NET_SFTP_QUEUE_SIZE) {
            throw new Exception('Too many SSH_FXP_READ requests were sent');
        }
        $this->responses = array_merge($this->responses, $this->replies);
        $this->replies = array();
        return true;
    }

    function _get_channel_packet($client_channel, $skip_extended = false)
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
class SFTPUnitTest_FileSFTP extends SFTP
{
    var $contents;

    /**
     * Most bytes sent in reply to one SSH_FXP_READ
     */
    var $maxRead = 32768;

    /**
     * Offset at which reading the file fails
     */
    var $failAt = -1;

    /**
     * SFTP packets waiting to be read
     */
    var $responses = '';

    function __construct($contents)
    {
        parent::__construct('localhost');
        $this->contents = $contents;

        // what logging in and starting the SFTP subsystem would have set up
        $this->bitmap = self::MASK_LOGIN;
        $this->pwd = '/home/test';
        $this->version = 3;
        $this->use_request_id = true;
    }

    function _send_channel_packet($client_channel, $data)
    {
        // an SFTP packet is its length, its type, its request id and its payload
        extract(unpack('Ctype/Nid', substr($data, 4)));
        switch ($type) {
            case NET_SFTP_OPEN:
                $this->_respond(NET_SFTP_HANDLE, $id, pack('Na*', 6, 'handle'));
                break;
            case NET_SFTP_READ:
                // the payload is the handle, the offset as two 32-bit integers and the length
                extract(unpack('Noffset/Nlength', substr($data, 23)));
                if ($offset == $this->failAt) {
                    $this->_respond(NET_SFTP_STATUS, $id, pack('N3', NET_SFTP_STATUS_FAILURE, 0, 0));
                    break;
                }
                $chunk = (string) substr($this->contents, $offset, min($length, $this->maxRead));
                if ($chunk === '') {
                    $this->_respond(NET_SFTP_STATUS, $id, pack('N3', NET_SFTP_STATUS_EOF, 0, 0));
                    break;
                }
                $this->_respond(NET_SFTP_DATA, $id, pack('Na*', strlen($chunk), $chunk));
                break;
            case NET_SFTP_CLOSE:
                $this->_respond(NET_SFTP_STATUS, $id, pack('N3', NET_SFTP_STATUS_OK, 0, 0));
        }
        return true;
    }

    function _get_channel_packet($client_channel, $skip_extended = false)
    {
        if (!strlen($this->responses)) {
            return false;
        }
        $responses = $this->responses;
        $this->responses = '';
        return $responses;
    }

    function _respond($type, $id, $data)
    {
        $this->responses.= pack('NCNa*', strlen($data) + 5, $type, $id, $data);
    }
}

/**
 * Keeps what is uploaded in memory instead of sending it to a server, by answering SFTP requests on the SSH channel
 */
class SFTPUnitTest_UploadSFTP extends SFTP
{
    var $uploaded = '';

    /**
     * SFTP packets waiting to be read
     */
    var $responses = '';

    function __construct()
    {
        parent::__construct('localhost');

        // what logging in and starting the SFTP subsystem would have set up
        $this->bitmap = SSH2::MASK_LOGIN;
        $this->pwd = '/home/test';
        $this->version = 3;
    }

    function _send_channel_packet($client_channel, $data)
    {
        // without request ids, an SFTP packet is its length, its type and its payload
        $type = ord($data[4]);
        switch ($type) {
            case NET_SFTP_OPEN:
                $this->_respond(NET_SFTP_HANDLE, pack('Na*', 6, 'handle'));
                break;
            case NET_SFTP_WRITE:
                // the payload is the handle, the offset as two 32-bit integers, and the data
                $this->uploaded.= substr($data, 27);
                // fall-through
            case NET_SFTP_CLOSE:
                $this->_respond(NET_SFTP_STATUS, pack('N', NET_SFTP_STATUS_OK));
        }
        return true;
    }

    function _get_channel_packet($client_channel, $skip_extended = false)
    {
        if (!strlen($this->responses)) {
            return false;
        }
        $responses = $this->responses;
        $this->responses = '';
        return $responses;
    }

    function _respond($type, $data)
    {
        $this->responses.= pack('NCa*', strlen($data) + 1, $type, $data);
    }
}

/**
 * A stream that can't be read past its first 100000 bytes
 */
class SFTPUnitTest_FailingStream
{
    var $context;

    var $position = 0;

    function stream_open($path, $mode, $options, &$opened_path)
    {
        return true;
    }

    function stream_read($count)
    {
        $count = min($count, 100000 - $this->position);
        if (!$count) {
            return false;
        }
        $this->position+= $count;
        return str_repeat('a', $count);
    }

    function stream_eof()
    {
        return false;
    }

    function stream_stat()
    {
        return array('size' => 200000);
    }
}
