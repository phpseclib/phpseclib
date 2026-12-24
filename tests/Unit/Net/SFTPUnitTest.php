<?php

use phpseclib\Net\SFTP;

class Unit_Net_SFTPUnitTest extends PhpseclibTestCase
{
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
<<<<<<< HEAD
        self::requireInternals('phpseclib\Net\SFTP');
=======
        self::requireInternals('Net_SFTP');
>>>>>>> 1.0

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
<<<<<<< HEAD
        self::requireInternals('phpseclib\Net\SFTP');
=======
        self::requireInternals('Net_SFTP');
>>>>>>> 1.0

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
<<<<<<< HEAD
        self::requireInternals('phpseclib\Net\SFTP');
=======
        self::requireInternals('Net_SFTP');
>>>>>>> 1.0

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
<<<<<<< HEAD
        self::requireInternals('phpseclib\Net\SFTP');
=======
        self::requireInternals('Net_SFTP');
>>>>>>> 1.0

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
}

class SFTPUnitTest_ListingInterrupted extends Exception
{
}

/**
 * Reads the SFTP packets in $responses from memory instead of from a server
 */
<<<<<<< HEAD
class SFTPUnitTest_ReplySFTP extends SFTP
=======
class SFTPUnitTest_ReplySFTP extends Net_SFTP
>>>>>>> 1.0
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
<<<<<<< HEAD
        $this->bitmap = self::MASK_LOGIN;
=======
        $this->bitmap = NET_SSH2_MASK_LOGIN;
>>>>>>> 1.0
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

/**
 * Serves one file from memory instead of a server, by answering SFTP requests on the SSH channel
 */
<<<<<<< HEAD
class SFTPUnitTest_FileSFTP extends SFTP
=======
class SFTPUnitTest_FileSFTP extends Net_SFTP
>>>>>>> 1.0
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
<<<<<<< HEAD
        $this->bitmap = self::MASK_LOGIN;
=======
        $this->bitmap = NET_SSH2_MASK_LOGIN;
>>>>>>> 1.0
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
