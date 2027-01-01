<?php

declare(strict_types=1);

namespace phpseclib4\Tests\Unit\Net;

use PHPUnit\Framework\Attributes\DataProvider;
use phpseclib4\Common\Functions\Strings;
use phpseclib4\Exception\ConnectionClosedException;
use phpseclib4\Exception\FileSystemException;
use phpseclib4\Exception\InvalidStateException;
use phpseclib4\Exception\TimeoutException;
use phpseclib4\Exception\UnexpectedSFTPPacketException;
use phpseclib4\Exception\UnexpectedValueException;
use phpseclib4\Net\SFTP;
use phpseclib4\Net\SFTP\Attribute;
use phpseclib4\Net\SFTP\FileType;
use phpseclib4\Net\SFTP\PacketType;
use phpseclib4\Net\SFTP\StatusCode;
use phpseclib4\Net\SSH2;
use phpseclib4\Net\SSH2\MessageType;
use phpseclib4\Tests\PhpseclibTestCase;

use function array_fill;
use function array_keys;
use function array_merge;
use function array_search;
use function array_shift;
use function array_slice;
use function count;
use function end;
use function fopen;
use function fwrite;
use function implode;
use function in_array;
use function microtime;
use function min;
use function ord;
use function pack;
use function range;
use function rewind;
use function str_ends_with;
use function str_repeat;
use function stream_get_contents;
use function stream_get_wrappers;
use function stream_socket_pair;
use function stream_wrapper_register;
use function strlen;
use function strtoupper;
use function substr;

final class SFTPUnitTest extends PhpseclibTestCase
{
    private static function createSortableSFTP(): SFTP
    {
        $names = pack('N', 3);
        $names .= Strings::packSSH2('sNCss', 'b', Attribute::OWNERGROUP, FileType::REGULAR, 'bob', 'staff');
        $names .= Strings::packSSH2('sNCss', 'a', Attribute::OWNERGROUP, FileType::REGULAR, 'alice', 'users');
        $names .= Strings::packSSH2('sNCss', 'dir', Attribute::OWNERGROUP, FileType::DIRECTORY, 'root', 'root');
        return self::createScriptedSFTP(4, [
            pack('NCN', 15, PacketType::HANDLE, 1) . Strings::packSSH2('s', 'handle'),
            pack('NCN', 5 + strlen($names), PacketType::NAME, 1) . $names,
            pack('NCN4', 17, PacketType::STATUS, 1, StatusCode::EOF, 0, 0),
            pack('NCN4', 17, PacketType::STATUS, 1, StatusCode::OK, 0, 0),
        ]);
    }

    public function testListOrderByOwnerAndGroup(): void
    {
        $sftp = self::createSortableSFTP();
        $sftp->setListOrder('owner', SORT_ASC);
        $this->assertSame(['dir', 'a', 'b'], $sftp->nlist());

        $sftp = self::createSortableSFTP();
        $sftp->setListOrder('group', SORT_DESC);
        $this->assertSame(['dir', 'a', 'b'], array_keys($sftp->rawlist()));
    }

    public function testListDirectoriesFirstWithoutSortingFiles(): void
    {
        $sftp = self::createSortableSFTP();
        $sftp->setListOrder(true);
        $this->assertSame(['dir', 'b', 'a'], $sftp->nlist());
    }

    public function testCachedLookupWithEquivalentPaths(): void
    {
        $sftp = self::createSFTP();
        $sftp->rawlist('.', true);

        $expected = $sftp->lstat('subdir/leaf.txt');
        $this->assertSame(FileType::REGULAR, $expected['type']);
        $this->assertSame($expected, $sftp->lstat('/home/test/subdir/leaf.txt'));
        $this->assertSame($expected, $sftp->lstat('./subdir/../subdir//leaf.txt/'));
    }

    public function testRecursiveRawlist(): void
    {
        $sftp = self::createSFTP();

        $list = $sftp->rawlist('.', true);

        $this->assertSame(['.', '..', 'subdir', 'file.txt'], array_keys($list));
        $this->assertSame(['.', 'leaf.txt'], array_keys($list['subdir']));
    }

    public function testListingIgnoresInvalidNames(): void
    {
        // names a real server can't return. a malicious one could use them to get an application to build a path
        // outside of the directory it thinks it's working in
        $invalid = ['../../../tmp/evil.txt', "evil\0.txt", ''];

        $sftp = self::createSFTP(null, $invalid);
        $this->assertSame(['.', '..', 'subdir', 'file.txt'], array_keys($sftp->rawlist('.')));

        $sftp = self::createSFTP(null, $invalid);
        $this->assertSame(['.', '..', 'subdir/.', 'subdir/..', 'subdir/leaf.txt', 'file.txt'], $sftp->nlist('.', true));
    }

    public function testRawlistAfterInterruptedRecursiveRawlist(): void
    {
        $sftp = self::createSFTP('/home/test/subdir');
        try {
            $sftp->rawlist('.', true);
        } catch (ConnectionClosedException $e) {
        }
        $this->assertTrue(isset($e), 'Failed asserting that the recursive listing was interrupted');

        $sftp = self::createSFTP();
        $this->assertArrayHasKey(
            '..',
            $sftp->rawlist('.', true),
            'Failed asserting that an interrupted recursive rawlist() does not affect later ones'
        );
    }

    /**
     * @return array<string, array{int}>
     */
    public static function startupSteps(): array
    {
        return [
            'channel open' => [0],
            'subsystem request' => [1],
            'SFTP version' => [2],
        ];
    }

    /**
     * @param int $answered how many steps the server answers before it stops responding
     */
    #[DataProvider('startupSteps')]
    public function testTimeoutWhileStarting(int $answered): void
    {
        [$sftp, $server] = $this->createLoggedInSFTP();
        self::writePackets($server, array_slice(self::getStartupPackets(), 0, $answered));

        for ($i = 0; $i < 2; $i++) {
            try {
                $sftp->getSupportedVersions();
                $this->fail('An exception should have been thrown');
            } catch (TimeoutException) {
            }
        }

        // the server's late answers arrive while something else is using the connection
        self::writePackets($server, array_slice(self::getStartupPackets(), $answered, $answered ? null : 1));
        self::writePackets($server, [
            pack('CN4', MessageType::CHANNEL_OPEN_CONFIRMATION, SSH2::CHANNEL_EXEC, 1, 0x7FFFFFFF, 0x4000),
            pack('CN', MessageType::CHANNEL_SUCCESS, SSH2::CHANNEL_EXEC),
            pack('CN2a*', MessageType::CHANNEL_DATA, SSH2::CHANNEL_EXEC, 2, 'id'),
            pack('CN', MessageType::CHANNEL_CLOSE, SSH2::CHANNEL_EXEC),
        ]);
        $this->assertSame('id', $sftp->exec('id'));

        self::writePackets($server, $answered ?
            array_merge([pack('CN', MessageType::CHANNEL_CLOSE, SFTP::CHANNEL)], self::getStartupPackets()) :
            array_slice(self::getStartupPackets(), 1));
        $this->assertSame(['version' => 3], $sftp->getSupportedVersions());
        $this->assertSame(1, $sftp->getOpenChannelCount());

        $name = Strings::packSSH2('CN2ssN', PacketType::NAME, 1, 1, '/home', '/home', 0);
        self::writePackets($server, [
            pack('CN3a*', MessageType::CHANNEL_DATA, SFTP::CHANNEL, strlen($name) + 4, strlen($name), $name),
        ]);
        $this->assertSame('/home', $sftp->pwd());
    }

    public function testStartingAfterTimeout(): void
    {
        [$sftp, $server] = $this->createLoggedInSFTP();
        self::writePackets($server, [
            pack('CN4', MessageType::CHANNEL_OPEN_CONFIRMATION, SSH2::CHANNEL_EXEC, 0, 0x7FFFFFFF, 0x4000),
            pack('CN', MessageType::CHANNEL_SUCCESS, SSH2::CHANNEL_EXEC),
        ]);
        $sftp->exec('sleep 2');
        $this->assertTrue($sftp->isTimeout());

        self::writePackets($server, self::getStartupPackets());
        $this->assertSame(['version' => 3], $sftp->getSupportedVersions());
    }

    /**
     * @return array{SFTP, resource} an SFTP object that times out after a tenth of a second, and the server's end of its connection
     */
    private function createLoggedInSFTP(): array
    {
        self::requireInternals(SFTP::class);

        $sftp = new class ('localhost') extends SFTP {
            protected function get_channel_packet(int $client_channel, bool $skip_extended = false): string|bool
            {
                // the tests wait for this to time out, so don't let them wait long
                $this->curTimeout = min($this->curTimeout, 0.1);
                return parent::get_channel_packet($client_channel, $skip_extended);
            }
        };
        self::setVar($sftp, 'bitmap', SSH2::MASK_CONNECTED | SSH2::MASK_LOGIN);
        self::setVar($sftp, 'errorOnMultipleChannels', false);
        $domain = strtoupper(substr(PHP_OS, 0, 3)) === 'WIN' ? STREAM_PF_INET : STREAM_PF_UNIX;
        [$client, $server] = stream_socket_pair($domain, STREAM_SOCK_STREAM, STREAM_IPPROTO_IP);
        self::setVar($sftp, 'fsock', $client);
        $sftp->setTimeout(1);

        return [$sftp, $server];
    }

    /**
     * @return list<string> the server's answers to opening the channel, requesting the subsystem and asking for its version
     */
    private static function getStartupPackets(): array
    {
        return [
            pack('CN4', MessageType::CHANNEL_OPEN_CONFIRMATION, SFTP::CHANNEL, 0, 0x7FFFFFFF, 0x4000),
            pack('CN', MessageType::CHANNEL_SUCCESS, SFTP::CHANNEL),
            pack('CN3CN', MessageType::CHANNEL_DATA, SFTP::CHANNEL, 9, 5, PacketType::VERSION, 3),
        ];
    }

    public function testRawlistWithAttributes(): void
    {
        // two files with a name, a longname and SFTPv3 attributes. the first has a size, a uid and a gid, permissions
        // and an access and a modification time. the second has permissions and one extended attribute
        $names = pack('N', 2) .
            Strings::packSSH2('ssN', 'file.txt', '-rw-r--r-- 1', 0xF) .
            Strings::packSSH2('QN5', 1234, 1000, 1000, 0100644, 1700000000, 1700000001) .
            Strings::packSSH2('ssN', 'dir', 'drwxr-xr-x 2', Attribute::EXTENDED | Attribute::PERMISSIONS) .
            Strings::packSSH2('N2ss', 040755, 1, 'key', 'value');
        $sftp = self::createListingSFTP([$names], 3);

        $list = $sftp->rawlist('.');
        $this->assertSame(['file.txt', 'dir'], array_keys($list));
        $this->assertSame(1234, $list['file.txt']['size']);
        $this->assertSame(1000, $list['file.txt']['gid']);
        $this->assertSame(1700000001, $list['file.txt']['mtime']);
        $this->assertSame(FileType::DIRECTORY, $list['dir']['type']);
        $this->assertSame('value', $list['dir']['key']);

        // SFTPv6 has no longname. this file has a type, a size, an owner and a group
        $names = pack('N', 1) .
            Strings::packSSH2('sNC', 'file.txt', Attribute::SIZE | Attribute::OWNERGROUP, FileType::REGULAR) .
            Strings::packSSH2('Qss', 1234, 'user', 'group');
        $sftp = self::createListingSFTP([$names], 6);

        $list = $sftp->rawlist('.');
        $this->assertSame(1234, $list['file.txt']['size']);
        $this->assertSame('user', $list['file.txt']['owner']);
    }

    public function testRawlistWithManyFilesInOnePacket(): void
    {
        // 150000 files with a one byte name, an empty longname and no attributes, in packets of 1000 files and then
        // in one packet
        $names = pack('N', 1000) . str_repeat(Strings::packSSH2('ssN', 'a', '', 0), 1000);
        $sftp = self::createListingSFTP(array_fill(0, 150000 / 1000, $names), 3);
        $start = microtime(true);
        $this->assertSame(['a'], $sftp->nlist('.'));
        $manyPackets = microtime(true) - $start;

        $names = pack('N', 150000) . str_repeat(Strings::packSSH2('ssN', 'a', '', 0), 150000);
        $sftp = self::createListingSFTP([$names], 3);
        $start = microtime(true);
        $this->assertSame(['a'], $sftp->nlist('.'));
        $onePacket = microtime(true) - $start;

        $this->assertLessThan(
            5 * $manyPackets,
            $onePacket,
            'Failed asserting that the time it takes to list a file does not grow with the size of the packet'
        );
    }

    /**
     * Creates an SFTP connection that serves one directory from memory instead of a server, by answering SFTP
     * requests on the SSH channel
     *
     * @param list<string> $names Payloads of the SSH_FXP_NAME packets that SSH_FXP_READDIR is answered with
     * @param int $version SFTP version
     */
    private static function createListingSFTP(array $names, int $version): SFTP
    {
        self::requireInternals(SFTP::class);

        $sftp = new class ($names, $version) extends SFTP {
            /**
             * SFTP packets waiting to be read
             *
             * @var list<string>
             */
            private array $responses = [];

            /**
             * @param list<string> $names
             */
            public function __construct(private array $names, int $version)
            {
                parent::__construct('localhost');

                // what logging in and starting the SFTP subsystem would have set up
                $this->bitmap = SSH2::MASK_LOGIN;
                (new \ReflectionProperty(SFTP::class, 'pwd'))->setValue($this, '/home/test');
                (new \ReflectionProperty(SFTP::class, 'version'))->setValue($this, $version);
                (new \ReflectionProperty(SFTP::class, 'use_request_id'))->setValue($this, true);
            }

            protected function send_channel_packet(int $client_channel, string $data): void
            {
                // with request ids, an SFTP packet is its length, its type, its request id and its payload
                switch (ord($data[4])) {
                    case PacketType::OPENDIR:
                        $this->responses[] = pack('NCN', 15, PacketType::HANDLE, 1) . Strings::packSSH2('s', 'handle');
                        break;
                    case PacketType::READDIR:
                        if (count($this->names)) {
                            $names = array_shift($this->names);
                            $this->responses[] = pack('NCN', strlen($names) + 5, PacketType::NAME, 1) . $names;
                            break;
                        }
                        // SSH_FX_EOF with an empty error message and language tag
                        $this->responses[] = pack('NCN4', 17, PacketType::STATUS, 1, StatusCode::EOF, 0, 0);
                        break;
                    case PacketType::CLOSE:
                        $this->responses[] = pack('NCN4', 17, PacketType::STATUS, 1, StatusCode::OK, 0, 0);
                }
            }

            protected function get_channel_packet(int $client_channel, bool $skip_extended = false): string
            {
                if (!count($this->responses)) {
                    throw new \UnexpectedValueException('No SFTP packet to read');
                }
                return array_shift($this->responses);
            }
        };
        $sftp->disableStatCache();

        return $sftp;
    }

    public function testStatWithoutFileType(): void
    {
        $sftp = self::createSFTP();

        $this->assertSame(FileType::DIRECTORY, $sftp->stat('subdir')['type']);
        $this->assertTrue($sftp->is_dir('subdir'));
        $this->assertSame(FileType::DIRECTORY, $sftp->lstat('subdir')['type']);

        // that a file can't be opened as a directory doesn't say what it is
        $this->assertSame(FileType::UNKNOWN, $sftp->stat('file.txt')['type']);
        $this->assertFalse($sftp->is_file('file.txt'));
        $this->assertFalse($sftp->is_dir('file.txt'));
        $this->assertSame('unknown', $sftp->filetype('file.txt'));
        $this->assertSame(FileType::UNKNOWN, $sftp->lstat('file.txt')['type']);

        $this->assertSame(FileType::SYMLINK, $sftp->lstat('link')['type']);
        $this->assertTrue($sftp->is_link('link'));
    }

    public function testRecursiveChmodWithNumericFileName(): void
    {
        $packet = static fn (int $type, string $data): string => pack('NCNa*', strlen($data) + 5, $type, 1, $data);
        $sftp = self::createScriptedSFTP(3, [
            $packet(PacketType::HANDLE, Strings::packSSH2('s', 'handle')),
            $packet(PacketType::NAME, Strings::packSSH2('NssNN', 1, '123', '123', Attribute::PERMISSIONS, 0100644)),
            $packet(PacketType::STATUS, Strings::packSSH2('Nss', StatusCode::EOF, '', '')),
            $packet(PacketType::STATUS, Strings::packSSH2('Nss', StatusCode::OK, '', '')),
            $packet(PacketType::STATUS, Strings::packSSH2('Nss', StatusCode::PERMISSION_DENIED, 'denied', '')),
            $packet(PacketType::STATUS, Strings::packSSH2('Nss', StatusCode::OK, '', '')),
        ]);
        $sftp->chmod('/home/test/dir', 0700, true);
        $this->assertSame(['123 (SSH_FX_PERMISSION_DENIED): denied'], $sftp->getErrors());
    }

    public function testTruncatedRequestIdPacketIsRejectedWithoutBuffering(): void
    {
        $sftp = self::createScriptedSFTP(3, [
            // a length of 4 leaves no room for the request id that follows the packet type
            pack('NC', 4, PacketType::ATTRS) . "\x01\x02\x03",
            pack('NCN5', 21, PacketType::ATTRS, 1, Attribute::SIZE | Attribute::PERMISSIONS, 0, 5, 0100644),
        ]);
        $sftp->disableStatCache();

        try {
            $sftp->stat('file.txt');
            $this->fail('Expected a truncated packet to be rejected');
        } catch (UnexpectedValueException $e) {
            $this->assertSame('Packet is too small', $e->getMessage());
        }

        // nothing of the truncated packet is left to be read as part of the next one
        $this->assertSame(5, $sftp->stat('file.txt')['size']);
    }

    public function testGetWithShortReads(): void
    {
        $contents = implode(',', range(1, 20000));

        $sftp = self::createFileSFTP($contents);
        $this->assertSame($contents, $sftp->get('file.txt'));

        $sftp = self::createFileSFTP($contents, 1000);
        $this->assertSame(
            $contents,
            $sftp->get('file.txt'),
            'Failed asserting that get() reads the whole file from a server that sends less than was asked for'
        );
        $this->assertSame(substr($contents, 500, 50000), $sftp->get('file.txt', null, 500, 50000));
    }

    public function testGetSendsRequestsTogether(): void
    {
        $contents = str_repeat('a', 100000);
        $sftp = self::createFileSFTP($contents);

        $this->assertSame($contents, $sftp->get('file.txt', null, 0, 100000));
        // SSH_FXP_OPEN, four SSH_FXP_READs of up to 32 KB each and SSH_FXP_CLOSE
        $this->assertSame([1, 4, 1], $sftp->batches); // @phpstan-ignore property.notFound (the class createFileSFTP() returns is anonymous)
    }

    public function testGetWithFailedRead(): void
    {
        $contents = implode(',', range(1, 20000));

        $sftp = self::createFileSFTP($contents, 32768, 65536);
        try {
            $sftp->get('file.txt');
            $this->fail('Failed asserting that get() fails if the server could not read all of the file');
        } catch (FileSystemException $e) {
            $this->assertSame('Error from server (SSH_FX_FAILURE)', $e->getMessage());
        }
        $this->assertSame(substr($contents, 0, 65536), $sftp->get('file.txt', null, 0, 65536));

        $sftp = self::createFileSFTP($contents, 32768, 0);
        $this->expectException(FileSystemException::class);
        $sftp->get('file.txt');
    }

    public function testGetWithFailedLocalWrite(): void
    {
        $contents = implode(',', range(1, 20000));
        $sftp = self::createFileSFTP($contents);

        $fp = fopen('php://memory', 'w+');
        $sftp->get('file.txt', $fp);
        rewind($fp);
        $this->assertSame($contents, stream_get_contents($fp));

        $fp = fopen('php://memory', 'r');
        $this->expectException(FileSystemException::class);
        $this->expectExceptionMessage('Unable to write the downloaded data to the local file');
        $sftp->get('file.txt', $fp);
    }

    public function testGetWithEndOfFileFlag(): void
    {
        // the reply to OPEN, then the reply to READ, which has the data and, as SFTPv6 allows, an end-of-file flag,
        // then SSH_FX_OK with an empty error message and language tag as the reply to CLOSE
        $sftp = self::createScriptedSFTP(6, [
            pack('NCN', 15, PacketType::HANDLE, 1) . Strings::packSSH2('s', 'handle'),
            pack('NCN', 15, PacketType::DATA, 0) . Strings::packSSH2('sC', 'hello', 1),
            pack('NCN4', 17, PacketType::STATUS, 1, StatusCode::OK, 0, 0),
        ]);
        $this->assertSame('hello', $sftp->get('file.txt', null, 0, 5));
    }

    public function testPutWithFailedLocalRead(): void
    {
        self::requireInternals(SFTP::class);

        $sftp = new class extends SFTP {
            public string $uploaded = '';

            /**
             * SFTP packets waiting to be read
             *
             * @var list<string>
             */
            private array $responses = [];

            public function __construct()
            {
                parent::__construct('localhost');

                // what logging in and starting the SFTP subsystem would have set up
                $this->bitmap = SSH2::MASK_LOGIN;
                (new \ReflectionProperty(SFTP::class, 'pwd'))->setValue($this, '/home/test');
                (new \ReflectionProperty(SFTP::class, 'version'))->setValue($this, 3);
            }

            protected function send_channel_packet(int $client_channel, string $data): void
            {
                // without request ids, an SFTP packet is its length, its type and its payload
                $type = ord($data[4]);
                $payload = substr($data, 5);
                switch ($type) {
                    case PacketType::OPEN:
                        $this->respond(PacketType::HANDLE, Strings::packSSH2('s', 'handle'));
                        break;
                    case PacketType::WRITE:
                        [, , $chunk] = Strings::unpackSSH2('sQs', $payload);
                        $this->uploaded .= $chunk;
                        $this->respond(PacketType::STATUS, pack('N', StatusCode::OK));
                        break;
                    case PacketType::CLOSE:
                        $this->respond(PacketType::STATUS, pack('N', StatusCode::OK));
                        break;
                    default:
                        throw new \UnexpectedValueException("Unexpected SFTP packet type $type");
                }
            }

            protected function get_channel_packet(int $client_channel, bool $skip_extended = false): string
            {
                if (!count($this->responses)) {
                    throw new \UnexpectedValueException('No SFTP packet to read');
                }
                return array_shift($this->responses);
            }

            private function respond(int $type, string $data): void
            {
                $this->responses[] = pack('NCa*', strlen($data) + 1, $type, $data);
            }
        };

        if (!in_array('failingstream', stream_get_wrappers())) {
            stream_wrapper_register('failingstream', FailingStream::class);
        }
        $contents = str_repeat('a', FailingStream::READABLE);

        $fp = fopen('php://memory', 'w+');
        fwrite($fp, $contents);
        rewind($fp);
        $sftp->put('file.txt', $fp);
        $this->assertSame($contents, $sftp->uploaded);

        $sftp->uploaded = '';
        $sftp->put('file.txt', fopen('php://memory', 'r'));
        $this->assertSame('', $sftp->uploaded);

        try {
            $sftp->put('file.txt', fopen('failingstream://', 'r'));
            $this->fail('Expected put() to fail if what it was uploading could not be read');
        } catch (FileSystemException $e) {
            $this->assertSame('Unable to read the data to upload', $e->getMessage());
        }
        $this->assertSame($contents, $sftp->uploaded);
    }

    public function testPathsAfterRefusedRealpath(): void
    {
        self::requireInternals(SFTP::class);

        $sftp = new class extends SFTP {
            /**
             * Path of the last SSH_FXP_OPEN
             */
            public ?string $opened = null;

            /**
             * Paths of the SSH_FXP_REALPATH requests
             *
             * @var list<string>
             */
            public array $probes = [];

            /**
             * SFTP packets waiting to be read
             *
             * @var list<string>
             */
            private array $responses = [];

            public function __construct()
            {
                parent::__construct('localhost');

                // what logging in and getting the server's SFTP version would have set up
                $this->bitmap = SSH2::MASK_LOGIN;
                (new \ReflectionProperty(SFTP::class, 'partial_init'))->setValue($this, true);
                (new \ReflectionProperty(SFTP::class, 'defaultVersion'))->setValue($this, 3);
                (new \ReflectionProperty(SFTP::class, 'use_request_id'))->setValue($this, true);
            }

            protected function send_channel_packet(int $client_channel, string $data): void
            {
                // an SFTP packet is its length, its type, its request id and its payload
                [, $type, $id] = Strings::unpackSSH2('NCN', $data);
                switch ($type) {
                    case PacketType::REALPATH:
                        $this->probes[] = Strings::unpackSSH2('s', $data)[0];
                        $this->respond(PacketType::STATUS, $id, Strings::packSSH2('Nss', StatusCode::PERMISSION_DENIED, '', ''));
                        break;
                    case PacketType::OPENDIR:
                        $this->respond(PacketType::HANDLE, $id, Strings::packSSH2('s', 'handle'));
                        break;
                    case PacketType::OPEN:
                        [$this->opened] = Strings::unpackSSH2('s', $data);
                        $this->respond(PacketType::HANDLE, $id, Strings::packSSH2('s', 'handle'));
                        break;
                    case PacketType::READ:
                        $this->respond(PacketType::DATA, $id, Strings::packSSH2('s', 'contents'));
                        break;
                    case PacketType::CLOSE:
                        $this->respond(PacketType::STATUS, $id, Strings::packSSH2('Nss', StatusCode::OK, '', ''));
                        break;
                    default:
                        throw new \UnexpectedValueException("Unexpected SFTP packet type $type");
                }
            }

            protected function get_channel_packet(int $client_channel, bool $skip_extended = false): string
            {
                if (!count($this->responses)) {
                    throw new \UnexpectedValueException('No SFTP packet to read');
                }
                return array_shift($this->responses);
            }

            private function respond(int $type, int $id, string $data): void
            {
                $this->responses[] = pack('NCNa*', strlen($data) + 5, $type, $id, $data);
            }
        };

        $this->assertSame('', $sftp->pwd());

        $this->assertSame('contents', $sftp->get('/dir/file.txt', null, 0, 8));
        $this->assertSame('/dir/file.txt', $sftp->opened);

        $sftp->opened = null;
        try {
            $sftp->get('dir/file.txt', null, 0, 8);
            $this->fail('Expected a relative path to be refused');
        } catch (InvalidStateException) {
        }
        $this->assertNull($sftp->opened);

        $sftp->chdir('/dir');
        $this->assertSame('contents', $sftp->get('file.txt', null, 0, 8));
        $this->assertSame('/dir/file.txt', $sftp->opened);
        $this->assertSame(['.'], $sftp->probes);
    }

    public function testServerThatClosesTheChannelOnRealpath(): void
    {
        self::requireInternals(SFTP::class);

        $sftp = new class ('localhost') extends SFTP {
            /**
             * SSH packets that have been sent
             *
             * @var list<string>
             */
            public array $sent = [];

            protected function send_binary_packet(#[\SensitiveParameter] string $data, ?string $logged = null): void
            {
                $this->sent[] = $data;
            }
        };
        $start = [
            pack('CN4', MessageType::CHANNEL_OPEN_CONFIRMATION, SFTP::CHANNEL, 0, 0x7FFFFFFF, 0x4000),
            pack('CN', MessageType::CHANNEL_SUCCESS, SFTP::CHANNEL),
            pack('CN3CN', MessageType::CHANNEL_DATA, SFTP::CHANNEL, 9, 5, PacketType::VERSION, 3),
        ];
        self::setVar($sftp, 'bitmap', SSH2::MASK_LOGIN);
        self::setVar($sftp, 'errorOnMultipleChannels', false);
        self::setVar($sftp, 'fsock', fopen('php://memory', 'r'));
        self::setVar($sftp, 'kex_buffer', [
            ...$start,
            pack('CN', MessageType::CHANNEL_EOF, SFTP::CHANNEL),
            pack('CN', MessageType::CHANNEL_CLOSE, SFTP::CHANNEL),
            ...$start,
            pack('CN3CN5', MessageType::CHANNEL_DATA, SFTP::CHANNEL, 25, 21, PacketType::ATTRS, 1, Attribute::SIZE | Attribute::PERMISSIONS, 0, 5, 0100644),
        ]);
        $sftp->disableStatCache();

        $this->assertSame(5, $sftp->stat('dir/file.txt')['size']);
        $this->assertStringEndsWith(Strings::packSSH2('s', './dir/file.txt'), end($sftp->sent));
    }

    public function testGetAfterServerClosesChannel(): void
    {
        self::requireInternals(SFTP::class);

        $sftp = new class ('localhost') extends SFTP {
            /**
             * SSH packets that have been sent
             *
             * @var list<string>
             */
            public array $sent = [];

            protected function send_binary_packet(#[\SensitiveParameter] string $data, ?string $logged = null): void
            {
                $this->sent[] = $data;
            }
        };
        // a channel is opened, SFTP is started on it and get() opens the file
        $start = [
            pack('CN4', MessageType::CHANNEL_OPEN_CONFIRMATION, SFTP::CHANNEL, 0, 0x7FFFFFFF, 0x4000),
            pack('CN', MessageType::CHANNEL_SUCCESS, SFTP::CHANNEL),
            pack('CN3CN', MessageType::CHANNEL_DATA, SFTP::CHANNEL, 9, 5, PacketType::VERSION, 3),
            pack('CN3CN3a*N2', MessageType::CHANNEL_DATA, SFTP::CHANNEL, 35, 31, PacketType::NAME, 1, 1, 10, '/home/test', 0, 0),
            pack('CN3CN2a*', MessageType::CHANNEL_DATA, SFTP::CHANNEL, 19, 15, PacketType::HANDLE, 1, 6, 'handle'),
        ];
        self::setVar($sftp, 'bitmap', SSH2::MASK_LOGIN);
        self::setVar($sftp, 'errorOnMultipleChannels', false);
        self::setVar($sftp, 'fsock', fopen('php://memory', 'r'));
        self::setVar($sftp, 'kex_buffer', [
            ...$start,
            pack('CN', MessageType::CHANNEL_EOF, SFTP::CHANNEL),
            pack('CN', MessageType::CHANNEL_CLOSE, SFTP::CHANNEL),
            ...$start,
            pack('CN3CN2a*', MessageType::CHANNEL_DATA, SFTP::CHANNEL, 21, 17, PacketType::DATA, 0, 8, 'contents'),
            pack('CN3CN4', MessageType::CHANNEL_DATA, SFTP::CHANNEL, 21, 17, PacketType::STATUS, 1, StatusCode::OK, 0, 0),
        ]);

        try {
            $sftp->get('file.txt', null, 0, 8);
            $this->fail('Failed asserting that get() fails if the server closes the channel');
        } catch (UnexpectedSFTPPacketException $e) {
            $this->assertSame('Error reading next SFTP packet', $e->getMessage());
        }
        $this->assertSame('contents', $sftp->get('file.txt', null, 0, 8));

        // SSH_FXP_INIT is the one request without a request id
        $init = pack('CN3CN', MessageType::CHANNEL_DATA, 0, 9, 5, PacketType::INIT, 3);
        $this->assertCount(2, array_keys($sftp->sent, $init, true));
    }

    public function testGetStopsAtRepliesToRequestsThatWereNotSent(): void
    {
        self::requireInternals(SFTP::class);

        $sftp = new class extends SFTP {
            /**
             * SFTP packets waiting to be read
             *
             * @var list<string>
             */
            public array $responses = [];

            public function __construct()
            {
                parent::__construct('localhost');

                // what logging in and starting the SFTP subsystem would have set up
                $this->bitmap = SSH2::MASK_LOGIN;
                (new \ReflectionProperty(SFTP::class, 'pwd'))->setValue($this, '/home/test');
                (new \ReflectionProperty(SFTP::class, 'version'))->setValue($this, 3);
                (new \ReflectionProperty(SFTP::class, 'use_request_id'))->setValue($this, true);
            }

            protected function send_channel_packet(int $client_channel, string $data): void
            {
            }

            protected function get_channel_packet(int $client_channel, bool $skip_extended = false): string
            {
                if (!count($this->responses)) {
                    throw new \UnexpectedValueException('No SFTP packet to read');
                }
                return array_shift($this->responses);
            }
        };

        // the reply to OPEN, and then replies that have none of the request ids that get() uses
        $sftp->responses[] = pack('NCN', 15, PacketType::HANDLE, 1) . Strings::packSSH2('s', 'handle');
        for ($i = 0; $i < 100; $i++) {
            $sftp->responses[] = pack('NCN4', 17, PacketType::STATUS, 1000 + $i, StatusCode::OK, 0, 0);
        }

        try {
            $sftp->get('file.txt');
            $this->fail('Expected the replies to be rejected');
        } catch (UnexpectedSFTPPacketException $e) {
            $this->assertSame('Unexpected SFTP request id', $e->getMessage());
        }
        // get() sends 32 requests at a time
        $this->assertCount(68, $sftp->responses, 'Failed asserting that get() reads no more replies than it sent requests');
    }

    public function testLongPacketIsRejected(): void
    {
        // the reply says it has 1 GiB of attributes. it's followed by a reply that stat() could use
        $sftp = self::createSFTPWithReplies([
            pack('NCN', 0x40000005, PacketType::ATTRS, 1),
            pack('NCN5', 21, PacketType::ATTRS, 1, Attribute::SIZE | Attribute::PERMISSIONS, 0, 5, 0100644),
        ]);
        try {
            $sftp->stat('file.txt');
            $this->fail('Expected the packet to be rejected');
        } catch (UnexpectedValueException $e) {
            $this->assertSame('Invalid Size', $e->getMessage());
        }

        // what comes after the length is the rest of the long packet, so it isn't read as a reply
        $this->expectException(InvalidStateException::class);
        $sftp->stat('file.txt');
    }

    public function testRawlistWithLongPacket(): void
    {
        // the reply to OPENDIR, then one file, whose longname makes the packet longer than any other packet may be,
        // then SSH_FX_EOF with an empty error message and language tag, then the same with SSH_FX_OK as the reply to
        // CLOSE
        $longname = str_repeat('a', 512 * 1024);
        $sftp = self::createSFTPWithReplies([
            pack('NCN', 15, PacketType::HANDLE, 1) . Strings::packSSH2('s', 'handle'),
            pack('NCN2', strlen($longname) + 29, PacketType::NAME, 1, 1) .
                Strings::packSSH2('ssN', 'file.txt', $longname, 0),
            pack('NCN4', 17, PacketType::STATUS, 1, StatusCode::EOF, 0, 0),
            pack('NCN4', 17, PacketType::STATUS, 1, StatusCode::OK, 0, 0),
        ]);

        $this->assertSame(['file.txt'], array_keys($sftp->rawlist('.')));
    }

    public function testLongPacketThatIsNotDirectoryListing(): void
    {
        // the reply to OPENDIR, then a reply to READDIR that is too long and isn't SSH_FXP_NAME. the length arrives
        // before the type does
        $sftp = self::createSFTPWithReplies([
            pack('NCN', 15, PacketType::HANDLE, 1) . Strings::packSSH2('s', 'handle'),
            pack('N', 256 * 1024 + 1),
            pack('CN', PacketType::STATUS, 1),
        ]);
        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('Invalid Size');
        $sftp->rawlist('.');
    }

    public function testRawlistWithPacketThatIsTooLong(): void
    {
        // a directory listing of 16 MiB is read, which here ends with there being no more of it
        $handle = pack('NCN', 15, PacketType::HANDLE, 1) . Strings::packSSH2('s', 'handle');
        $sftp = self::createSFTPWithReplies([$handle, pack('N', 0x1000000), pack('CN', PacketType::NAME, 1)]);
        try {
            $sftp->rawlist('.');
            $this->fail('Expected the rest of the packet to be read');
        } catch (\UnexpectedValueException $e) {
            $this->assertSame('No SFTP packet to read', $e->getMessage());
        }

        $sftp = self::createSFTPWithReplies([$handle, pack('NCN', 0x1000001, PacketType::NAME, 1)]);
        $this->expectException(UnexpectedValueException::class);
        $this->expectExceptionMessage('Invalid Size');
        $sftp->rawlist('.');
    }

    public function testArbitraryLengthPackets(): void
    {
        $message = str_repeat('a', 512 * 1024);
        $sftp = self::createSFTPWithReplies([
            pack('NCN2', strlen($message) + 17, PacketType::STATUS, 1, StatusCode::FAILURE) .
                Strings::packSSH2('ss', $message, ''),
        ]);
        $sftp->enableArbitraryLengthPackets();
        try {
            $sftp->readlink('link');
            $this->fail('Expected the status to be thrown');
        } catch (FileSystemException $e) {
            $this->assertSame("Error from server (SSH_FX_FAILURE): $message", $e->getMessage());
        }

        // a directory listing that says it's 1 GiB long is read, which here ends with there being no more of it
        $sftp = self::createSFTPWithReplies([
            pack('NCN', 15, PacketType::HANDLE, 1) . Strings::packSSH2('s', 'handle'),
            pack('NCN', 0x40000000, PacketType::NAME, 1),
        ]);
        $sftp->enableArbitraryLengthPackets();
        $this->expectException(\UnexpectedValueException::class);
        $this->expectExceptionMessage('No SFTP packet to read');
        $sftp->rawlist('.');
    }

    /**
     * Creates an SFTP connection that reads the given SFTP packets from memory instead of a server
     *
     * @param list<string> $replies What the SSH channel returns each time it is read
     */
    private static function createSFTPWithReplies(array $replies): SFTP
    {
        self::requireInternals(SFTP::class);

        $sftp = new class ($replies) extends SFTP {
            /**
             * @param list<string> $replies
             */
            public function __construct(private array $replies)
            {
                parent::__construct('localhost');

                // what logging in and starting the SFTP subsystem would have set up
                $this->bitmap = SSH2::MASK_LOGIN;
                (new \ReflectionProperty(SFTP::class, 'pwd'))->setValue($this, '/home/test');
                (new \ReflectionProperty(SFTP::class, 'version'))->setValue($this, 3);
                (new \ReflectionProperty(SFTP::class, 'use_request_id'))->setValue($this, true);
            }

            protected function send_channel_packet(int $client_channel, string $data): void
            {
            }

            protected function get_channel_packet(int $client_channel, bool $skip_extended = false): string
            {
                if (!count($this->replies)) {
                    throw new \UnexpectedValueException('No SFTP packet to read');
                }
                return array_shift($this->replies);
            }
        };
        $sftp->disableStatCache();

        return $sftp;
    }

    /**
     * Creates an SFTP connection that serves a small directory tree from memory instead of a server, by answering
     * SFTP requests on the SSH channel:
     *
     * /home/test/file.txt
     * /home/test/link -> subdir
     * /home/test/subdir/leaf.txt
     *
     * STAT and LSTAT return attributes without the file type
     *
     * @param ?string $interruptListingOf Directory whose listing fails because the connection is lost
     * @param list<string> $extraEntries Additional names to include in the listing of /home/test
     */
    private static function createSFTP(?string $interruptListingOf = null, array $extraEntries = []): SFTP
    {
        self::requireInternals(SFTP::class);

        return new class ($interruptListingOf, $extraEntries) extends SFTP {
            /**
             * SFTP packets waiting to be read
             *
             * @var list<string>
             */
            private array $responses = [];

            /**
             * Handles whose directory entries have been sent
             *
             * @var array<string, true>
             */
            private array $listed = [];

            /**
             * @param list<string> $extraEntries
             */
            public function __construct(private readonly ?string $interruptListingOf, private readonly array $extraEntries)
            {
                parent::__construct('localhost');

                // what logging in and starting the SFTP subsystem would have set up
                $this->bitmap = SSH2::MASK_LOGIN;
                (new \ReflectionProperty(SFTP::class, 'pwd'))->setValue($this, '/home/test');
                (new \ReflectionProperty(SFTP::class, 'version'))->setValue($this, 3);
            }

            protected function send_channel_packet(int $client_channel, string $data): void
            {
                // without request ids, an SFTP packet is its length, its type and its payload. each request sent here
                // carries one string: the directory, or its handle, which is the directory too
                $type = ord($data[4]);
                $payload = substr($data, 5);
                [$dir] = Strings::unpackSSH2('s', $payload);
                $failure = pack('N', StatusCode::FAILURE) . Strings::packSSH2('ss', '', '');
                switch ($type) {
                    case PacketType::STAT:
                    case PacketType::LSTAT:
                        $this->respond(PacketType::ATTRS, pack('N', 0));
                        break;
                    case PacketType::READLINK:
                        if ($dir !== '/home/test/link') {
                            $this->respond(PacketType::STATUS, $failure);
                            break;
                        }
                        $this->respond(PacketType::NAME, pack('N', 1) . Strings::packSSH2('ssN', 'subdir', 'subdir', 0));
                        break;
                    case PacketType::OPENDIR:
                        if ($dir === $this->interruptListingOf) {
                            throw new ConnectionClosedException("Connection lost while listing $dir");
                        }
                        if (str_ends_with($dir, '.txt')) {
                            $this->respond(PacketType::STATUS, $failure);
                            break;
                        }
                        $this->respond(PacketType::HANDLE, Strings::packSSH2('s', $dir));
                        break;
                    case PacketType::READDIR:
                        if (isset($this->listed[$dir])) {
                            $this->respond(PacketType::STATUS, pack('N', StatusCode::EOF));
                            break;
                        }
                        $this->listed[$dir] = true;
                        $entries = $dir == '/home/test' ? ['.', '..', 'subdir', 'file.txt', ...$this->extraEntries] : ['.', '..', 'leaf.txt'];
                        $names = pack('N', count($entries));
                        foreach ($entries as $entry) {
                            // filename, longname and attributes with just the permissions, which give the file type
                            $mode = str_ends_with($entry, '.txt') ? 0100644 : 040755;
                            $names .= Strings::packSSH2('ssNN', $entry, $entry, Attribute::PERMISSIONS, $mode);
                        }
                        $this->respond(PacketType::NAME, $names);
                        break;
                    case PacketType::CLOSE:
                        $this->respond(PacketType::STATUS, pack('N', StatusCode::OK));
                        break;
                    default:
                        throw new \UnexpectedValueException("Unexpected SFTP packet type $type");
                }
            }

            protected function get_channel_packet(int $client_channel, bool $skip_extended = false): string
            {
                if (!count($this->responses)) {
                    throw new \UnexpectedValueException('No SFTP packet to read');
                }
                return array_shift($this->responses);
            }

            private function respond(int $type, string $data): void
            {
                $this->responses[] = pack('NCa*', strlen($data) + 1, $type, $data);
            }
        };
    }

    /**
     * Creates an SFTP connection that reads the given SFTP packets instead of a server's replies
     *
     * @param list<string> $responses
     */
    private static function createScriptedSFTP(int $version, array $responses): SFTP
    {
        self::requireInternals(SFTP::class);

        return new class ($version, $responses) extends SFTP {
            /**
             * @param list<string> $responses SFTP packets waiting to be read
             */
            public function __construct(int $version, private array $responses)
            {
                parent::__construct('localhost');

                // what logging in and starting the SFTP subsystem would have set up
                $this->bitmap = SSH2::MASK_LOGIN;
                (new \ReflectionProperty(SFTP::class, 'pwd'))->setValue($this, '/home/test');
                (new \ReflectionProperty(SFTP::class, 'version'))->setValue($this, $version);
                (new \ReflectionProperty(SFTP::class, 'use_request_id'))->setValue($this, true);
            }

            protected function send_channel_packet(int $client_channel, string $data): void
            {
            }

            protected function get_channel_packet(int $client_channel, bool $skip_extended = false): string
            {
                if (!count($this->responses)) {
                    throw new \UnexpectedValueException('No SFTP packet to read');
                }
                return array_shift($this->responses);
            }
        };
    }

    /**
     * Creates an SFTP connection that serves one file from memory instead of a server, by answering SFTP requests on
     * the SSH channel
     *
     * @param int $maxRead Most bytes sent in reply to one SSH_FXP_READ
     * @param int $failAt Offset at which reading the file fails
     */
    private static function createFileSFTP(string $contents, int $maxRead = 32768, int $failAt = -1): SFTP
    {
        self::requireInternals(SFTP::class);

        return new class ($contents, $maxRead, $failAt) extends SFTP {
            /**
             * Number of requests that each send_channel_packet() call sent
             *
             * @var list<int>
             */
            public array $batches = [];

            /**
             * SFTP packets waiting to be read
             *
             * @var list<string>
             */
            private array $responses = [];

            public function __construct(
                private readonly string $contents,
                private readonly int $maxRead,
                private readonly int $failAt
            ) {
                parent::__construct('localhost');

                // what logging in and starting the SFTP subsystem would have set up
                $this->bitmap = SSH2::MASK_LOGIN;
                (new \ReflectionProperty(SFTP::class, 'pwd'))->setValue($this, '/home/test');
                (new \ReflectionProperty(SFTP::class, 'version'))->setValue($this, 3);
                (new \ReflectionProperty(SFTP::class, 'use_request_id'))->setValue($this, true);
            }

            protected function send_channel_packet(int $client_channel, string $data): void
            {
                $count = 0;
                while ($data !== '') {
                    // an SFTP packet is its length, its type, its request id and its payload
                    [$length] = Strings::unpackSSH2('N', $data);
                    $packet = Strings::shift($data, $length);
                    [$type, $id] = Strings::unpackSSH2('CN', $packet);
                    $this->handle($type, $id, $packet);
                    $count++;
                }
                $this->batches[] = $count;
            }

            private function handle(int $type, int $id, string $data): void
            {
                switch ($type) {
                    case PacketType::OPEN:
                        $this->respond(PacketType::HANDLE, $id, Strings::packSSH2('s', 'handle'));
                        break;
                    case PacketType::READ:
                        [, $offset, $length] = Strings::unpackSSH2('sQN', $data);
                        if ($offset == $this->failAt) {
                            $this->respond(PacketType::STATUS, $id, Strings::packSSH2('Nss', StatusCode::FAILURE, '', ''));
                            break;
                        }
                        $chunk = substr($this->contents, $offset, min($length, $this->maxRead));
                        if ($chunk === '') {
                            $this->respond(PacketType::STATUS, $id, Strings::packSSH2('Nss', StatusCode::EOF, '', ''));
                            break;
                        }
                        $this->respond(PacketType::DATA, $id, Strings::packSSH2('s', $chunk));
                        break;
                    case PacketType::CLOSE:
                        $this->respond(PacketType::STATUS, $id, Strings::packSSH2('Nss', StatusCode::OK, '', ''));
                        break;
                    default:
                        throw new \UnexpectedValueException("Unexpected SFTP packet type $type");
                }
            }

            protected function get_channel_packet(int $client_channel, bool $skip_extended = false): string
            {
                if (!count($this->responses)) {
                    throw new \UnexpectedValueException('No SFTP packet to read');
                }
                return array_shift($this->responses);
            }

            private function respond(int $type, int $id, string $data): void
            {
                $this->responses[] = pack('NCNa*', strlen($data) + 5, $type, $id, $data);
            }
        };
    }

    public function testLogger(): void
    {
        $sftp = self::createFileSFTP('file contents');
        $logger = new RecordingLogger();
        $sftp->setLogger($logger);
        $this->assertSame('file contents', $sftp->get('file.txt'));

        $this->assertSame(['-> SSH_FXP_OPEN', '<- SSH_FXP_HANDLE'], array_slice($logger->getMessages(), 0, 2));
        $this->assertSame(['-> SSH_FXP_CLOSE', '<- SSH_FXP_STATUS'], array_slice($logger->getMessages(), -2));
        $data = $logger->records[(int) array_search('<- SSH_FXP_DATA', $logger->getMessages(), true)];
        $this->assertSame('debug', $data['level']);
        $this->assertSame(['size', 'elapsed'], array_keys($data['context']));
        $this->assertSame(strlen(Strings::packSSH2('s', 'file contents')), $data['context']['size']);
    }

    public function testLoggerWithUnknownPacketType(): void
    {
        $sftp = self::createScriptedSFTP(3, [pack('NCN', 5, 99, 1)]);
        $logger = new RecordingLogger();
        $sftp->setLogger($logger);
        try {
            $sftp->stat('file.txt');
            $this->fail('UnexpectedSFTPPacketException should have been thrown');
        } catch (UnexpectedSFTPPacketException) {
        }

        $this->assertSame('<- SSH_FXP_UNKNOWN (99)', $logger->getMessages()[1]);
    }
}
